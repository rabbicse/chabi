package com.example.chabi.fullstack;

import com.example.chabi.fullstack.chabi.ChabiClient;
import com.example.chabi.fullstack.chabi.ChabiClient.ClientMeta;
import com.example.chabi.fullstack.chabi.ChabiClient.Tokens;
import com.example.chabi.fullstack.chabi.ChabiError;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Refresh, merged per refresh token (CONTRACT.md section 4.2). Chabi rotates refresh tokens and
 * revokes the session when one is used twice, so concurrent requests carrying the same cookie
 * must share one Refresh call. The map is keyed by SHA-256 of the refresh token (the token itself
 * is not kept as a key); a finished success or refusal stays for 10 seconds, a transient failure
 * is dropped at once. The map is per process.
 */
public final class Refresher {

    static final Duration REMEMBER = Duration.ofSeconds(10);

    private static final class Entry {
        final String sessionId;
        final CompletableFuture<Tokens> result = new CompletableFuture<>();
        volatile Instant doneAt;

        Entry(String sessionId) {
            this.sessionId = sessionId;
        }
    }

    private final ChabiClient chabi;
    private final Clock clock;
    private final Map<String, Entry> entries = new HashMap<>();

    public Refresher(ChabiClient chabi, Clock clock) {
        this.chabi = chabi;
        this.clock = clock;
    }

    /** Whether Chabi refused the refresh token for good (section 4.2 step 4). */
    public static boolean refused(ChabiError e) {
        return e.fromTable() && (e.status() == 400 || e.status() == 401 || e.status() == 403);
    }

    /**
     * New tokens for a refresh token: Chabi is called once per refresh token, however many
     * callers arrive; the others wait and take the same result.
     */
    public Tokens refresh(String refreshToken, String sessionId, ClientMeta meta) {
        String key = hash(refreshToken);
        Entry e;
        boolean owner = false;
        synchronized (entries) {
            purge();
            e = entries.get(key);
            if (e == null) {
                e = new Entry(sessionId);
                entries.put(key, e);
                owner = true;
            }
        }
        if (owner) {
            run(key, e, refreshToken, meta);
        }
        try {
            return e.result.get();
        } catch (ExecutionException ex) {
            if (ex.getCause() instanceof ChabiError c) {
                throw c;
            }
            throw ChabiError.unavailable("refresh failed");
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw ChabiError.unavailable("refresh interrupted");
        }
    }

    private void run(String key, Entry e, String refreshToken, ClientMeta meta) {
        try {
            Tokens t = chabi.refresh(refreshToken, meta);
            e.doneAt = clock.instant();
            e.result.complete(t);
        } catch (ChabiError err) {
            if (refused(err)) {
                e.doneAt = clock.instant();
            } else {
                forgetEntry(key, e);
            }
            e.result.completeExceptionally(err);
        } catch (RuntimeException err) {
            forgetEntry(key, e);
            e.result.completeExceptionally(ChabiError.unavailable("refresh failed"));
        }
    }

    private void forgetEntry(String key, Entry e) {
        synchronized (entries) {
            entries.remove(key, e);
        }
    }

    /**
     * The newest refresh token known for this one: when a refresh of it is in flight, waits for
     * it (at most {@code wait}) and takes its result; else the remembered success; else the token
     * itself. Sign-out uses it so it logs out with the token Chabi issued last.
     */
    public String newest(String refreshToken, Duration wait) {
        Entry e;
        synchronized (entries) {
            e = entries.get(hash(refreshToken));
        }
        if (e == null) {
            return refreshToken;
        }
        try {
            return e.result.get(wait.toMillis(), TimeUnit.MILLISECONDS).refreshToken();
        } catch (ExecutionException | TimeoutException ex) {
            return refreshToken;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return refreshToken;
        }
    }

    /** {@link #newest(String, Duration)} bounded by Chabi's call timeout. */
    public String newest(String refreshToken) {
        return newest(refreshToken, ChabiClient.TIMEOUT);
    }

    /** Drops every entry of a session, so a copy of its cookie cannot collect rotated tokens. */
    public void forget(String sessionId) {
        synchronized (entries) {
            entries.values().removeIf(e -> e.sessionId.equals(sessionId));
        }
    }

    /**
     * Deletes every finished entry older than 10 seconds; never one in flight. Runs on every
     * refresh and, through {@link #startSweeping}, on a timer, so a refresh token leaves memory
     * at most 10 seconds after its refresh ended plus one interval, even when the backend is idle.
     */
    public void sweep() {
        synchronized (entries) {
            purge();
        }
    }

    private void purge() {
        Instant now = clock.instant();
        entries.values().removeIf(e -> e.doneAt != null && !now.isBefore(e.doneAt.plus(REMEMBER)));
    }

    /** Sweeps every {@code interval} on a daemon thread until the returned handle is cancelled. */
    public ScheduledFuture<?> startSweeping(ScheduledExecutorService timer, Duration interval) {
        long ms = interval.toMillis();
        return timer.scheduleWithFixedDelay(this::sweep, ms, ms, TimeUnit.MILLISECONDS);
    }

    /** The number of entries, for tests. */
    int size() {
        synchronized (entries) {
            return entries.size();
        }
    }

    static String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
