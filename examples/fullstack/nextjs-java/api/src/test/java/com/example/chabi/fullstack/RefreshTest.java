package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.chabi.fullstack.chabi.ChabiClient.ClientMeta;
import com.example.chabi.fullstack.chabi.ChabiClient.Tokens;
import com.example.chabi.fullstack.chabi.ChabiError;
import jakarta.servlet.http.Cookie;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;

/** Refresh, merged per refresh token (CONTRACT.md section 4.2). */
class RefreshTest {

    final Stack st = new Stack();

    /** A session whose access token has 10 seconds left: inside the 30-second leeway. */
    Cookie expiring() {
        String access = st.keys.tokenWith("exp", st.now() + 10);
        return st.session(access, "rt-old", st.now() + 10, "sess-1");
    }

    @Test
    void sixConcurrentRequestsMakeOneRefreshCall() throws Exception {
        st.chabi.refreshDelayMillis = 300;
        st.chabi.onRefresh = rt -> st.tokens("rt-new");
        Cookie old = expiring();
        int n = 6;
        CyclicBarrier start = new CyclicBarrier(n);
        ExecutorService pool = Executors.newFixedThreadPool(n);
        try {
            List<Future<MvcResult>> results = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                results.add(pool.submit(() -> {
                    start.await();
                    return st.mvc.perform(get("/bff/me").cookie(old)).andReturn();
                }));
            }
            for (Future<MvcResult> f : results) {
                MvcResult r = f.get(10, TimeUnit.SECONDS);
                assertThat(r.getResponse().getStatus()).isEqualTo(200);
                String set = Stack.setCookie(r, st.cookies.sessionName()).orElseThrow();
                assertThat(st.cookies.openSession(Stack.value(set)).orElseThrow().refreshToken()).isEqualTo("rt-new");
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(st.chabi.refreshCalls.get()).isEqualTo(1);
    }

    @Test
    void refresherMergesConcurrentCallers() throws Exception {
        st.chabi.refreshDelayMillis = 300;
        st.chabi.onRefresh = rt -> st.tokens("rt-new");
        int n = 6;
        CyclicBarrier start = new CyclicBarrier(n);
        ExecutorService pool = Executors.newFixedThreadPool(n);
        try {
            List<Future<Tokens>> results = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                results.add(pool.submit(() -> {
                    start.await();
                    return st.refresher.refresh("rt-old", "sess-1", ClientMeta.NONE);
                }));
            }
            for (Future<Tokens> f : results) {
                assertThat(f.get(10, TimeUnit.SECONDS).refreshToken()).isEqualTo("rt-new");
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(st.chabi.refreshCalls.get()).isEqualTo(1);
    }

    @Test
    void successIsRememberedForTenSeconds() {
        st.chabi.onRefresh = rt -> st.tokens("rt-new");
        st.refresher.refresh("rt-old", "sess-1", ClientMeta.NONE);
        st.clock.advance(Duration.ofSeconds(9));
        assertThat(st.refresher.refresh("rt-old", "sess-1", ClientMeta.NONE).refreshToken()).isEqualTo("rt-new");
        assertThat(st.chabi.refreshCalls.get()).isEqualTo(1);
        st.clock.advance(Duration.ofSeconds(1));
        st.refresher.refresh("rt-old", "sess-1", ClientMeta.NONE);
        assertThat(st.chabi.refreshCalls.get()).isEqualTo(2);
    }

    @Test
    void refusalIsRememberedTransientFailureIsNot() {
        st.chabi.onRefresh = rt -> { throw ChabiError.fromChabi("refresh_token_reused", "reused", null); };
        assertThatThrownBy(() -> st.refresher.refresh("rt-a", "s", ClientMeta.NONE)).hasFieldOrPropertyWithValue("code", "refresh_token_reused");
        assertThatThrownBy(() -> st.refresher.refresh("rt-a", "s", ClientMeta.NONE)).hasFieldOrPropertyWithValue("code", "refresh_token_reused");
        assertThat(st.chabi.refreshCalls.get()).isEqualTo(1);

        st.chabi.onRefresh = rt -> { throw ChabiError.unavailable("down"); };
        assertThatThrownBy(() -> st.refresher.refresh("rt-b", "s", ClientMeta.NONE)).hasFieldOrPropertyWithValue("code", "chabi_unavailable");
        assertThatThrownBy(() -> st.refresher.refresh("rt-b", "s", ClientMeta.NONE)).hasFieldOrPropertyWithValue("code", "chabi_unavailable");
        assertThat(st.chabi.refreshCalls.get()).isEqualTo(3);
    }

    @Test
    void sweepDropsExpiredEntriesWithoutTheirKeyBeingUsed() {
        st.chabi.onRefresh = rt -> st.tokens("new-" + rt);
        st.refresher.refresh("rt-a", "s", ClientMeta.NONE);
        st.clock.advance(Duration.ofSeconds(5));
        st.refresher.refresh("rt-b", "s", ClientMeta.NONE);
        st.clock.advance(Duration.ofSeconds(5));
        st.refresher.sweep();
        // rt-a ended 10 s ago and is gone; rt-b is inside its window.
        assertThat(st.refresher.size()).isEqualTo(1);
        assertThat(st.refresher.newest("rt-a")).isEqualTo("rt-a");
        assertThat(st.refresher.newest("rt-b")).isEqualTo("new-rt-b");
    }

    @Test
    void theMapHoldsOnlyTheLastTenSeconds() {
        st.chabi.onRefresh = rt -> st.tokens("new-" + rt);
        for (int i = 0; i < 200; i++) {
            st.refresher.refresh("rt-" + i, "s-" + i, ClientMeta.NONE);
            assertThat(st.refresher.size()).isLessThanOrEqualTo(11);
            st.clock.advance(Duration.ofSeconds(1));
        }
    }

    @Test
    void theTimerSweepsWhileIdle() throws Exception {
        st.chabi.onRefresh = rt -> st.tokens("rt-new");
        st.refresher.refresh("rt-old", "s", ClientMeta.NONE);
        st.clock.advance(Duration.ofSeconds(10));
        var timer = Executors.newSingleThreadScheduledExecutor();
        try {
            var handle = st.refresher.startSweeping(timer, Duration.ofMillis(20));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (st.refresher.size() > 0 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertThat(st.refresher.size()).isZero();
            handle.cancel(false);
            assertThat(handle.isCancelled()).isTrue();
        } finally {
            timer.shutdownNow();
        }
    }

    @Test
    void newestWaitsForARefreshInFlightBoundedByItsWait() throws Exception {
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        st.chabi.onRefresh = rt -> {
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return st.tokens("rt-new");
        };
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<Tokens> f = pool.submit(() -> st.refresher.refresh("rt-old", "s", ClientMeta.NONE));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (st.chabi.refreshCalls.get() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            // In flight and not released: a short wait gives up with the token itself.
            assertThat(st.refresher.newest("rt-old", Duration.ofMillis(50))).isEqualTo("rt-old");
            ExecutorService waiter = Executors.newSingleThreadExecutor();
            try {
                Future<String> n = waiter.submit(() -> st.refresher.newest("rt-old", Duration.ofSeconds(5)));
                Thread.sleep(50);
                release.countDown();
                assertThat(n.get(5, TimeUnit.SECONDS)).isEqualTo("rt-new");
            } finally {
                waiter.shutdownNow();
            }
            f.get(5, TimeUnit.SECONDS);
        } finally {
            release.countDown();
            pool.shutdownNow();
        }
    }

    @Test
    void forgetDropsEverythingOfASession() {
        st.chabi.onRefresh = rt -> st.tokens("rt-new");
        st.refresher.refresh("rt-old", "sess-1", ClientMeta.NONE);
        assertThat(st.refresher.newest("rt-old")).isEqualTo("rt-new");
        st.refresher.forget("sess-1");
        assertThat(st.refresher.newest("rt-old")).isEqualTo("rt-old");
        st.refresher.refresh("rt-old", "sess-1", ClientMeta.NONE);
        assertThat(st.chabi.refreshCalls.get()).isEqualTo(2);
    }

    @Test
    void freshSessionIsNotRefreshed() throws Exception {
        st.mvc.perform(get("/bff/me").cookie(st.session())).andExpect(status().isOk());
        assertThat(st.chabi.refreshCalls.get()).isZero();
    }

    @Test
    void refusedRefreshClearsTheCookie() throws Exception {
        st.chabi.onRefresh = rt -> { throw ChabiError.fromChabi("invalid_refresh_token", "no", null); };
        MvcResult r = st.mvc.perform(get("/bff/me").cookie(expiring()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("invalid_refresh_token"))
                .andReturn();
        assertThat(Stack.setCookie(r, st.cookies.sessionName()).orElseThrow()).contains("Max-Age=0");
    }

    @Test
    void notNowContinuesWhileTheTokenIsValid() throws Exception {
        st.chabi.onRefresh = rt -> { throw ChabiError.fromChabi("rate_limited", "slow down", null); };
        MvcResult r = st.mvc.perform(get("/bff/me").cookie(expiring())).andExpect(status().isOk()).andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
    }

    @Test
    void notNowFailsOnceTheTokenHasExpired() throws Exception {
        st.chabi.onRefresh = rt -> { throw ChabiError.unavailable("down"); };
        Cookie c = st.session(st.keys.tokenWith("exp", st.now() - 1), "rt-old", st.now() - 1, "sess-1");
        MvcResult r = st.mvc.perform(get("/bff/me").cookie(c))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error.code").value("chabi_unavailable"))
                .andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
    }

    @Test
    void refreshWithoutSessionIdCarriesOnWhileTheOldTokenIsValid() throws Exception {
        st.chabi.onRefresh = rt -> new Tokens(st.keys.tokenWith(), 900, "rt-new", 0, "");
        MvcResult r = st.mvc.perform(get("/bff/me").cookie(expiring())).andExpect(status().isOk()).andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
    }

    @Test
    void refreshWithoutSessionIdFailsOnceTheOldTokenHasExpired() throws Exception {
        st.chabi.onRefresh = rt -> new Tokens(st.keys.tokenWith(), 900, "rt-new", 0, "");
        Cookie c = st.session(st.keys.tokenWith("exp", st.now() - 1), "rt-old", st.now() - 1, "sess-1");
        MvcResult r = st.mvc.perform(get("/bff/me").cookie(c)).andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.error.code").value("upstream_error")).andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
    }

    @Test
    void signoutLogsOutWithTheNewestTokenAndForgets() throws Exception {
        st.chabi.onRefresh = rt -> st.tokens("rt-new");
        Cookie old = expiring();
        st.mvc.perform(get("/bff/me").cookie(old)).andExpect(status().isOk());
        st.mvc.perform(post("/bff/signout").cookie(old).header("Origin", Stack.ORIGIN).contentType("application/json"))
                .andExpect(status().isNoContent());
        assertThat(st.chabi.calls).contains("logout rt-new");
        // A copy of the old cookie cannot collect the rotated tokens from memory.
        st.chabi.onRefresh = rt -> { throw ChabiError.fromChabi("refresh_token_reused", "reused", null); };
        st.mvc.perform(get("/bff/me").cookie(old)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("refresh_token_reused"));
    }
}
