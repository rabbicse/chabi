using System.Security.Cryptography;
using System.Text;
using ChabiFullstack.Chabi;

namespace ChabiFullstack;

/// <summary>New tokens and the access token's expiry, computed when they arrived.</summary>
public sealed record Refreshed(Tokens Tokens, long ExpiresAt);

/// <summary>
/// Merged refresh (CONTRACT.md §4.2). One Chabi call per refresh token however many requests
/// carry it: requests whose token is in flight wait for that call and take its result. A
/// successful or refused result is remembered for 10 seconds so requests still carrying the
/// old cookie get the same answer; a transient failure is forgotten at once. Keys are
/// SHA-256 of the refresh token, so the map never holds a token as a key. Per process: with
/// several instances, use sticky sessions or a shared store.
/// </summary>
public sealed class Refresher(TimeProvider clock)
{
    public static readonly TimeSpan Remember = TimeSpan.FromSeconds(10);

    private sealed class Entry(string sessionId)
    {
        public TaskCompletionSource<Refreshed> Result { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public string SessionId { get; } = sessionId;
        public DateTimeOffset? Finished { get; set; }
    }

    private readonly object gate = new();
    private readonly Dictionary<string, Entry> entries = new();

    public static string KeyOf(string refreshToken) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(refreshToken)));

    /// <summary>Refreshes once per refresh token; throws the call's <see cref="ChabiError"/>.</summary>
    public Task<Refreshed> RefreshAsync(IChabiClient chabi, string refreshToken, string sessionId, ClientMeta meta)
    {
        var key = KeyOf(refreshToken);
        Entry entry;
        lock (gate)
        {
            Sweep();
            if (entries.TryGetValue(key, out var existing))
            {
                return existing.Result.Task;
            }
            entry = new Entry(sessionId);
            entries[key] = entry;
        }
        _ = Run(chabi, refreshToken, meta, key, entry);
        return entry.Result.Task;
    }

    private async Task Run(IChabiClient chabi, string refreshToken, ClientMeta meta, string key, Entry entry)
    {
        try
        {
            // Not the request's cancellation token: other requests wait for this call too.
            var tokens = await chabi.RefreshAsync(refreshToken, meta, CancellationToken.None);
            if (string.IsNullOrEmpty(tokens.SessionId))
            {
                throw ChabiError.BadAnswer("Chabi returned tokens without a session id");
            }
            var refreshed = new Refreshed(tokens, clock.GetUtcNow().ToUnixTimeSeconds() + tokens.ExpiresIn);
            Finish(entry);
            entry.Result.SetResult(refreshed);
        }
        catch (ChabiError e) when (e.RefusesRefresh)
        {
            Finish(entry);
            entry.Result.SetException(e);
        }
        catch (Exception e)
        {
            lock (gate)
            {
                if (entries.TryGetValue(key, out var current) && current == entry)
                {
                    entries.Remove(key);
                }
            }
            entry.Result.SetException(e as ChabiError ?? ChabiError.NotReachable("refresh failed", e));
        }
    }

    private void Finish(Entry entry)
    {
        lock (gate)
        {
            entry.Finished = clock.GetUtcNow();
        }
    }

    /// <summary>
    /// The newest refresh token known for a cookie's token: if a refresh of it is in flight,
    /// waits for it (or until <paramref name="ct"/> ends); otherwise the remembered successful
    /// result's token, else the token itself.
    /// </summary>
    public async Task<string> NewestAsync(string refreshToken, CancellationToken ct)
    {
        Task<Refreshed> pending;
        lock (gate)
        {
            Sweep();
            if (!entries.TryGetValue(KeyOf(refreshToken), out var e))
            {
                return refreshToken;
            }
            pending = e.Result.Task;
        }
        try
        {
            return (await pending.WaitAsync(ct)).Tokens.RefreshToken;
        }
        catch (Exception e) when (e is ChabiError or OperationCanceledException or TimeoutException)
        {
            return refreshToken;
        }
    }

    /// <summary>Drops every entry of a session, so a copy of its cookie cannot collect rotated tokens.</summary>
    public void Forget(string sessionId)
    {
        lock (gate)
        {
            foreach (var key in entries.Where(e => e.Value.SessionId == sessionId).Select(e => e.Key).ToList())
            {
                entries.Remove(key);
            }
        }
    }

    /// <summary>Entries in the map (finished in the last 10 s, or in flight).</summary>
    internal int Count
    {
        get
        {
            lock (gate)
            {
                return entries.Count;
            }
        }
    }

    /// <summary>Removes every finished entry older than 10 s; never an in-flight one.</summary>
    public void SweepNow()
    {
        lock (gate)
        {
            Sweep();
        }
    }

    /// <summary>
    /// Sweeps every <paramref name="interval"/> until <paramref name="ct"/> ends, so an idle
    /// backend still lets refresh tokens leave memory: at most 10 s after their refresh ended,
    /// plus one interval.
    /// </summary>
    public async Task SweepEveryAsync(TimeSpan interval, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(interval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                SweepNow();
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    // Called under the lock on every RefreshAsync and NewestAsync, before the lookup: the map
    // never holds more than the refreshes finished in the last 10 s plus those in flight.
    private void Sweep()
    {
        var now = clock.GetUtcNow();
        foreach (var key in entries.Where(e => e.Value.Finished is { } f && now - f >= Remember).Select(e => e.Key).ToList())
        {
            entries.Remove(key);
        }
    }
}

/// <summary>Runs <see cref="Refresher.SweepEveryAsync"/> every 10 s for the life of the process.</summary>
public sealed class RefreshSweeper(Refresher refresher) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        refresher.SweepEveryAsync(Refresher.Remember, stoppingToken);
}
