using System.Net;
using ChabiFullstack.Chabi;

namespace ChabiFullstack.Tests;

/// <summary>CONTRACT.md §4.2: refresh merged per refresh token, remembered for 10 seconds.</summary>
public class RefreshTests : IDisposable
{
    private readonly AppFactory app = new();
    public void Dispose() => app.Dispose();

    private string ExpiringCookie(string refresh = "refresh-1", long? expiresAt = null) =>
        $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Access(), refresh, expiresAt ?? app.Clock.Unix + 10)}";

    private Task<HttpResponseMessage> Me(string cookie) => app.Client().SendAsync(Http.Get("/bff/me", cookie: cookie));

    [Fact]
    public async Task SixConcurrentRequestsMakeOneRefreshCall()
    {
        var fresh = app.NewTokens();
        app.Chabi.OnRefresh = async token =>
        {
            Assert.Equal("refresh-1", token);
            await Task.Delay(500); // long enough for all six requests to arrive
            return fresh;
        };
        var cookie = ExpiringCookie();
        var responses = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Me(cookie)));
        Assert.Equal(1, app.Chabi.RefreshCalls);
        foreach (var response in responses)
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.False(string.IsNullOrEmpty(response.CookieValue(AppFactory.CookieName)));
        }
        // Every response carries the new tokens.
        var value = responses[3].CookieValue(AppFactory.CookieName)!;
        var opened = SessionCookies.ParseSession(new Sealer(AppFactory.Secret, Sealer.SessionInfo).Open(AppFactory.CookieName, value)!);
        Assert.Equal("refresh-2", opened!.RefreshToken);
        Assert.Equal(fresh.AccessToken, opened.AccessToken);
        Assert.Equal(app.Clock.Unix + 300, opened.ExpiresAt);
        Assert.Equal("sess-1", opened.SessionId);
    }

    [Fact]
    public async Task FreshCookieIsNotRefreshed()
    {
        var response = await Me(ExpiringCookie(expiresAt: app.Clock.Unix + 30));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(0, app.Chabi.RefreshCalls);
        Assert.Null(response.CookieValue(AppFactory.CookieName));
    }

    [Fact]
    public async Task ResultIsRememberedForTenSeconds()
    {
        app.Chabi.OnRefresh = _ => Task.FromResult(app.NewTokens());
        var cookie = ExpiringCookie();
        Assert.Equal(HttpStatusCode.OK, (await Me(cookie)).StatusCode);
        app.Clock.Advance(TimeSpan.FromSeconds(9));
        var copy = await Me(cookie);
        Assert.Equal(HttpStatusCode.OK, copy.StatusCode);
        Assert.Equal(1, app.Chabi.RefreshCalls);
        Assert.False(string.IsNullOrEmpty(copy.CookieValue(AppFactory.CookieName)));
        app.Clock.Advance(TimeSpan.FromSeconds(2));
        app.Chabi.OnRefresh = _ => throw new ChabiError("refresh_token_reused", "reused");
        var late = await Me(ExpiringCookie(expiresAt: app.Clock.Unix + 10));
        Assert.Equal(2, app.Chabi.RefreshCalls);
        Assert.Equal(HttpStatusCode.Unauthorized, late.StatusCode);
        Assert.Equal("refresh_token_reused", await late.ErrorCode());
    }

    [Theory]
    [InlineData("invalid_refresh_token", 401)]
    [InlineData("refresh_token_reused", 401)]
    [InlineData("invalid_client", 401)]
    [InlineData("account_disabled", 403)]
    [InlineData("validation_failed", 400)]
    public async Task RefusedClearsTheCookieAndIsRemembered(string code, int status)
    {
        app.Chabi.OnRefresh = _ => throw new ChabiError(code, "no");
        var cookie = ExpiringCookie();
        var response = await Me(cookie);
        Assert.Equal(status, (int)response.StatusCode);
        Assert.Equal(code, await response.ErrorCode());
        Assert.Equal("", response.CookieValue(AppFactory.CookieName));
        await Me(cookie);
        Assert.Equal(1, app.Chabi.RefreshCalls);
    }

    [Theory]
    [InlineData("rate_limited", 429)]
    [InlineData("chabi_unavailable", 503)]
    [InlineData("upstream_error", 502)]
    public async Task NotNowContinuesWhileTheTokenLastsAndIsForgotten(string code, int status)
    {
        app.Chabi.OnRefresh = _ => throw new ChabiError(code, "later");
        var stillValid = await Me(ExpiringCookie());
        Assert.Equal(HttpStatusCode.OK, stillValid.StatusCode);
        Assert.Null(stillValid.CookieValue(AppFactory.CookieName));

        var expired = await Me(ExpiringCookie(expiresAt: app.Clock.Unix));
        Assert.Equal(status, (int)expired.StatusCode);
        Assert.Equal(code, await expired.ErrorCode());
        Assert.Null(expired.CookieValue(AppFactory.CookieName));
        Assert.Equal(2, app.Chabi.RefreshCalls); // a transient failure is not remembered
    }

    [Fact]
    public async Task SignOutLogsOutWithTheNewestTokenAndForgetsTheSession()
    {
        app.Chabi.OnRefresh = _ => Task.FromResult(app.NewTokens());
        var cookie = ExpiringCookie();
        Assert.Equal(HttpStatusCode.OK, (await Me(cookie)).StatusCode);

        var signout = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/signout", cookie: cookie));
        Assert.Equal(HttpStatusCode.NoContent, signout.StatusCode);
        Assert.Equal(["refresh-2"], app.Chabi.LoggedOut);
        Assert.Equal("", signout.CookieValue(AppFactory.CookieName));
        Assert.Equal("", signout.CookieValue(AppFactory.CookieName + "-mfa"));

        // A copy of the old cookie cannot collect the rotated tokens from memory.
        app.Chabi.OnRefresh = _ => throw new ChabiError("refresh_token_reused", "reused");
        var copy = await Me(cookie);
        Assert.Equal(HttpStatusCode.Unauthorized, copy.StatusCode);
        Assert.Equal(2, app.Chabi.RefreshCalls);
    }

    [Fact]
    public async Task SignOutForgetsTheRefreshEntryWhenLogoutThrows()
    {
        app.Chabi.OnRefresh = _ => Task.FromResult(app.NewTokens());
        app.Chabi.OnLogout = _ => throw new TaskCanceledException();
        var cookie = ExpiringCookie();
        Assert.Equal(HttpStatusCode.OK, (await Me(cookie)).StatusCode);
        var signout = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/signout", cookie: cookie));
        Assert.Equal(HttpStatusCode.NoContent, signout.StatusCode);
        app.Chabi.OnRefresh = _ => throw new ChabiError("refresh_token_reused", "reused");
        var copy = await Me(cookie);
        Assert.Equal(HttpStatusCode.Unauthorized, copy.StatusCode);
        Assert.Equal(2, app.Chabi.RefreshCalls);
    }

    [Fact]
    public async Task RefreshWithoutSessionIdWhileAccessTokenIsValidCarriesOnWithNoNewCookie()
    {
        app.Chabi.OnRefresh = _ => Task.FromResult(app.NewTokens() with { SessionId = "" });
        var response = await Me(ExpiringCookie());
        // The old access token is still good, so the request carries on; the answer is not stored.
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(response.CookieValue(AppFactory.CookieName));
        Assert.Equal(1, app.Chabi.RefreshCalls);
    }

    [Fact]
    public async Task RefreshWithoutSessionIdAfterAccessTokenExpiryIsUpstreamErrorAndLeavesTheCookie()
    {
        app.Chabi.OnRefresh = _ => Task.FromResult(app.NewTokens() with { SessionId = "" });
        var cookie = $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Access(), "refresh-1", app.Clock.Unix - 1)}";
        var response = await Me(cookie);
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("upstream_error", await response.ErrorCode());
        Assert.Empty(response.SetCookies());
    }

    [Fact]
    public async Task RevokingOwnSessionForgetsIt()
    {
        app.Chabi.OnRefresh = _ => Task.FromResult(app.NewTokens());
        var cookie = ExpiringCookie();
        Assert.Equal(HttpStatusCode.OK, (await Me(cookie)).StatusCode);
        var revoke = await app.Client().SendAsync(Http.Request(HttpMethod.Delete, "/bff/sessions/sess-1", cookie: cookie));
        Assert.Equal(HttpStatusCode.NoContent, revoke.StatusCode);
        Assert.Equal("", revoke.CookieValue(AppFactory.CookieName));
        app.Chabi.OnRefresh = _ => throw new ChabiError("refresh_token_reused", "reused");
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(cookie)).StatusCode);
    }

    [Fact]
    public void RefresherKeysBySha256NotTheToken()
    {
        var refresher = new Refresher(app.Clock);
        var key = Refresher.KeyOf("refresh-1");
        Assert.Equal(64, key.Length);
        Assert.DoesNotContain("refresh-1", key);
    }

    [Fact]
    public async Task MapHoldsOnlyTheLastTenSecondsAndInFlight()
    {
        var chabi = new FakeChabi { OnRefresh = t => Task.FromResult(new Tokens("a", 300, t + "-next", 0, "s")) };
        var refresher = new Refresher(app.Clock);
        for (var i = 0; i < 9; i++)
        {
            await refresher.RefreshAsync(chabi, "rt-" + i, "s", ClientMeta.None);
        }
        Assert.Equal(9, refresher.Count);
        app.Clock.Advance(TimeSpan.FromSeconds(10));
        await refresher.RefreshAsync(chabi, "rt-new", "s", ClientMeta.None); // sweeps before its lookup
        Assert.Equal(1, refresher.Count);

        var gate = new TaskCompletionSource<Tokens>();
        chabi.OnRefresh = _ => gate.Task;
        var inFlight = refresher.RefreshAsync(chabi, "rt-slow", "s", ClientMeta.None);
        app.Clock.Advance(TimeSpan.FromSeconds(30));
        refresher.SweepNow();
        Assert.Equal(1, refresher.Count); // the in-flight one stays, the finished one is gone
        gate.SetResult(new Tokens("a", 300, "x", 0, "s"));
        await inFlight;
    }

    [Fact]
    public async Task IdleBackendStillSweeps()
    {
        var chabi = new FakeChabi { OnRefresh = _ => Task.FromResult(new Tokens("a", 300, "b", 0, "s")) };
        var refresher = new Refresher(app.Clock);
        await refresher.RefreshAsync(chabi, "rt-1", "s", ClientMeta.None);
        using var stop = new CancellationTokenSource();
        var loop = refresher.SweepEveryAsync(TimeSpan.FromMilliseconds(20), stop.Token);
        app.Clock.Advance(TimeSpan.FromSeconds(11));
        for (var i = 0; i < 200 && refresher.Count > 0; i++)
        {
            await Task.Delay(10);
        }
        Assert.Equal(0, refresher.Count);
        stop.Cancel();
        await loop;
    }

    [Fact]
    public async Task SignOutDuringARefreshLogsOutWithItsResult()
    {
        var gate = new TaskCompletionSource<Tokens>();
        app.Chabi.OnRefresh = _ => gate.Task;
        var cookie = ExpiringCookie();
        var me = Me(cookie);
        while (app.Chabi.RefreshCalls == 0)
        {
            await Task.Delay(5);
        }
        var signout = app.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/signout", cookie: cookie));
        await Task.Delay(100);
        Assert.False(signout.IsCompleted); // waits for the refresh in flight
        gate.SetResult(app.NewTokens("refresh-rotated"));
        Assert.Equal(HttpStatusCode.NoContent, (await signout).StatusCode);
        await me;
        Assert.Equal(["refresh-rotated"], app.Chabi.LoggedOut);
    }
}
