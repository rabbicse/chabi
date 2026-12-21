using System.Net;
using ChabiFullstack.Chabi;

namespace ChabiFullstack.Tests;

/// <summary>CONTRACT.md §3, §5 and §8 through the browser API.</summary>
public class BffTests : IDisposable
{
    private readonly AppFactory app = new();
    public void Dispose() => app.Dispose();

    private const string Csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
    private static readonly object Credentials = new { email = "ada@example.com", password = "correct horse" };

    private Task<HttpResponseMessage> Post(string path, object? body = null, string? cookie = null) =>
        app.Client().SendAsync(Http.Request(HttpMethod.Post, path, body, cookie: cookie));

    private string Session(string[]? permissions = null, string[]? roles = null) =>
        $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Access(roles, permissions ?? ["notes:read"]))}";

    private static void AssertNoSecrets(string body, params string[] secrets)
    {
        foreach (var s in secrets)
        {
            Assert.DoesNotContain(s, body);
        }
    }

    [Fact]
    public async Task Info()
    {
        var response = await app.Client().SendAsync(Http.Get("/bff/info"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("""{"stack":"nextjs-dotnet","backend":"dotnet","transport":"rest"}""", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task SignInSetsTheSealedCookieAndReturnsNoTokens()
    {
        var tokens = app.NewTokens("refresh-9");
        app.Chabi.OnLogin = (email, password) =>
        {
            Assert.Equal("ada@example.com", email);
            Assert.Equal("correct horse", password);
            return Task.FromResult(tokens);
        };
        var response = await Post("/bff/signin", Credentials, cookie: $"{AppFactory.CookieName}-mfa={app.MfaCookie()}");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Equal("""{"status":"signed_in"}""", body);

        var lines = response.SetCookies();
        var session = Assert.Single(lines, l => l.StartsWith(AppFactory.CookieName + "="));
        Assert.Matches(@"^chabi-nextjs-dotnet=[A-Za-z0-9_-]+; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax$", session);
        Assert.Contains($"{AppFactory.CookieName}-mfa=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax", lines);
        AssertNoSecrets(string.Join("\n", lines), tokens.AccessToken, "refresh-9");

        var opened = SessionCookies.ParseSession(new Sealer(AppFactory.Secret, Sealer.SessionInfo)
            .Open(AppFactory.CookieName, response.CookieValue(AppFactory.CookieName)!)!);
        Assert.Equal(new SessionPayload(tokens.AccessToken, "refresh-9", app.Clock.Unix + 300, "sess-1"), opened);
    }

    [Fact]
    public async Task SignInWithoutRefreshLifetimeUsesThirtyDays()
    {
        app.Chabi.OnLogin = (_, _) => Task.FromResult(app.NewTokens() with { RefreshExpiresIn = 0 });
        var response = await Post("/bff/signin", Credentials);
        Assert.Contains("Max-Age=2592000;", response.SetCookies()[0]);
    }

    [Fact]
    public async Task MfaRequiredSetsTheMfaCookieAndHidesTheToken()
    {
        app.Chabi.OnLogin = (_, _) => throw new ChabiError("mfa_required", "second factor required",
            new Dictionary<string, string> { ["mfa_token"] = "secret-mfa-token", ["expires_in"] = "600" });
        var response = await Post("/bff/signin", Credentials);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Equal("""{"status":"mfa_required"}""", body);
        var line = Assert.Single(response.SetCookies());
        Assert.Matches(@"^chabi-nextjs-dotnet-mfa=[A-Za-z0-9_-]+; Path=/; Max-Age=300; HttpOnly; SameSite=Lax$", line);
        Assert.DoesNotContain("secret-mfa-token", line);
        var mfa = SessionCookies.ParseMfa(new Sealer(AppFactory.Secret, Sealer.MfaInfo)
            .Open(AppFactory.CookieName + "-mfa", response.CookieValue(AppFactory.CookieName + "-mfa")!)!, app.Clock.Unix);
        Assert.Equal(new MfaPayload("secret-mfa-token", app.Clock.Unix + 300), mfa);
    }

    [Fact]
    public async Task MfaRequiredWithShortLifetime()
    {
        app.Chabi.OnLogin = (_, _) => throw new ChabiError("mfa_required", "x",
            new Dictionary<string, string> { ["mfa_token"] = "t", ["expires_in"] = "120" });
        var response = await Post("/bff/signin", Credentials);
        var mfa = SessionCookies.ParseMfa(new Sealer(AppFactory.Secret, Sealer.MfaInfo)
            .Open(AppFactory.CookieName + "-mfa", response.CookieValue(AppFactory.CookieName + "-mfa")!)!, app.Clock.Unix);
        Assert.Equal(app.Clock.Unix + 120, mfa!.ExpiresAt);
    }

    [Fact]
    public async Task MfaStepSignsIn()
    {
        app.Chabi.OnLoginMfa = (token, code) =>
        {
            Assert.Equal("mfa-1", token);
            Assert.Equal("123456", code);
            return Task.FromResult(app.NewTokens());
        };
        var response = await Post("/bff/signin/mfa", new { code = "123456" }, $"{AppFactory.CookieName}-mfa={app.MfaCookie()}");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(string.IsNullOrEmpty(response.CookieValue(AppFactory.CookieName)));
        Assert.Equal("", response.CookieValue(AppFactory.CookieName + "-mfa"));
    }

    [Fact]
    public async Task MfaStepWithoutCookieOrExpired()
    {
        var none = await Post("/bff/signin/mfa", new { code = "123456" });
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);
        Assert.Equal("invalid_mfa_token", await none.ErrorCode());
        var expired = await Post("/bff/signin/mfa", new { code = "123456" },
            $"{AppFactory.CookieName}-mfa={app.MfaCookie(expiresAt: app.Clock.Unix - 1)}");
        Assert.Equal("invalid_mfa_token", await expired.ErrorCode());
        Assert.Equal("", expired.CookieValue(AppFactory.CookieName + "-mfa"));
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Theory]
    [InlineData("invalid_mfa_code", 401, null)]
    [InlineData("invalid_mfa_token", 401, "")]
    [InlineData("account_locked", 423, "")]
    [InlineData("rate_limited", 429, null)]
    public async Task MfaStepFailuresAndTheMfaCookie(string code, int status, string? cookieAfter)
    {
        app.Chabi.OnLoginMfa = (_, _) => throw new ChabiError(code, "no");
        var response = await Post("/bff/signin/mfa", new { code = "000000" }, $"{AppFactory.CookieName}-mfa={app.MfaCookie()}");
        Assert.Equal(status, (int)response.StatusCode);
        Assert.Equal(code, await response.ErrorCode());
        Assert.Equal(cookieAfter, response.CookieValue(AppFactory.CookieName + "-mfa"));
        Assert.Null(response.CookieValue(AppFactory.CookieName));
    }

    [Fact]
    public async Task ErrorDetailsAreNeverPassedThroughExceptValidation()
    {
        app.Chabi.OnLogin = (_, _) => throw new ChabiError("invalid_credentials", "invalid email or password",
            new Dictionary<string, string> { ["mfa_token"] = "leak" });
        var response = await Post("/bff/signin", Credentials);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("""{"error":{"code":"invalid_credentials","message":"invalid email or password"}}""",
            await response.Content.ReadAsStringAsync());

        app.Chabi.OnLogin = (_, _) => throw new ChabiError("validation_failed", "bad",
            new Dictionary<string, string> { ["email"] = "must be an email" });
        var invalid = await Post("/bff/signin", Credentials);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        var error = (await invalid.Json()).GetProperty("error");
        Assert.Equal("must be an email", error.GetProperty("details").GetProperty("email").GetString());
    }

    [Fact]
    public async Task MfaRequiredOutsideSignInNeverLeaksItsDetails()
    {
        app.Chabi.OnMe = _ => throw new ChabiError("mfa_required", "x",
            new Dictionary<string, string> { ["mfa_token"] = "leak-me" });
        var response = await app.Client().SendAsync(Http.Get("/bff/me", Session()));
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("upstream_error", await response.ErrorCode());
        Assert.DoesNotContain("leak-me", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("rate_limited", 429)]
    [InlineData("account_locked", 423)]
    public async Task RetryAfterFromDetails(string code, int status)
    {
        app.Chabi.OnLogin = (_, _) => throw new ChabiError(code, "wait",
            new Dictionary<string, string> { ["retry_after_seconds"] = "42" });
        var response = await Post("/bff/signin", Credentials);
        Assert.Equal(status, (int)response.StatusCode);
        Assert.Equal("42", response.Headers.GetValues("Retry-After").Single());
        Assert.DoesNotContain("details", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("internal_error", 502, "upstream_error")]
    [InlineData("invalid_query", 502, "upstream_error")]
    [InlineData("something_new", 502, "upstream_error")]
    [InlineData("chabi_unavailable", 503, "chabi_unavailable")]
    [InlineData("email_taken", 409, "email_taken")]
    [InlineData("payload_too_large", 413, "payload_too_large")]
    [InlineData("origin_not_allowed", 403, "origin_not_allowed")]
    public async Task ChabiCodesMapToTheTable(string code, int status, string expected)
    {
        app.Chabi.OnLogin = (_, _) => throw new ChabiError(code, "x");
        var response = await Post("/bff/signin", Credentials);
        Assert.Equal(status, (int)response.StatusCode);
        Assert.Equal(expected, await response.ErrorCode());
    }

    [Fact]
    public async Task SignUpSignsIn()
    {
        RegisterRequest? seen = null;
        app.Chabi.OnRegister = r => { seen = r; return Task.CompletedTask; };
        app.Chabi.OnLogin = (_, _) => Task.FromResult(app.NewTokens());
        var response = await Post("/bff/signup", new { name = "", email = "ada@example.com", password = "pw" });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("""{"status":"signed_in"}""", await response.Content.ReadAsStringAsync());
        Assert.Equal(new RegisterRequest("ada@example.com", "pw", ""), seen);
        Assert.False(string.IsNullOrEmpty(response.CookieValue(AppFactory.CookieName)));
    }

    [Theory]
    [InlineData("invalid_credentials")]
    [InlineData("email_not_verified")]
    [InlineData("mfa_required")]
    [InlineData("account_locked")]
    public async Task SignUpThatCannotSignInSaysCheckEmail(string code)
    {
        app.Chabi.OnLogin = (_, _) => throw new ChabiError(code, "x",
            new Dictionary<string, string> { ["mfa_token"] = "t" });
        var response = await Post("/bff/signup", new { name = "Ada", email = "ada@example.com", password = "pw" });
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal("""{"status":"check_email"}""", await response.Content.ReadAsStringAsync());
        Assert.Empty(response.SetCookies());
    }

    [Fact]
    public async Task SignUpRegisterFailureIsTheError()
    {
        app.Chabi.OnRegister = _ => throw new ChabiError("validation_failed", "bad",
            new Dictionary<string, string> { ["password"] = "too common" });
        var response = await Post("/bff/signup", new { email = "ada@example.com", password = "pw" });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(0, app.Chabi.LoginCalls);
    }

    [Fact]
    public async Task BodyRules()
    {
        var wrongType = await Post("/bff/signin", new { email = 5, password = "x" });
        Assert.Equal(HttpStatusCode.BadRequest, wrongType.StatusCode);
        var error = (await wrongType.Json()).GetProperty("error");
        Assert.Equal("validation_failed", error.GetProperty("code").GetString());
        Assert.True(error.GetProperty("details").TryGetProperty("email", out _));
        Assert.Equal("invalid_json", await (await Post("/bff/signin", "nope")).ErrorCode());
        Assert.Equal("invalid_json", await (await Post("/bff/signin", "")).ErrorCode());
        Assert.Equal("payload_too_large", await (await Post("/bff/signin", new { email = new string('a', 16 * 1024) })).ErrorCode());
        Assert.Equal(0, app.Chabi.AnyCalls);

        string? seenEmail = null;
        app.Chabi.OnLogin = (email, _) => { seenEmail = email; throw new ChabiError("invalid_credentials", "x"); };
        await Post("/bff/signin", new { password = "x", extra = new[] { 1 } });
        Assert.Equal("", seenEmail);
    }

    [Fact]
    public async Task SessionEndpointsNeedACookieThatOpens()
    {
        var none = await app.Client().SendAsync(Http.Get("/bff/me"));
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);
        Assert.Equal("missing_session", await none.ErrorCode());
        Assert.Empty(none.SetCookies());

        var value = app.SessionCookie(app.Tokens.Access());
        var tampered = value[..^2] + (value[^2] == 'A' ? "B" : "A") + value[^1];
        var bad = await app.Client().SendAsync(Http.Get("/bff/me", $"{AppFactory.CookieName}={tampered}"));
        Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        Assert.Equal("missing_session", await bad.ErrorCode());
        Assert.Contains($"{AppFactory.CookieName}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax", bad.SetCookies());

        // Sealed for the MFA cookie's name: does not open as the session cookie.
        var swapped = await app.Client().SendAsync(Http.Get("/bff/me", $"{AppFactory.CookieName}={app.MfaCookie()}"));
        Assert.Equal("missing_session", await swapped.ErrorCode());
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Fact]
    public async Task CookieAccessTokenIsVerified()
    {
        // A valid token for another audience (a mobile app's) inside a well-sealed cookie.
        var other = app.Tokens.Make(app.Tokens.Claims(aud: "mobile-client"));
        var response = await app.Client().SendAsync(Http.Get("/bff/me", $"{AppFactory.CookieName}={app.SessionCookie(other)}"));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("invalid_token", await response.ErrorCode());
        Assert.Equal("", response.CookieValue(AppFactory.CookieName));

        var claims = app.Tokens.Claims();
        claims["exp"] = app.Clock.Unix - 10;
        var expired = await app.Client().SendAsync(Http.Get("/bff/me",
            $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Make(claims), expiresAt: app.Clock.Unix + 100)}"));
        Assert.Equal("token_expired", await expired.ErrorCode());
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Fact]
    public async Task MeUsesChabiAndTheCookieSession()
    {
        string? bearer = null;
        app.Chabi.OnMe = token =>
        {
            bearer = token;
            return Task.FromResult(new Profile("user-1", "ada@example.com", "Ada", ["editor"], ["notes:read", "notes:write"]));
        };
        var access = app.Tokens.Access();
        var response = await app.Client().SendAsync(Http.Get("/bff/me", $"{AppFactory.CookieName}={app.SessionCookie(access)}"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(access, bearer);
        Assert.Equal("""{"sub":"user-1","email":"ada@example.com","name":"Ada","roles":["editor"],"permissions":["notes:read","notes:write"],"session_id":"sess-1"}""",
            await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("invalid_token")]
    [InlineData("unauthenticated")]
    public async Task UserCallRejectedClearsTheCookie(string code)
    {
        app.Chabi.OnMe = _ => throw new ChabiError(code, "revoked");
        var response = await app.Client().SendAsync(Http.Get("/bff/me", Session()));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(code, await response.ErrorCode());
        Assert.Equal("", response.CookieValue(AppFactory.CookieName));
    }

    [Fact]
    public async Task MeLive()
    {
        app.Chabi.OnIntrospect = _ => Task.FromResult(new Introspection(true, "user-1", "ada@example.com", ["reader"], ["notes:read"], "sess-1"));
        var live = await app.Client().SendAsync(Http.Get("/bff/me/live", Session()));
        Assert.Equal("""{"active":true,"sub":"user-1","email":"ada@example.com","roles":["reader"],"permissions":["notes:read"],"session_id":"sess-1"}""",
            await live.Content.ReadAsStringAsync());
        app.Chabi.OnIntrospect = _ => Task.FromResult(new Introspection(false, "", "", [], [], ""));
        var dead = await app.Client().SendAsync(Http.Get("/bff/me/live", Session()));
        Assert.Equal(HttpStatusCode.Unauthorized, dead.StatusCode);
        Assert.Equal("invalid_token", await dead.ErrorCode());
        Assert.Equal("", dead.CookieValue(AppFactory.CookieName));
    }

    [Fact]
    public async Task SessionsListMarksTheCurrentOne()
    {
        app.Chabi.OnSessions = _ => Task.FromResult<IReadOnlyList<ChabiSession>>(
        [
            new("sess-2", "10.0.0.2", "Firefox", "2026-12-09T10:00:05Z"),
            new("sess-1", "10.0.0.1", "Chrome", "2026-12-09T09:00:00Z"),
        ]);
        var response = await app.Client().SendAsync(Http.Get("/bff/sessions", Session()));
        Assert.Equal("""{"items":[{"id":"sess-2","ip":"10.0.0.2","user_agent":"Firefox","created_at":"2026-12-09T10:00:05Z","current":false},{"id":"sess-1","ip":"10.0.0.1","user_agent":"Chrome","created_at":"2026-12-09T09:00:00Z","current":true}]}""",
            await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("bad%20id")]
    [InlineData("a.b")]
    [InlineData("abc%0A")]
    [InlineData("0123456789012345678901234567890123456789012345678901234567890123456789")]
    public async Task RevokeChecksTheIdFormat(string id)
    {
        var response = await app.Client().SendAsync(Http.Request(HttpMethod.Delete, "/bff/sessions/" + id, cookie: Session()));
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("not_found", await response.ErrorCode());
        Assert.Empty(app.Chabi.Revoked);
    }

    [Fact]
    public async Task RevokeAnotherSessionKeepsTheCookie()
    {
        var response = await app.Client().SendAsync(Http.Request(HttpMethod.Delete, "/bff/sessions/sess-2", cookie: Session()));
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(["sess-2"], app.Chabi.Revoked);
        Assert.Null(response.CookieValue(AppFactory.CookieName));
    }

    [Fact]
    public async Task MfaEndpoints()
    {
        var status = await app.Client().SendAsync(Http.Get("/bff/mfa", Session()));
        Assert.Equal("""{"enabled":false,"recovery_codes_left":0}""", await status.Content.ReadAsStringAsync());
        var begin = await Post("/bff/mfa/totp", new { password = "pw" }, Session());
        Assert.Equal("""{"secret":"SECRET","otpauth_uri":"otpauth://totp/x"}""", await begin.Content.ReadAsStringAsync());
        var confirm = await Post("/bff/mfa/totp/confirm", new { code = "123456" }, Session());
        Assert.Equal("""{"recovery_codes":["AAAA-BBBB-CCCC-DDDD"]}""", await confirm.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task NotesThroughTheBrowserApi()
    {
        var reader = Session(["notes:read"], ["reader"]);
        var refused = await Post("/bff/notes", new { text = "x" }, reader);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        var writer = Session(["notes:read", "notes:write"], ["writer"]);
        var created = await Post("/bff/notes", new { text = "x" }, writer);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var reports = await app.Client().SendAsync(Http.Get("/bff/reports", writer));
        Assert.Equal(HttpStatusCode.Forbidden, reports.StatusCode);
        var editor = Session(["notes:read", "notes:write"], ["editor"]);
        Assert.Equal(HttpStatusCode.OK, (await app.Client().SendAsync(Http.Get("/bff/reports", editor))).StatusCode);
    }

    [Fact]
    public async Task UnknownPathAndMethod()
    {
        var unknown = await app.Client().SendAsync(Http.Get("/bff/nope"));
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.Equal("not_found", await unknown.ErrorCode());
        var api = await app.Client().SendAsync(Http.Get("/api/nope"));
        Assert.Equal(HttpStatusCode.NotFound, api.StatusCode);
        Assert.Equal("not_found", await api.ErrorCode());
        var method = await app.Client().SendAsync(Http.Request(HttpMethod.Put, "/bff/notes", new { }));
        Assert.Equal(HttpStatusCode.MethodNotAllowed, method.StatusCode);
        Assert.Equal("method_not_allowed", await method.ErrorCode());
        Assert.Contains("GET", method.Content.Headers.Allow);
        Assert.Contains("POST", method.Content.Headers.Allow);
    }

    [Theory]
    [InlineData("/bff/info", 200)]
    [InlineData("/bff/nope", 404)]
    [InlineData("/api/me", 401)]
    [InlineData("/elsewhere", 404)]
    public async Task SecurityHeaders(string path, int status)
    {
        var response = await app.Client().SendAsync(Http.Get(path));
        Assert.Equal(status, (int)response.StatusCode);
        Assert.Equal(Csp, response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
        Assert.False(response.Headers.Contains("Strict-Transport-Security"));
        Assert.DoesNotContain(response.Headers.Concat(response.Content.Headers), h => h.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task HttpsOriginAddsHstsUpgradeAndSecureHostCookies()
    {
        using var https = new AppFactory(s => s["APP_ORIGIN"] = "https://notes.example.com");
        var info = await https.Client().SendAsync(Http.Get("/bff/info"));
        Assert.Equal(Csp + "; upgrade-insecure-requests", info.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("max-age=63072000; includeSubDomains", info.Headers.GetValues("Strict-Transport-Security").Single());

        https.Chabi.OnLogin = (_, _) => Task.FromResult(https.NewTokens());
        var response = await https.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/signin", Credentials, origin: "https://notes.example.com"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Matches(@"^__Host-chabi-nextjs-dotnet=[A-Za-z0-9_-]+; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure$", response.SetCookies()[0]);
    }

    [Fact]
    public async Task SignOutWithoutCookieClearsBoth()
    {
        var response = await Post("/bff/signout");
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal("", response.CookieValue(AppFactory.CookieName));
        Assert.Equal("", response.CookieValue(AppFactory.CookieName + "-mfa"));
        Assert.Empty(app.Chabi.LoggedOut);
    }

    [Fact]
    public async Task SignOutIgnoresChabiFailure()
    {
        app.Chabi.OnLogout = _ => throw new ChabiError("chabi_unavailable", "down");
        var response = await Post("/bff/signout", cookie: Session());
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(["refresh-1"], app.Chabi.LoggedOut);
    }

    [Fact]
    public async Task SignOutSurvivesChabiTimeout()
    {
        app.Chabi.OnLogout = _ => throw new TaskCanceledException();
        var response = await Post("/bff/signout", cookie: Session());
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal("", response.CookieValue(AppFactory.CookieName));
        Assert.Equal("", response.CookieValue(AppFactory.CookieName + "-mfa"));
    }

    [Fact]
    public async Task SignOutSurvivesAnyException()
    {
        app.Chabi.OnLogout = _ => throw new InvalidOperationException("boom");
        var response = await Post("/bff/signout", cookie: Session());
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal("", response.CookieValue(AppFactory.CookieName));
        Assert.Equal("", response.CookieValue(AppFactory.CookieName + "-mfa"));
    }

    [Fact]
    public async Task SignUpCheckEmailCodesFromRegisterAreErrors()
    {
        app.Chabi.OnRegister = _ => throw new ChabiError("account_locked", "locked");
        var response = await Post("/bff/signup", new { email = "ada@example.com", password = "pw" });
        Assert.NotEqual(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(0, app.Chabi.LoginCalls);
    }

    [Fact]
    public async Task SignInWithoutSessionIdIsUpstreamErrorAndSetsNoCookie()
    {
        app.Chabi.OnLogin = (_, _) => Task.FromResult(app.NewTokens() with { SessionId = "" });
        var response = await Post("/bff/signin", Credentials);
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("upstream_error", await response.ErrorCode());
        Assert.Empty(response.SetCookies());
    }

    [Fact]
    public async Task MfaSignInWithoutSessionIdIsUpstreamErrorAndSetsNoCookie()
    {
        app.Chabi.OnLoginMfa = (_, _) => Task.FromResult(app.NewTokens() with { SessionId = "" });
        var response = await Post("/bff/signin/mfa", new { code = "123456" }, $"{AppFactory.CookieName}-mfa={app.MfaCookie()}");
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("upstream_error", await response.ErrorCode());
        Assert.Null(response.CookieValue(AppFactory.CookieName));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-5")]
    [InlineData("soon")]
    [InlineData("")]
    public async Task MfaRequiredWithNonPositiveLifetimeIsUpstreamError(string expiresIn)
    {
        app.Chabi.OnLogin = (_, _) => throw new ChabiError("mfa_required", "x",
            new Dictionary<string, string> { ["mfa_token"] = "secret-mfa-token", ["expires_in"] = expiresIn });
        var response = await Post("/bff/signin", Credentials);
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("upstream_error", await response.ErrorCode());
        Assert.Null(response.CookieValue(AppFactory.CookieName + "-mfa"));
    }

    [Fact]
    public async Task LogsCarryNoPasswordsOrTokens()
    {
        var tokens = app.NewTokens("refresh-secret-9");
        app.Chabi.OnLogin = (_, _) => Task.FromResult(tokens);
        var signin = await Post("/bff/signin", new { email = "ada@example.com", password = "pw-secret-7" });
        Assert.Equal(HttpStatusCode.OK, signin.StatusCode);
        app.Chabi.OnLogin = (_, _) => throw new ChabiError("mfa_required", "x",
            new Dictionary<string, string> { ["mfa_token"] = "mfa-secret-5", ["expires_in"] = "300" });
        await Post("/bff/signin", new { email = "ada@example.com", password = "pw-secret-7" });
        app.Chabi.OnLogout = _ => throw new ChabiError("chabi_unavailable", "down refresh-secret-9");
        await Post("/bff/signout", cookie: $"{AppFactory.CookieName}={app.SessionCookie(tokens.AccessToken, refresh: "refresh-secret-9")}");
        app.Chabi.OnMe = _ => throw new InvalidOperationException("bug");
        await app.Client().SendAsync(Http.Get("/bff/me", Session()));
        var log = string.Join("\n", app.Logs);
        Assert.NotEmpty(app.Logs);
        foreach (var secret in new[] { "pw-secret-7", "refresh-secret-9", "mfa-secret-5", tokens.AccessToken })
        {
            Assert.DoesNotContain(secret, log);
        }
    }

    [Fact]
    public async Task UnexpectedErrorIsInternalErrorJson()
    {
        app.Chabi.OnMe = _ => throw new InvalidOperationException("bug");
        var response = await app.Client().SendAsync(Http.Get("/bff/me", Session()));
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("internal_error", await response.ErrorCode());
        Assert.Equal(Csp, response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.DoesNotContain("bug", await response.Content.ReadAsStringAsync());
    }
}
