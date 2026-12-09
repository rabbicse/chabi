using System.Net;
using System.Net.Http.Headers;

namespace ChabiFullstack.Tests;

/// <summary>CONTRACT.md §4.3 and §6: each token check, one test per rule.</summary>
public class BearerTests : IDisposable
{
    private readonly AppFactory app = new(s => s["API_AUDIENCES"] = "bff-client, mobile-client");
    public void Dispose() => app.Dispose();

    private async Task<HttpResponseMessage> Me(string? token) =>
        await app.Client().SendAsync(Http.Get("/api/me", bearer: token));

    private async Task AssertRefused(string token, string code = "invalid_token")
    {
        var response = await Me(token);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(code, await response.ErrorCode());
        Assert.Equal($"Bearer error=\"{code}\"", response.Headers.WwwAuthenticate.ToString());
    }

    [Fact]
    public async Task ValidTokenAnswersFromClaims()
    {
        var response = await Me(app.Tokens.Access(["reader"], ["notes:read"]));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Json();
        Assert.Equal("user-1", body.GetProperty("sub").GetString());
        Assert.Equal("ada@example.com", body.GetProperty("email").GetString());
        Assert.Equal("sess-1", body.GetProperty("session_id").GetString());
        Assert.Equal("reader", body.GetProperty("roles")[0].GetString());
        Assert.Equal("notes:read", body.GetProperty("permissions")[0].GetString());
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
        Assert.Empty(app.Chabi.Metas); // no Chabi call except the key set
    }

    [Fact]
    public async Task MissingOrOtherSchemeIsMissingToken()
    {
        await AssertRefusedRequest(Http.Get("/api/me"), "missing_token");
        var basic = Http.Get("/api/me");
        basic.Headers.Authorization = new AuthenticationHeaderValue("Basic", "eDp5");
        await AssertRefusedRequest(basic, "missing_token");
        var empty = Http.Get("/api/me");
        empty.Headers.TryAddWithoutValidation("Authorization", "Bearer ");
        await AssertRefusedRequest(empty, "missing_token");
        // A session cookie is ignored by /api.
        await AssertRefusedRequest(Http.Get("/api/me", cookie: $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Access())}"), "missing_token");
    }

    private async Task AssertRefusedRequest(HttpRequestMessage request, string code)
    {
        var response = await app.Client().SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(code, await response.ErrorCode());
        Assert.Equal($"Bearer error=\"{code}\"", response.Headers.WwwAuthenticate.ToString());
    }

    [Fact]
    public async Task SchemeIsCaseInsensitive()
    {
        var request = Http.Get("/api/me");
        request.Headers.TryAddWithoutValidation("Authorization", "bEaReR " + app.Tokens.Access());
        Assert.Equal(HttpStatusCode.OK, (await app.Client().SendAsync(request)).StatusCode);
    }

    // Rule 1: the header's alg is the pinned one.
    [Fact]
    public async Task OtherAlgorithmIsRefused()
    {
        await AssertRefused(app.Tokens.Make(app.Tokens.Claims(), alg: "RS256"));
        await AssertRefused(app.Tokens.Make(app.Tokens.Claims(), alg: "none"));
    }

    // Rule 1: kid is a non-empty string.
    [Fact]
    public async Task MissingKidIsRefused()
    {
        await AssertRefused(app.Tokens.Make(app.Tokens.Claims(), kid: null));
        await AssertRefused(app.Tokens.Make(app.Tokens.Claims(), kid: ""));
    }

    // Rule 2: the key's alg in the key set must be the pinned algorithm.
    [Fact]
    public async Task KeyPublishedForAnotherAlgorithmIsNotUsed()
    {
        app.Tokens.ExtraKeys.Add(("key-256", app.Tokens.OtherKey, "RS256"));
        await AssertRefused(app.Tokens.Make(app.Tokens.Claims(), kid: "key-256", key: app.Tokens.OtherKey));
    }

    // Rule 3: the signature verifies with the key named by kid.
    [Fact]
    public async Task BadSignatureIsRefused()
    {
        await AssertRefused(app.Tokens.Make(app.Tokens.Claims(), key: app.Tokens.OtherKey));
        var good = app.Tokens.Access();
        var parts = good.Split('.');
        var forged = app.Tokens.Make(app.Tokens.Claims(permissions: ["notes:write"])).Split('.');
        await AssertRefused($"{parts[0]}.{forged[1]}.{parts[2]}");
    }

    // Rule 4: exp present, now < exp + 5 s; nbf - 5 s <= now.
    [Fact]
    public async Task ExpiredTokenIsTokenExpired()
    {
        var claims = app.Tokens.Claims();
        claims["exp"] = app.Clock.Unix - 6;
        await AssertRefused(app.Tokens.Make(claims), "token_expired");
        claims["exp"] = app.Clock.Unix - 4; // within the 5 seconds of leeway
        Assert.Equal(HttpStatusCode.OK, (await Me(app.Tokens.Make(claims))).StatusCode);
    }

    [Fact]
    public async Task MissingExpIsRefused()
    {
        var claims = app.Tokens.Claims();
        claims["exp"] = null;
        await AssertRefused(app.Tokens.Make(claims));
    }

    [Fact]
    public async Task NotYetValidIsRefused()
    {
        var claims = app.Tokens.Claims();
        claims["nbf"] = app.Clock.Unix + 6;
        await AssertRefused(app.Tokens.Make(claims));
        claims["nbf"] = app.Clock.Unix + 4;
        Assert.Equal(HttpStatusCode.OK, (await Me(app.Tokens.Make(claims))).StatusCode);
    }

    // Rule 5: iss equals CHABI_ISSUER exactly.
    [Fact]
    public async Task OtherIssuerIsRefused()
    {
        var claims = app.Tokens.Claims();
        claims["iss"] = "http://evil.example";
        await AssertRefused(app.Tokens.Make(claims));
        claims["iss"] = TokenFactory.Issuer + "/";
        await AssertRefused(app.Tokens.Make(claims));
    }

    // Rule 6: aud contains an entry of API_AUDIENCES.
    [Fact]
    public async Task AudienceComesFromApiAudiences()
    {
        Assert.Equal(HttpStatusCode.OK, (await Me(app.Tokens.Make(app.Tokens.Claims(aud: "mobile-client")))).StatusCode);
        var claims = app.Tokens.Claims();
        claims["aud"] = new[] { "other", "mobile-client" };
        Assert.Equal(HttpStatusCode.OK, (await Me(app.Tokens.Make(claims))).StatusCode);
        await AssertRefused(app.Tokens.Make(app.Tokens.Claims(aud: "other-client")));
        await AssertRefused(app.Tokens.Make(app.Tokens.Claims(aud: "mobile-client/")));
        claims["aud"] = null;
        await AssertRefused(app.Tokens.Make(claims));
    }

    [Fact]
    public async Task DefaultAudienceIsTheClientIdOnly()
    {
        using var only = new AppFactory();
        var mobile = only.Tokens.Make(only.Tokens.Claims(aud: "mobile-client"));
        var response = await only.Client().SendAsync(Http.Get("/api/me", bearer: mobile));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var own = await only.Client().SendAsync(Http.Get("/api/me", bearer: only.Tokens.Access()));
        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
    }

    // Rule 7: token_use is "access"; ID tokens are refused.
    [Fact]
    public async Task IdTokenIsRefused()
    {
        var claims = app.Tokens.Claims();
        claims["token_use"] = "id";
        await AssertRefused(app.Tokens.Make(claims));
        claims["token_use"] = null;
        await AssertRefused(app.Tokens.Make(claims));
    }

    // Rule 8: sub and sid are non-empty strings.
    [Theory]
    [InlineData("sub")]
    [InlineData("sid")]
    public async Task SubjectAndSessionAreRequired(string claim)
    {
        var claims = app.Tokens.Claims();
        claims[claim] = null;
        await AssertRefused(app.Tokens.Make(claims));
        claims[claim] = "";
        await AssertRefused(app.Tokens.Make(claims));
        claims[claim] = 7;
        await AssertRefused(app.Tokens.Make(claims));
    }

    [Fact]
    public async Task KeySetUnreachableIsChabiUnavailable()
    {
        app.Jwks.Fail = true;
        var response = await Me(app.Tokens.Access());
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("chabi_unavailable", await response.ErrorCode());
    }
}
