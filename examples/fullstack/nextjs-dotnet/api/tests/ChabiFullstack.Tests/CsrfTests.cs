using System.Net;

namespace ChabiFullstack.Tests;

public class CsrfTests : IDisposable
{
    private readonly AppFactory app = new();
    public void Dispose() => app.Dispose();

    private static readonly object SignIn = new { email = "ada@example.com", password = "pw" };

    public static TheoryData<string?> BadOrigins() =>
    [
        null,
        "null",
        "http://evil.example",
        "https://localhost:3002",
        "http://localhost:3003",
        "http://localhost:3002/",
        "http://localhost:3002.evil.example",
        "http://localhost",
        "HTTP://LOCALHOST:3002",
        "http://localhost:3002, http://localhost:3002",
    ];

    [Theory]
    [MemberData(nameof(BadOrigins))]
    public async Task OriginMustBeTheAppOrigin(string? origin)
    {
        var response = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/signin", SignIn, origin: origin,
            cookie: $"{AppFactory.CookieName}-mfa={app.MfaCookie()}"));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("forbidden_origin", await response.ErrorCode());
        Assert.Empty(response.SetCookies());
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("text/plain")]
    [InlineData("application/x-www-form-urlencoded")]
    [InlineData("multipart/form-data; boundary=x")]
    [InlineData("application/jsonx")]
    [InlineData("application/json-patch+json")]
    public async Task ContentTypeMustBeJson(string? contentType)
    {
        var response = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/signin", SignIn, contentType: contentType));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("forbidden_origin", await response.ErrorCode());
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Theory]
    [InlineData("application/json")]
    [InlineData("application/json; charset=utf-8")]
    [InlineData("Application/JSON")]
    public async Task JsonFromTheAppOriginPasses(string contentType)
    {
        var response = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/signin", SignIn, contentType: contentType));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("invalid_credentials", await response.ErrorCode());
        Assert.Equal(1, app.Chabi.LoginCalls);
    }

    [Fact]
    public async Task BodilessRequestsAreCheckedToo()
    {
        var signout = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/signout", origin: null, contentType: null));
        Assert.Equal(HttpStatusCode.Forbidden, signout.StatusCode);
        var delete = await app.Client().SendAsync(Http.Request(HttpMethod.Delete, "/bff/notes/0123456789abcdef", contentType: null));
        Assert.Equal(HttpStatusCode.Forbidden, delete.StatusCode);
        var ok = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/signout"));
        Assert.Equal(HttpStatusCode.NoContent, ok.StatusCode);
    }

    [Fact]
    public async Task CheckedBeforeRoutingAndCaseInsensitivePaths()
    {
        var unknown = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/bff/nope", new { }, origin: "http://evil.example"));
        Assert.Equal(HttpStatusCode.Forbidden, unknown.StatusCode);
        var upper = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/BFF/signin", SignIn, origin: "http://evil.example"));
        Assert.Contains((int)upper.StatusCode, new[] { 403, 404 });
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Fact]
    public async Task EncodedPathsAreCheckedLikeDecodedOnes()
    {
        var encoded = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/%62ff/signin", SignIn, origin: "http://evil.example", contentType: "text/plain"));
        Assert.Equal(HttpStatusCode.Forbidden, encoded.StatusCode);
        Assert.Equal(0, app.Chabi.AnyCalls);
        var api = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/%61pi/notes", new { }, origin: "http://evil.example"));
        Assert.NotEqual(HttpStatusCode.Forbidden, api.StatusCode);
    }

    [Fact]
    public async Task EncodedBffPathWithValidOriginNeverReachesSignIn()
    {
        var request = Http.Request(HttpMethod.Post, "/bff/signin", SignIn);
        request.Headers.TryAddWithoutValidation("X-Test-Raw-Target", "/%62ff/signin");
        var response = await app.Client().SendAsync(request);
        Assert.Contains((int)response.StatusCode, new[] { 403, 404, 405 });
        Assert.Empty(response.SetCookies());
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Theory]
    [InlineData("GET", "/bff/me/")]
    [InlineData("POST", "/bff/signin/")]
    [InlineData("GET", "/%61pi/me")]
    [InlineData("GET", "/api;x/me")]
    [InlineData("GET", "/API/me")]
    [InlineData("DELETE", "/bff/sessions/")]
    public async Task ApiBoundSpellingsThatAreNotTheExactRouteAre404(string method, string raw)
    {
        var cookie = $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Access())}";
        var request = Http.Request(new HttpMethod(method), "/bff/signin", method == "GET" ? null : SignIn, cookie: cookie);
        request.Headers.TryAddWithoutValidation("X-Test-Raw-Target", raw);
        var response = await app.Client().SendAsync(request);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(response.SetCookies());
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Theory]
    [InlineData("/bff/sessions/abc%0A")]
    [InlineData("/bff/sessions/aaaaaaaaaaaaaaaaaaaa%0A")]
    [InlineData("/bff/sessions/a%20b!")]
    public async Task SessionIdWithEscapesIsA404WithoutACallToChabi(string raw)
    {
        var cookie = $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Access())}";
        var request = Http.Request(HttpMethod.Delete, raw, cookie: cookie);
        request.Headers.TryAddWithoutValidation("X-Test-Raw-Target", raw);
        var response = await app.Client().SendAsync(request);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Theory]
    [InlineData("/bff/./signin")]
    [InlineData("/x/../bff/signin")]
    [InlineData("//bff/signin")]
    [InlineData("/bff/signin;x")]
    [InlineData("/BFF/signin")]
    [InlineData("/%62ff/signin")]
    [InlineData("/bff//signin")]
    [InlineData("/bff/signin/..")]
    [InlineData("/bff/signinx")] // differs from Request.Path with no special character
    public async Task NonCanonicalRawPathsNeverReachSignIn(string raw)
    {
        var request = Http.Request(HttpMethod.Post, "/bff/signin", SignIn);
        request.Headers.TryAddWithoutValidation("X-Test-Raw-Target", raw);
        var response = await app.Client().SendAsync(request);
        Assert.Contains((int)response.StatusCode, new[] { 403, 404, 405 });
        Assert.Empty(response.SetCookies());
        Assert.Equal(0, app.Chabi.AnyCalls);
        // The 403 and 404 answers carry the security headers too.
        Assert.True(response.Headers.Contains("Content-Security-Policy"));
    }

    [Theory]
    [InlineData("http://localhost/bff/signin")]
    [InlineData("*")]
    public async Task NonOriginFormTargetForAnApiPathIsRefused(string raw)
    {
        var request = Http.Request(HttpMethod.Post, "/bff/signin", SignIn);
        request.Headers.TryAddWithoutValidation("X-Test-Raw-Target", raw);
        var response = await app.Client().SendAsync(request);
        Assert.Contains((int)response.StatusCode, new[] { 400, 404 });
        Assert.Empty(response.SetCookies());
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Fact]
    public async Task EmptyRawTargetFallsBackToTheDecodedPath()
    {
        // No raw target at all (TestServer): the case rule still applies to Request.Path.
        var response = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/BFF/signin", SignIn));
        Assert.Contains((int)response.StatusCode, new[] { 403, 404, 405 });
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Fact]
    public async Task UpperCaseBffPathWithValidSessionIsRefused()
    {
        var cookie = $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Access())}";
        var request = Http.Get("/bff/me", cookie: cookie);
        request.Headers.TryAddWithoutValidation("X-Test-Raw-Target", "/BFF/me");
        var response = await app.Client().SendAsync(request);
        Assert.Contains((int)response.StatusCode, new[] { 403, 404, 405 });
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Fact]
    public async Task EncodedApiPathWithValidBearerIsNotSuccess()
    {
        var request = Http.Get("/api/me", bearer: app.Tokens.Access());
        request.Headers.TryAddWithoutValidation("X-Test-Raw-Target", "/%61pi/me");
        var response = await app.Client().SendAsync(request);
        Assert.True((int)response.StatusCode >= 400, $"got {(int)response.StatusCode}");
    }

    [Fact]
    public async Task MoreThanOneOriginHeaderIsRefused()
    {
        var request = Http.Request(HttpMethod.Post, "/bff/signin", SignIn);
        request.Headers.TryAddWithoutValidation("Origin", AppFactory.Origin);
        var response = await app.Client().SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Fact]
    public async Task GetIsNotChecked()
    {
        var response = await app.Client().SendAsync(Http.Get("/bff/info"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task ApiHasNoCsrfCheck()
    {
        var token = app.Tokens.Access(permissions: ["notes:read", "notes:write"]);
        var response = await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/api/notes", new { text = "hi" },
            origin: "http://evil.example", contentType: "text/plain", bearer: token));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }
}
