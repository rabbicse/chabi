using System.Net;
using System.Text;
using System.Text.Json;
using ChabiFullstack.Chabi;
using Microsoft.Extensions.DependencyInjection;

namespace ChabiFullstack.Tests;

/// <summary>The REST implementation against a fake Chabi (CONTRACT.md §4.4, §4.8, §8.4, §10).</summary>
public class RestClientTests
{
    private sealed record Seen(HttpMethod Method, string PathAndQuery, Dictionary<string, string> Headers, string Body);

    private sealed class FakeRest : HttpMessageHandler
    {
        public List<Seen> Requests { get; } = [];
        public Func<HttpRequestMessage, HttpResponseMessage> Answer { get; set; } = _ => Json(200, """{"data":{}}""");

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            // NonValidated: the values as they go on the wire (User-Agent is not split into products).
            var headers = request.Headers.NonValidated.ToDictionary(h => h.Key, h => h.Value.ToString(), StringComparer.OrdinalIgnoreCase);
            if (request.Content is not null)
            {
                foreach (var h in request.Content.Headers)
                {
                    headers[h.Key] = string.Join(",", h.Value);
                }
            }
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            Requests.Add(new Seen(request.Method, request.RequestUri!.PathAndQuery, headers, body));
            return Answer(request);
        }
    }

    private static HttpResponseMessage Json(int status, string body) =>
        new((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static readonly ClientMeta Meta = new("Mozilla/5.0 (Test)", "203.0.113.7");
    private const string TokensJson = """{"data":{"access_token":"at","expires_in":300,"refresh_token":"rt","refresh_expires_in":86400,"session_id":"sid","token_type":"Bearer"}}""";

    private static (RestChabiClient Client, FakeRest Fake) Make(string baseUrl = "http://chabi.test")
    {
        var fake = new FakeRest();
        var http = new HttpClient(fake) { BaseAddress = new Uri(baseUrl + "/") };
        return (new RestChabiClient(http, new ChabiCredentials("client-id", "s3cr:et")), fake);
    }

    private static string Basic => "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("client-id:s3cr:et"));

    [Fact]
    public async Task AppCallsUseBasicAndForwardTheBrowser()
    {
        var (client, fake) = Make();
        fake.Answer = _ => Json(200, TokensJson);
        var tokens = await client.LoginAsync("ada@example.com", "pw", Meta, default);
        Assert.Equal(new Tokens("at", 300, "rt", 86400, "sid"), tokens);
        var seen = Assert.Single(fake.Requests);
        Assert.Equal(HttpMethod.Post, seen.Method);
        Assert.Equal("/api/v1/auth/login", seen.PathAndQuery);
        Assert.Equal(Basic, seen.Headers["Authorization"]);
        Assert.Equal("203.0.113.7", seen.Headers["X-Forwarded-For"]);
        Assert.Equal("Mozilla/5.0 (Test)", seen.Headers["User-Agent"]);
        Assert.StartsWith("application/json", seen.Headers["Content-Type"]);
        Assert.Equal("""{"email":"ada@example.com","password":"pw"}""", seen.Body);
    }

    [Fact]
    public async Task UserCallsUseBearerOnly()
    {
        var (client, fake) = Make();
        fake.Answer = _ => Json(200, """{"data":{"id":"u1","email":"a@example.com","name":"Ada","roles":["reader"],"permissions":["notes:read"]}}""");
        var me = await client.MeAsync("access-token", Meta, default);
        Assert.Equal("u1", me.Sub);
        Assert.Equal(["reader"], me.Roles);
        var seen = Assert.Single(fake.Requests);
        Assert.Equal("/api/v1/users/me", seen.PathAndQuery);
        Assert.Equal("Bearer access-token", seen.Headers["Authorization"]);
        Assert.Equal("203.0.113.7", seen.Headers["X-Forwarded-For"]);
        Assert.Equal("Mozilla/5.0 (Test)", seen.Headers["User-Agent"]);
    }

    [Fact]
    public async Task EveryOperationHitsItsRouteWithItsCredentials()
    {
        var (client, fake) = Make("http://chabi.test/prefix");
        fake.Answer = r => r.RequestUri!.AbsolutePath switch
        {
            "/prefix/api/v1/auth/register" => Json(201, """{"data":{"id":"u"}}"""),
            "/prefix/api/v1/auth/logout" => new HttpResponseMessage(HttpStatusCode.NoContent),
            "/prefix/api/v1/auth/introspect" => Json(200, """{"data":{"active":true,"sub":"u","email":"e","roles":[],"permissions":["p"],"sid":"s"}}"""),
            "/prefix/api/v1/users/me/sessions" => Json(200, """{"data":[{"id":"s1","ip":"1.2.3.4","user_agent":"UA","created_at":"2026-12-09T10:11:12.987654321+02:00","tenant_id":"t"}],"meta":{}}"""),
            "/prefix/api/v1/users/me/sessions/a-b%2Fc" => new HttpResponseMessage(HttpStatusCode.NoContent),
            "/prefix/api/v1/users/me/mfa" => Json(200, """{"data":{"enabled":true,"recovery_codes_left":7}}"""),
            "/prefix/api/v1/users/me/mfa/totp" => Json(200, """{"data":{"secret":"S","otpauth_uri":"otpauth://x"}}"""),
            "/prefix/api/v1/users/me/mfa/totp/confirm" => Json(200, """{"data":{"recovery_codes":["A","B"]}}"""),
            _ => Json(200, TokensJson),
        };

        await client.RegisterAsync(new RegisterRequest("e@example.com", "pw", ""), Meta, default);
        await client.RegisterAsync(new RegisterRequest("e@example.com", "pw", "Eve"), Meta, default);
        await client.LoginMfaAsync("mt", "123456", Meta, default);
        await client.RefreshAsync("rt", Meta, default);
        await client.LogoutAsync("rt", Meta, default);
        var intro = await client.IntrospectAsync("tok", Meta, default);
        var sessions = await client.SessionsAsync("acc", Meta, default);
        await client.RevokeSessionAsync("acc", "a-b/c", Meta, default);
        var mfa = await client.MfaAsync("acc", Meta, default);
        var totp = await client.BeginTotpAsync("acc", "pw", Meta, default);
        var codes = await client.ConfirmTotpAsync("acc", "654321", Meta, default);

        Assert.Equal((true, "u", "e", "s"), (intro.Active, intro.Sub, intro.Email, intro.SessionId));
        Assert.Empty(intro.Roles);
        Assert.Equal(["p"], intro.Permissions);
        Assert.Equal("2026-12-09T08:11:12Z", Assert.Single(sessions).CreatedAt);
        Assert.Equal(new MfaStatus(true, 7), mfa);
        Assert.Equal(new TotpSetup("S", "otpauth://x"), totp);
        Assert.Equal(["A", "B"], codes);

        var expected = new (string Method, string Path, string Auth, string Body)[]
        {
            ("POST", "/prefix/api/v1/auth/register", Basic, """{"email":"e@example.com","password":"pw"}"""),
            ("POST", "/prefix/api/v1/auth/register", Basic, """{"email":"e@example.com","password":"pw","name":"Eve"}"""),
            ("POST", "/prefix/api/v1/auth/login/mfa", Basic, """{"mfa_token":"mt","mfa_code":"123456"}"""),
            ("POST", "/prefix/api/v1/auth/refresh", Basic, """{"refresh_token":"rt"}"""),
            ("POST", "/prefix/api/v1/auth/logout", Basic, """{"refresh_token":"rt"}"""),
            ("POST", "/prefix/api/v1/auth/introspect", Basic, """{"token":"tok"}"""),
            ("GET", "/prefix/api/v1/users/me/sessions?limit=100", "Bearer acc", ""),
            ("DELETE", "/prefix/api/v1/users/me/sessions/a-b%2Fc", "Bearer acc", ""),
            ("GET", "/prefix/api/v1/users/me/mfa", "Bearer acc", ""),
            ("POST", "/prefix/api/v1/users/me/mfa/totp", "Bearer acc", """{"password":"pw"}"""),
            ("POST", "/prefix/api/v1/users/me/mfa/totp/confirm", "Bearer acc", """{"mfa_code":"654321"}"""),
        };
        Assert.Equal(expected.Length, fake.Requests.Count);
        for (var i = 0; i < expected.Length; i++)
        {
            var seen = fake.Requests[i];
            Assert.Equal(expected[i].Method, seen.Method.Method);
            Assert.Equal(expected[i].Path, seen.PathAndQuery);
            Assert.Equal(expected[i].Auth, seen.Headers["Authorization"]);
            Assert.Equal(expected[i].Body, seen.Body);
            Assert.Equal("203.0.113.7", seen.Headers["X-Forwarded-For"]);
            Assert.Equal("Mozilla/5.0 (Test)", seen.Headers["User-Agent"]);
            Assert.False(seen.Headers.ContainsKey("Cookie"));
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public async Task TokensWithoutAPositiveLifetimeAreUpstreamError(long expiresIn)
    {
        var (client, fake) = Make();
        fake.Answer = _ => Json(200, TokensJson.Replace("\"expires_in\":300", "\"expires_in\":" + expiresIn));
        var e = await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync("a", "b", Meta, default));
        Assert.Equal("upstream_error", e.PublicCode);
    }

    [Fact]
    public async Task MfaRequiredKeepsItsDetails()
    {
        var (client, fake) = Make();
        fake.Answer = _ => Json(401, """{"error":{"code":"mfa_required","message":"second factor required","details":{"mfa_token":"mt-123","expires_in":300}},"meta":{"request_id":"r"}}""");
        var e = await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync("a", "b", Meta, default));
        Assert.Equal("mfa_required", e.Code);
        Assert.Equal("mt-123", e.Details["mfa_token"]);
        Assert.Equal("300", e.Details["expires_in"]);
    }

    [Fact]
    public async Task ErrorShapes()
    {
        var (client, fake) = Make();
        fake.Answer = _ => Json(429, """{"error":{"code":"rate_limited","message":"slow down","details":{"retry_after_seconds":"12"}}}""");
        var limited = await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync("a", "b", Meta, default));
        Assert.Equal(("rate_limited", 429, "12"), (limited.Code, limited.Status, limited.Details["retry_after_seconds"]));

        fake.Answer = _ => new HttpResponseMessage(HttpStatusCode.BadGateway) { Content = new StringContent("<html>bad gateway</html>") };
        Assert.Equal("chabi_unavailable", (await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync("a", "b", Meta, default))).Code);

        fake.Answer = _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        Assert.Equal("chabi_unavailable", (await Assert.ThrowsAsync<ChabiError>(() => client.MeAsync("a", Meta, default))).Code);

        fake.Answer = _ => new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent("oops") };
        Assert.Equal("upstream_error", (await Assert.ThrowsAsync<ChabiError>(() => client.MeAsync("a", Meta, default))).Code);

        fake.Answer = _ => Json(200, """{"data":{"access_token":5}}""");
        Assert.Equal("upstream_error", (await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync("a", "b", Meta, default))).Code);

        fake.Answer = _ => Json(200, "not json");
        Assert.Equal("upstream_error", (await Assert.ThrowsAsync<ChabiError>(() => client.MeAsync("a", Meta, default))).Code);

        fake.Answer = _ => new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("http://elsewhere/") } };
        Assert.Equal("upstream_error", (await Assert.ThrowsAsync<ChabiError>(() => client.MeAsync("a", Meta, default))).Code);

        fake.Answer = _ => throw new HttpRequestException("connection refused");
        Assert.Equal("chabi_unavailable", (await Assert.ThrowsAsync<ChabiError>(() => client.MeAsync("a", Meta, default))).Code);

        fake.Answer = _ => throw new TaskCanceledException("timeout");
        Assert.Equal("chabi_unavailable", (await Assert.ThrowsAsync<ChabiError>(() => client.MeAsync("a", Meta, default))).Code);
    }

    [Fact]
    public async Task UserAgentIsCutAndEmptyValuesAreNotSent()
    {
        var (client, fake) = Make();
        fake.Answer = _ => Json(200, """{"data":{"enabled":false,"recovery_codes_left":0}}""");
        await client.MfaAsync("a", new ClientMeta(new string('u', 600), ""), default);
        var seen = Assert.Single(fake.Requests);
        Assert.Equal(512, seen.Headers["User-Agent"].Length);
        Assert.False(seen.Headers.ContainsKey("X-Forwarded-For"));
    }

    [Fact]
    public void TimeoutIsFiveSecondsAndNoRedirects()
    {
        var handler = RestChabiClient.NewHandler();
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        Assert.Equal(TimeSpan.FromSeconds(5), RestChabiClient.Timeout);
    }

    [Fact]
    public async Task ConfiguredInTheAppForRest()
    {
        using var app = new AppFactory();
        using var scope = app.Services.CreateScope();
        // The test replaces IChabiClient; the REST client itself is registered too.
        var rest = scope.ServiceProvider.GetService(typeof(RestChabiClient));
        Assert.NotNull(rest);
        Assert.Equal("rest", ((RestChabiClient)rest!).Name);
        await Task.CompletedTask;
    }

    [Fact]
    public void JsonOfTokens()
    {
        var e = JsonDocument.Parse(TokensJson).RootElement.GetProperty("data");
        Assert.Equal(new Tokens("at", 300, "rt", 86400, "sid"), RestChabiClient.ReadTokens(e));
    }
}
