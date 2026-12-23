using System.Net;
using System.Text;
using System.Text.Json;
using ChabiFullstack.Chabi;
using Google.Protobuf.WellKnownTypes;
using Google.Rpc;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Chabi.V1;
using Wire = global::Chabi.V1;
using Tokens = ChabiFullstack.Chabi.Tokens;
using RegisterRequest = ChabiFullstack.Chabi.RegisterRequest;

namespace ChabiFullstack.Tests;

/// <summary>
/// The GraphQL and gRPC clients against fakes (CONTRACT.md §8.4, §10): the same Chabi
/// failures give the same <see cref="ChabiError"/> from every transport, so the browser sees
/// identical codes. The gRPC fake is a real in-process gRPC server.
/// </summary>
public sealed class TransportParityTests : IAsyncLifetime
{
    private static readonly ClientMeta Meta = new("Mozilla/5.0 (Test)", "203.0.113.7");
    private static readonly ChabiCredentials Creds = new("client-id", "s3cr:et");
    private static string Basic => "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("client-id:s3cr:et"));

    // ---- GraphQL fake ----

    private sealed record GqlSeen(string Path, Dictionary<string, string> Headers, JsonElement Body);

    private sealed class FakeGraphql : HttpMessageHandler
    {
        public List<GqlSeen> Requests { get; } = [];
        public Func<string, string> Answer { get; set; } = _ => """{"data":{}}""";
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var headers = request.Headers.NonValidated.ToDictionary(h => h.Key, h => h.Value.ToString(), StringComparer.OrdinalIgnoreCase);
            var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct)).RootElement.Clone();
            Requests.Add(new GqlSeen(request.RequestUri!.AbsolutePath, headers, body));
            var op = body.GetProperty("operationName").GetString()!;
            return new HttpResponseMessage(Status) { Content = new StringContent(Answer(op), Encoding.UTF8, "application/json") };
        }
    }

    private static (GraphqlChabiClient Client, FakeGraphql Fake) MakeGraphql()
    {
        var fake = new FakeGraphql();
        var http = new HttpClient(fake) { BaseAddress = new Uri("http://chabi.test/") };
        return (new GraphqlChabiClient(http, Creds), fake);
    }

    private static string GqlError(string code, string? details = null) =>
        "{\"errors\":[{\"message\":\"m\",\"extensions\":{\"code\":\"" + code + "\",\"request_id\":\"r\"" +
        (details is null ? "" : ",\"details\":" + details) + "}}],\"data\":{\"login\":null}}";

    // ---- gRPC fake ----

    public sealed class Calls
    {
        public List<(string Method, Metadata Headers)> Seen { get; } = [];
        public Func<string, object?, Exception?> Fail { get; set; } = (_, _) => null;
        public string? UserAgent { get; set; }
        public int ExpiredDeadlines { get; set; }
        public DateTime? Deadline { get; set; }
        public long ExpiresIn { get; set; } = 300;
    }

    private sealed class FakeAuth(Calls calls) : AuthService.AuthServiceBase
    {
        public override Task<LoginResponse> Login(LoginRequest request, ServerCallContext context)
        {
            Record(calls, "Login", context);
            if (calls.Fail("Login", request) is { } e) throw e;
            return Task.FromResult(new LoginResponse
            {
                Tokens = new Wire.Tokens { AccessToken = "at", ExpiresIn = calls.ExpiresIn, RefreshToken = "rt", RefreshExpiresIn = 86400, SessionId = "sid" },
            });
        }

        public override Task<RefreshResponse> Refresh(RefreshRequest request, ServerCallContext context)
        {
            Record(calls, "Refresh", context);
            if (calls.Fail("Refresh", request) is { } e) throw e;
            return Task.FromResult(new RefreshResponse { Tokens = new Wire.Tokens { AccessToken = "at2", ExpiresIn = 300, RefreshToken = "rt2", RefreshExpiresIn = 86400, SessionId = "sid" } });
        }

        public override Task<LoginMFAResponse> LoginMFA(LoginMFARequest request, ServerCallContext context)
        {
            Record(calls, "LoginMFA", context);
            if (calls.Fail("LoginMFA", request) is { } e) throw e;
            return Task.FromResult(new LoginMFAResponse { Tokens = new Wire.Tokens { AccessToken = "at3", ExpiresIn = 300, RefreshToken = "rt3", RefreshExpiresIn = 86400, SessionId = "sid" } });
        }

        public override Task<IntrospectResponse> Introspect(IntrospectRequest request, ServerCallContext context)
        {
            Record(calls, "Introspect", context);
            if (calls.Fail("Introspect", request) is { } e) throw e;
            var r = new IntrospectResponse { Active = true, Subject = "u1", Email = "a@example.com", SessionId = "sid" };
            r.Roles.Add("reader");
            r.Permissions.Add("notes:read");
            return Task.FromResult(r);
        }
    }

    private sealed class FakeAccount(Calls calls) : AccountService.AccountServiceBase
    {
        public override Task<GetMeResponse> GetMe(GetMeRequest request, ServerCallContext context)
        {
            Record(calls, "GetMe", context);
            if (calls.Fail("GetMe", request) is { } e) throw e;
            var r = new GetMeResponse { User = new User { Id = "u1", Email = "a@example.com", Name = "Ada" } };
            r.Roles.Add("reader");
            r.Permissions.Add("notes:read");
            return Task.FromResult(r);
        }

        public override Task<ListMySessionsResponse> ListMySessions(ListMySessionsRequest request, ServerCallContext context)
        {
            Record(calls, "ListMySessions", context);
            if (calls.Fail("ListMySessions", request) is { } e) throw e;
            var r = new ListMySessionsResponse();
            r.Sessions.Add(new Session { Id = "s1", Ip = "203.0.113.7", UserAgent = "ua", CreatedAt = Timestamp.FromDateTimeOffset(new DateTimeOffset(2026, 12, 1, 10, 20, 30, 123, TimeSpan.Zero)) });
            calls.Seen[^1].Headers.Add("limit", request.Limit.ToString());
            return Task.FromResult(r);
        }
    }

    private static void Record(Calls calls, string method, ServerCallContext context)
    {
        calls.Seen.Add((method, new Metadata().Also(m =>
        {
            foreach (var h in context.RequestHeaders)
            {
                m.Add(h.Key, h.Value);
            }
        })));
        calls.UserAgent = context.RequestHeaders.GetValue("user-agent");
        calls.Deadline = context.Deadline == DateTime.MaxValue ? null : context.Deadline;
    }

    private WebApplication? host;
    private readonly Calls calls = new();
    private GrpcChabiClient grpc = null!;
    private GrpcChannel channel = null!;

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddGrpc();
        builder.Services.AddSingleton(calls);
        host = builder.Build();
        host.MapGrpcService<FakeAuth>();
        host.MapGrpcService<FakeAccount>();
        await host.StartAsync();
        var handler = host.GetTestServer().CreateHandler();
        channel = GrpcChabiClient.NewChannel("http://chabi.test", handler);
        grpc = new GrpcChabiClient(channel, Creds, "nextjs-dotnet");
    }

    public async Task DisposeAsync()
    {
        channel.Dispose();
        if (host is not null)
        {
            await host.DisposeAsync();
        }
    }

    private static RpcException GrpcError(Grpc.Core.StatusCode code, string reason, Dictionary<string, string>? metadata = null)
    {
        var info = new ErrorInfo { Reason = reason, Domain = "chabi" };
        info.Metadata.Add("request_id", "r1");
        foreach (var (k, v) in metadata ?? [])
        {
            info.Metadata.Add(k, v);
        }
        var status = new Google.Rpc.Status { Code = (int)code, Message = "m" };
        status.Details.Add(Any.Pack(info));
        return status.ToRpcException();
    }

    // ---- parity: one failure, three transports, one ChabiError ----

    public static TheoryData<string, string, int, Dictionary<string, string>> Failures => new()
    {
        { "invalid_credentials", "invalid_credentials", 401, new() },
        { "mfa_required", "mfa_required", 401, new() { ["mfa_token"] = "tok-1", ["expires_in"] = "300" } },
        { "refresh_token_reused", "refresh_token_reused", 401, new() },
        { "rate_limited", "rate_limited", 429, new() { ["retry_after_seconds"] = "17" } },
    };

    private static Grpc.Core.StatusCode GrpcCodeFor(string code) => code switch
    {
        "rate_limited" => Grpc.Core.StatusCode.ResourceExhausted,
        _ => Grpc.Core.StatusCode.Unauthenticated,
    };

    [Theory]
    [MemberData(nameof(Failures))]
    public async Task GraphqlFailuresKeepTheirCodeAndDetails(string code, string expectedCode, int status, Dictionary<string, string> details)
    {
        var (client, fake) = MakeGraphql();
        fake.Answer = _ => GqlError(code, details.Count == 0 ? null : JsonSerializer.Serialize(details));
        var e = await Assert.ThrowsAsync<ChabiError>(() => code == "refresh_token_reused"
            ? client.RefreshAsync("rt", Meta, default)
            : client.LoginAsync("a@example.com", "pw", Meta, default));
        Assert.Equal(expectedCode, e.Code);
        if (code != "mfa_required")
        {
            // mfa_required is answered by the sign-in handler itself, not by the §8.3 table.
            Assert.Equal(expectedCode, e.PublicCode);
            Assert.Equal(status, e.Status);
        }
        Assert.Equal(details, e.Details.ToDictionary(p => p.Key, p => p.Value));
    }

    [Theory]
    [MemberData(nameof(Failures))]
    public async Task GrpcFailuresKeepTheirCodeAndDetails(string code, string expectedCode, int status, Dictionary<string, string> details)
    {
        calls.Fail = (_, _) => GrpcError(GrpcCodeFor(code), code, details);
        var e = await Assert.ThrowsAsync<ChabiError>(() => code == "refresh_token_reused"
            ? grpc.RefreshAsync("rt", Meta, default)
            : grpc.LoginAsync("a@example.com", "pw", Meta, default));
        Assert.Equal(expectedCode, e.Code);
        if (code != "mfa_required")
        {
            // mfa_required is answered by the sign-in handler itself, not by the §8.3 table.
            Assert.Equal(expectedCode, e.PublicCode);
            Assert.Equal(status, e.Status);
        }
        // request_id is Chabi's own bookkeeping, not a detail (CONTRACT.md §8.4).
        Assert.Equal(details, e.Details.ToDictionary(p => p.Key, p => p.Value));
    }

    [Fact]
    public async Task GraphqlErrorWithoutCodeIsUpstreamError()
    {
        var (client, fake) = MakeGraphql();
        fake.Answer = _ => """{"data":{"login":null}}""";
        var e = await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync("a", "b", Meta, default));
        Assert.Equal("upstream_error", e.PublicCode);
        Assert.Equal(502, e.Status);
    }

    [Fact]
    public async Task GraphqlUnknownCodeIsUpstreamError()
    {
        var (client, fake) = MakeGraphql();
        fake.Answer = _ => GqlError("invalid_query");
        var e = await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync("a", "b", Meta, default));
        Assert.Equal("upstream_error", e.PublicCode);
    }

    [Fact]
    public async Task GraphqlGatewayStatusWithoutErrorsIsUnavailable()
    {
        var (client, fake) = MakeGraphql();
        fake.Status = HttpStatusCode.BadGateway;
        fake.Answer = _ => "<html>bad gateway</html>";
        var e = await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync("a", "b", Meta, default));
        Assert.Equal("chabi_unavailable", e.PublicCode);
        Assert.Equal(503, e.Status);
    }

    [Fact]
    public async Task GrpcUnavailableWithoutErrorInfoIsUnavailable()
    {
        calls.Fail = (_, _) => new RpcException(new Grpc.Core.Status(Grpc.Core.StatusCode.Unavailable, "down"));
        var e = await Assert.ThrowsAsync<ChabiError>(() => grpc.LoginAsync("a", "b", Meta, default));
        Assert.Equal("chabi_unavailable", e.PublicCode);
        Assert.Equal(503, e.Status);
    }

    [Fact]
    public async Task GrpcDeadlineExceededWithoutErrorInfoIsUnavailable()
    {
        calls.Fail = (_, _) => new RpcException(new Grpc.Core.Status(Grpc.Core.StatusCode.DeadlineExceeded, "slow"));
        var e = await Assert.ThrowsAsync<ChabiError>(() => grpc.LoginAsync("a", "b", Meta, default));
        Assert.Equal("chabi_unavailable", e.PublicCode);
    }

    [Fact]
    public async Task GrpcErrorInfoFromAnotherDomainIsUpstreamError()
    {
        var status = new Google.Rpc.Status { Code = (int)Grpc.Core.StatusCode.Unauthenticated, Message = "m" };
        status.Details.Add(Any.Pack(new ErrorInfo { Reason = "invalid_credentials", Domain = "other" }));
        calls.Fail = (_, _) => status.ToRpcException();
        var e = await Assert.ThrowsAsync<ChabiError>(() => grpc.LoginAsync("a", "b", Meta, default));
        Assert.Equal("upstream_error", e.PublicCode);
    }

    // ---- an access token without a lifetime ----

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public async Task TokensWithoutAPositiveLifetimeAreUpstreamErrorOnGraphqlAndGrpc(long expiresIn)
    {
        var (client, fake) = MakeGraphql();
        fake.Answer = _ => "{\"data\":{\"login\":{\"tokens\":{\"accessToken\":\"at\",\"expiresIn\":" + expiresIn + ",\"refreshToken\":\"rt\",\"refreshExpiresIn\":86400,\"sessionId\":\"sid\"}}}}";
        var g = await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync("a", "b", Meta, default));
        Assert.Equal("upstream_error", g.PublicCode);
        calls.ExpiresIn = expiresIn;
        var r = await Assert.ThrowsAsync<ChabiError>(() => grpc.LoginAsync("a", "b", Meta, default));
        Assert.Equal("upstream_error", r.PublicCode);
    }

    // ---- what goes on the wire ----

    [Fact]
    public async Task GraphqlSendsTheDocumentAndTheCredentials()
    {
        var (client, fake) = MakeGraphql();
        fake.Answer = _ => """{"data":{"login":{"tokens":{"accessToken":"at","expiresIn":300,"refreshToken":"rt","refreshExpiresIn":86400,"sessionId":"sid"}}}}""";
        var tokens = await client.LoginAsync("ada@example.com", "pw", Meta, default);
        Assert.Equal(new Tokens("at", 300, "rt", 86400, "sid"), tokens);
        var seen = Assert.Single(fake.Requests);
        Assert.Equal("/graphql", seen.Path);
        Assert.Equal(Basic, seen.Headers["Authorization"]);
        Assert.Equal("203.0.113.7", seen.Headers["X-Forwarded-For"]);
        Assert.Equal("Mozilla/5.0 (Test)", seen.Headers["User-Agent"]);
        Assert.Equal("Login", seen.Body.GetProperty("operationName").GetString());
        Assert.StartsWith("mutation Login(", seen.Body.GetProperty("query").GetString());
        Assert.Equal("ada@example.com", seen.Body.GetProperty("variables").GetProperty("email").GetString());
        Assert.Equal("pw", seen.Body.GetProperty("variables").GetProperty("password").GetString());
        Assert.DoesNotContain("s3cr:et", seen.Body.ToString());
    }

    [Fact]
    public async Task GraphqlUserCallsUseBearerOnly()
    {
        var (client, fake) = MakeGraphql();
        fake.Answer = _ => """{"data":{"me":{"user":{"id":"u1","email":"a@example.com","name":"Ada"},"roles":["reader"],"permissions":["notes:read"]}}}""";
        var me = await client.MeAsync("access-token", Meta, default);
        Assert.Equal(("u1", "a@example.com", "Ada"), (me.Sub, me.Email, me.Name));
        Assert.Equal(["reader"], me.Roles);
        Assert.Equal(["notes:read"], me.Permissions);
        Assert.Equal("Bearer access-token", Assert.Single(fake.Requests).Headers["Authorization"]);
    }

    [Fact]
    public async Task GraphqlReadsEveryOperation()
    {
        var (client, fake) = MakeGraphql();
        fake.Answer = op => op switch
        {
            "Register" => """{"data":{"register":{"id":"u1"}}}""",
            "LoginMfa" => """{"data":{"loginMfa":{"tokens":{"accessToken":"a","expiresIn":60,"refreshToken":"r","refreshExpiresIn":null,"sessionId":"s"}}}}""",
            "Refresh" => """{"data":{"refresh":{"accessToken":"a2","expiresIn":60,"refreshToken":"r2","refreshExpiresIn":120,"sessionId":"s"}}}""",
            "Logout" => """{"data":{"logout":true}}""",
            "IntrospectToken" => """{"data":{"introspectToken":{"active":true,"subject":"u1","email":"a@example.com","roles":["reader"],"permissions":["notes:read"],"sessionId":"s"}}}""",
            "MySessions" => """{"data":{"mySessions":{"items":[{"id":"s1","ip":"1.2.3.4","userAgent":"ua","createdAt":"2026-12-01T10:20:30.123456789+02:00"}]}}}""",
            "RevokeMySession" => """{"data":{"revokeMySession":true}}""",
            "MyMfa" => """{"data":{"myMfa":{"enabled":true,"recoveryCodesLeft":7}}}""",
            "BeginTotp" => """{"data":{"beginTotp":{"secret":"SEC","otpauthUri":"otpauth://totp/x"}}}""",
            "ConfirmTotp" => """{"data":{"confirmTotp":["c1","c2"]}}""",
            _ => throw new InvalidOperationException(op),
        };
        await client.RegisterAsync(new RegisterRequest("a@example.com", "pw", ""), Meta, default);
        Assert.Equal(new Tokens("a", 60, "r", 0, "s"), await client.LoginMfaAsync("t", "123456", Meta, default));
        Assert.Equal(new Tokens("a2", 60, "r2", 120, "s"), await client.RefreshAsync("r", Meta, default));
        await client.LogoutAsync("r", Meta, default);
        var i = await client.IntrospectAsync("tok", Meta, default);
        Assert.Equal((true, "u1", "a@example.com", "s"), (i.Active, i.Sub, i.Email, i.SessionId));
        Assert.Equal(["reader"], i.Roles);
        Assert.Equal(["notes:read"], i.Permissions);
        Assert.Equal(new ChabiSession("s1", "1.2.3.4", "ua", "2026-12-01T08:20:30Z"), Assert.Single(await client.SessionsAsync("at", Meta, default)));
        await client.RevokeSessionAsync("at", "s1", Meta, default);
        Assert.Equal(new MfaStatus(true, 7), await client.MfaAsync("at", Meta, default));
        Assert.Equal("SEC", (await client.BeginTotpAsync("at", "pw", Meta, default)).Secret);
        Assert.Equal(["c1", "c2"], await client.ConfirmTotpAsync("at", "123456", Meta, default));
    }

    [Fact]
    public async Task GrpcSendsCredentialsForwardedAddressAndTheChannelUserAgent()
    {
        var tokens = await grpc.LoginAsync("ada@example.com", "pw", Meta, default);
        Assert.Equal(new Tokens("at", 300, "rt", 86400, "sid"), tokens);
        var (_, headers) = Assert.Single(calls.Seen);
        Assert.Equal(Basic, headers.GetValue("authorization"));
        Assert.Equal("203.0.113.7", headers.GetValue("x-forwarded-for"));
        // gRPC cannot carry the browser's user agent per call (CONTRACT.md §4.4).
        Assert.Equal("chabi-example/nextjs-dotnet", calls.UserAgent);
        Assert.NotNull(calls.Deadline);
        var left = calls.Deadline!.Value - DateTime.UtcNow;
        Assert.InRange(left, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5.5));
    }

    [Fact]
    public async Task GrpcWithoutAForwardedAddressSendsNone()
    {
        await grpc.LoginAsync("a", "b", new ClientMeta("ua", ""), default);
        Assert.Null(Assert.Single(calls.Seen).Headers.GetValue("x-forwarded-for"));
    }

    [Fact]
    public async Task GrpcUserCallsUseBearerOnly()
    {
        var me = await grpc.MeAsync("access-token", Meta, default);
        Assert.Equal(("u1", "a@example.com", "Ada"), (me.Sub, me.Email, me.Name));
        Assert.Equal(["reader"], me.Roles);
        Assert.Equal(["notes:read"], me.Permissions);
        Assert.Equal("Bearer access-token", Assert.Single(calls.Seen).Headers.GetValue("authorization"));
    }

    [Fact]
    public async Task GrpcSessionsAskForOnePageOfAHundredAndFormatTheTime()
    {
        var sessions = await grpc.SessionsAsync("at", Meta, default);
        Assert.Equal(new ChabiSession("s1", "203.0.113.7", "ua", "2026-12-01T10:20:30Z"), Assert.Single(sessions));
        Assert.Equal("100", calls.Seen[^1].Headers.GetValue("limit"));
    }

    [Fact]
    public async Task GrpcReadsRefreshAndIntrospect()
    {
        Assert.Equal(new Tokens("at2", 300, "rt2", 86400, "sid"), await grpc.RefreshAsync("rt", Meta, default));
        var i = await grpc.IntrospectAsync("tok", Meta, default);
        Assert.Equal((true, "u1", "a@example.com", "sid"), (i.Active, i.Sub, i.Email, i.SessionId));
        Assert.Equal(["reader"], i.Roles);
        Assert.Equal(["notes:read"], i.Permissions);
    }
}

internal static class MetadataExtensions
{
    public static Metadata Also(this Metadata m, Action<Metadata> add)
    {
        add(m);
        return m;
    }

    public static string? GetValue(this Metadata m, string key) => m.FirstOrDefault(e => e.Key == key)?.Value;
}
