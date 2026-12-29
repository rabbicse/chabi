using System.Globalization;
using System.Text;
using Chabi.V1;
using Google.Rpc;
using Grpc.Core;
using Grpc.Net.Client;

namespace ChabiFullstack.Chabi;

/// <summary>
/// Chabi over gRPC (CONTRACT.md §10): <c>chabi.v1.AuthService</c> and <c>AccountService</c>,
/// generated from Chabi's protos. Application calls send <c>authorization: Basic …</c>
/// metadata, user calls <c>authorization: Bearer …</c>. Each call has a 5 second deadline.
/// A failure is read from its <c>google.rpc.ErrorInfo</c> (domain <c>chabi</c>, reason = code).
/// The channel is plaintext HTTP/2: Chabi's gRPC listener has no TLS, so keep it on loopback
/// or a private network.
/// </summary>
public sealed class GrpcChabiClient : IChabiClient, IDisposable
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private readonly AuthService.AuthServiceClient auth;
    private readonly AccountService.AccountServiceClient account;
    private readonly ChabiCredentials credentials;
    private readonly GrpcChannel channel;

    public GrpcChabiClient(GrpcChannel channel, ChabiCredentials credentials, string stackId)
    {
        this.channel = channel;
        auth = new AuthService.AuthServiceClient(channel);
        account = new AccountService.AccountServiceClient(channel);
        this.credentials = credentials;
        UserAgent = UserAgentFor(stackId);
    }

    public string Name => "grpc";

    public void Dispose() => channel.Dispose();

    /// <summary>gRPC libraries own the user agent, so it is the channel's, not the browser's (§4.4).</summary>
    public string UserAgent { get; }

    public static string UserAgentFor(string stackId) => "chabi-example/" + stackId;

    /// <summary>A channel to <paramref name="address"/> (<c>http://host:port</c>, plaintext) that sends the example's user agent.</summary>
    public static GrpcChannel NewChannel(string address, HttpMessageHandler? handler = null, string stackId = "nextjs-dotnet")
    {
        handler ??= new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false };
        var agent = UserAgentFor(stackId);
        return GrpcChannel.ForAddress(address, new GrpcChannelOptions
        {
            HttpHandler = new UserAgentHandler(handler, agent),
            DisposeHttpClient = true,
        });
    }

    private sealed class UserAgentHandler(HttpMessageHandler inner, string userAgent) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            request.Headers.Remove("User-Agent");
            request.Headers.TryAddWithoutValidation("User-Agent", userAgent);
            return base.SendAsync(request, ct);
        }
    }

    public async Task RegisterAsync(RegisterRequest request, ClientMeta meta, CancellationToken ct) =>
        await Call(() => auth.RegisterAsync(new global::Chabi.V1.RegisterRequest { Email = request.Email, Password = request.Password, Name = request.Name }, Options(App(), meta, ct)));

    public async Task<Tokens> LoginAsync(string email, string password, ClientMeta meta, CancellationToken ct) =>
        ReadTokens((await Call(() => auth.LoginAsync(new LoginRequest { Email = email, Password = password }, Options(App(), meta, ct)))).Tokens);

    public async Task<Tokens> LoginMfaAsync(string mfaToken, string code, ClientMeta meta, CancellationToken ct) =>
        ReadTokens((await Call(() => auth.LoginMFAAsync(new LoginMFARequest { MfaToken = mfaToken, MfaCode = code }, Options(App(), meta, ct)))).Tokens);

    public async Task<Tokens> RefreshAsync(string refreshToken, ClientMeta meta, CancellationToken ct) =>
        ReadTokens((await Call(() => auth.RefreshAsync(new RefreshRequest { RefreshToken = refreshToken }, Options(App(), meta, ct)))).Tokens);

    public async Task LogoutAsync(string refreshToken, ClientMeta meta, CancellationToken ct) =>
        await Call(() => auth.LogoutAsync(new LogoutRequest { RefreshToken = refreshToken }, Options(App(), meta, ct)));

    public async Task<Introspection> IntrospectAsync(string token, ClientMeta meta, CancellationToken ct)
    {
        var r = await Call(() => auth.IntrospectAsync(new IntrospectRequest { Token = token }, Options(App(), meta, ct)));
        return new Introspection(r.Active, r.Subject, r.Email, r.Roles.ToList(), r.Permissions.ToList(), r.SessionId);
    }

    public async Task<Profile> MeAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        var r = await Call(() => account.GetMeAsync(new GetMeRequest(), Options(Bearer(accessToken), meta, ct)));
        if (r.User is null)
        {
            throw ChabiError.BadAnswer("the answer has no user");
        }
        return new Profile(r.User.Id, r.User.Email, r.User.Name, r.Roles.ToList(), r.Permissions.ToList());
    }

    public async Task<IReadOnlyList<ChabiSession>> SessionsAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        var r = await Call(() => account.ListMySessionsAsync(new ListMySessionsRequest { Limit = 100 }, Options(Bearer(accessToken), meta, ct)));
        return r.Sessions.Select(s => new ChabiSession(s.Id, s.Ip, s.UserAgent,
            (s.CreatedAt ?? throw ChabiError.BadAnswer("a session has no time")).ToDateTimeOffset()
                .ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture))).ToList();
    }

    public async Task RevokeSessionAsync(string accessToken, string sessionId, ClientMeta meta, CancellationToken ct) =>
        await Call(() => account.RevokeMySessionAsync(new RevokeMySessionRequest { SessionId = sessionId }, Options(Bearer(accessToken), meta, ct)));

    public async Task<MfaStatus> MfaAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        var r = await Call(() => account.GetMyMFAAsync(new GetMyMFARequest(), Options(Bearer(accessToken), meta, ct)));
        return new MfaStatus(r.Enabled, r.RecoveryCodesLeft);
    }

    public async Task<TotpSetup> BeginTotpAsync(string accessToken, string password, ClientMeta meta, CancellationToken ct)
    {
        var r = await Call(() => account.BeginTOTPAsync(new BeginTOTPRequest { Password = password }, Options(Bearer(accessToken), meta, ct)));
        return new TotpSetup(r.Secret, r.OtpauthUri);
    }

    public async Task<IReadOnlyList<string>> ConfirmTotpAsync(string accessToken, string code, ClientMeta meta, CancellationToken ct)
    {
        var r = await Call(() => account.ConfirmTOTPAsync(new ConfirmTOTPRequest { MfaCode = code }, Options(Bearer(accessToken), meta, ct)));
        return r.RecoveryCodes.ToList();
    }

    // proto3 sends a missing expires_in as 0: a lifetime that is not positive is a bad answer.
    private static Tokens ReadTokens(global::Chabi.V1.Tokens? t) => t is null || t.AccessToken.Length == 0 || t.ExpiresIn <= 0
        ? throw ChabiError.BadAnswer("the answer has no tokens or no lifetime")
        : new Tokens(t.AccessToken, t.ExpiresIn, t.RefreshToken, t.RefreshExpiresIn, t.SessionId);

    private string App() =>
        "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{credentials.ClientId}:{credentials.ClientSecret}"));

    private static string Bearer(string accessToken) => "Bearer " + accessToken;

    /// <summary>One credential per call (§4.8), the forwarded address, and the 5 second deadline.</summary>
    private static CallOptions Options(string authorization, ClientMeta meta, CancellationToken ct)
    {
        var headers = new Metadata { { "authorization", authorization } };
        if (meta.ForwardedFor.Length > 0)
        {
            headers.Add("x-forwarded-for", meta.ForwardedFor);
        }
        return new CallOptions(headers, DateTime.UtcNow + Timeout, ct);
    }

    private static async Task<T> Call<T>(Func<AsyncUnaryCall<T>> call)
    {
        try
        {
            using var c = call();
            return await c.ResponseAsync;
        }
        catch (RpcException e)
        {
            throw ErrorFrom(e);
        }
    }

    /// <summary>§8.4 for gRPC: <c>ErrorInfo.reason</c> and <c>ErrorInfo.metadata</c> minus <c>request_id</c>.</summary>
    private static ChabiError ErrorFrom(RpcException e)
    {
        ErrorInfo? info = null;
        try
        {
            info = e.GetRpcStatus()?.GetDetail<ErrorInfo>();
        }
        catch (Exception ex) when (ex is Google.Protobuf.InvalidProtocolBufferException or InvalidOperationException)
        {
        }
        if (info is { Domain: "chabi", Reason.Length: > 0 })
        {
            var details = info.Metadata.Where(p => p.Key != "request_id").ToDictionary(p => p.Key, p => p.Value);
            return new ChabiError(info.Reason, e.Status.Detail, details);
        }
        return e.StatusCode is Grpc.Core.StatusCode.Unavailable or Grpc.Core.StatusCode.DeadlineExceeded
            ? ChabiError.NotReachable("the sign-in service did not answer", e)
            : ChabiError.BadAnswer($"unexpected gRPC status {e.StatusCode}", e);
    }
}
