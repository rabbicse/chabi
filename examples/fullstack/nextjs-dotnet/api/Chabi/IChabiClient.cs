namespace ChabiFullstack.Chabi;

/// <summary>Who the browser is (CONTRACT.md §4.4): sent to Chabi on every call made for a browser request.</summary>
public sealed record ClientMeta(string UserAgent, string ForwardedFor)
{
    public static readonly ClientMeta None = new("", "");
}

/// <summary>Chabi's token answer. <c>ExpiresIn</c> and <c>RefreshExpiresIn</c> are seconds.</summary>
public sealed record Tokens(string AccessToken, long ExpiresIn, string RefreshToken, long RefreshExpiresIn, string SessionId)
{
    public override string ToString() => $"Tokens {{ ExpiresIn = {ExpiresIn}, SessionId = {SessionId} }}";
}

public sealed record RegisterRequest(string Email, string Password, string Name)
{
    public override string ToString() => $"RegisterRequest {{ Email = {Email} }}";
}

public sealed record Introspection(bool Active, string Sub, string Email, IReadOnlyList<string> Roles,
    IReadOnlyList<string> Permissions, string SessionId);

public sealed record Profile(string Sub, string Email, string Name, IReadOnlyList<string> Roles, IReadOnlyList<string> Permissions);

/// <summary>One of the user's sessions. <c>CreatedAt</c> is RFC 3339 UTC with whole seconds and Z.</summary>
public sealed record ChabiSession(string Id, string Ip, string UserAgent, string CreatedAt);

public sealed record MfaStatus(bool Enabled, int RecoveryCodesLeft);

public sealed record TotpSetup(string Secret, string OtpauthUri)
{
    public override string ToString() => "TotpSetup { }";
}

/// <summary>
/// The Chabi operations the backend uses (CONTRACT.md §10), one implementation per transport.
/// "App" calls carry the application's credentials, "user" calls the user's access token.
/// Every failure is a <see cref="ChabiError"/>.
/// </summary>
public interface IChabiClient
{
    /// <summary>rest, graphql or grpc.</summary>
    string Name { get; }

    Task RegisterAsync(RegisterRequest request, ClientMeta meta, CancellationToken ct);                 // app
    Task<Tokens> LoginAsync(string email, string password, ClientMeta meta, CancellationToken ct);      // app
    Task<Tokens> LoginMfaAsync(string mfaToken, string code, ClientMeta meta, CancellationToken ct);    // app
    Task<Tokens> RefreshAsync(string refreshToken, ClientMeta meta, CancellationToken ct);              // app
    Task LogoutAsync(string refreshToken, ClientMeta meta, CancellationToken ct);                       // app
    Task<Introspection> IntrospectAsync(string token, ClientMeta meta, CancellationToken ct);           // app
    Task<Profile> MeAsync(string accessToken, ClientMeta meta, CancellationToken ct);                   // user
    Task<IReadOnlyList<ChabiSession>> SessionsAsync(string accessToken, ClientMeta meta, CancellationToken ct); // user
    Task RevokeSessionAsync(string accessToken, string sessionId, ClientMeta meta, CancellationToken ct);       // user
    Task<MfaStatus> MfaAsync(string accessToken, ClientMeta meta, CancellationToken ct);                         // user
    Task<TotpSetup> BeginTotpAsync(string accessToken, string password, ClientMeta meta, CancellationToken ct);  // user
    Task<IReadOnlyList<string>> ConfirmTotpAsync(string accessToken, string code, ClientMeta meta, CancellationToken ct); // user
}

/// <summary>The confidential application's credentials. Server side only.</summary>
public sealed record ChabiCredentials(string ClientId, string ClientSecret)
{
    public override string ToString() => $"ChabiCredentials {{ ClientId = {ClientId} }}";
}
