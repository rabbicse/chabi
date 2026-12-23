using ChabiFullstack.Chabi;
using Tokens = ChabiFullstack.Chabi.Tokens;
using RegisterRequest = ChabiFullstack.Chabi.RegisterRequest;

namespace ChabiFullstack.Tests;

/// <summary>
/// The three clients against a live Chabi: <c>CHABI_URL</c>, <c>CHABI_CLIENT_ID</c>,
/// <c>CHABI_CLIENT_SECRET</c> and (gRPC) <c>CHABI_GRPC_TARGET</c> (default 127.0.0.1:9090).
/// Without them the tests pass quietly unless <c>CHABI_EXAMPLE_REQUIRE_LIVE=1</c>, which makes
/// a missing Chabi a failure: a skip must never pass in CI.
/// </summary>
public class LiveTests
{
    private static readonly ClientMeta Meta = new("chabi-example-live-test", "198.51.100.9");

    private static string? Env(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } v ? v : null;

    private static bool Required => Env("CHABI_EXAMPLE_REQUIRE_LIVE") == "1";

    /// <summary>The client for <paramref name="transport"/>, or null when no live Chabi is configured and none is required.</summary>
    private static IChabiClient? Client(string transport)
    {
        var url = Env("CHABI_URL");
        var id = Env("CHABI_CLIENT_ID");
        var secret = Env("CHABI_CLIENT_SECRET");
        if (url is null || id is null || secret is null)
        {
            Assert.False(Required, "CHABI_EXAMPLE_REQUIRE_LIVE=1 but CHABI_URL, CHABI_CLIENT_ID and CHABI_CLIENT_SECRET are not all set");
            return null;
        }
        var credentials = new ChabiCredentials(id, secret);
        if (transport == "grpc")
        {
            return new GrpcChabiClient(GrpcChabiClient.NewChannel("http://" + (Env("CHABI_GRPC_TARGET") ?? "127.0.0.1:9090")), credentials, "nextjs-dotnet");
        }
        var http = new HttpClient(RestChabiClient.NewHandler()) { BaseAddress = new Uri(url.TrimEnd('/') + "/"), Timeout = RestChabiClient.Timeout };
        return transport == "graphql" ? new GraphqlChabiClient(http, credentials) : new RestChabiClient(http, credentials);
    }

    [Theory]
    [InlineData("rest")]
    [InlineData("graphql")]
    [InlineData("grpc")]
    public async Task SignUpSignInProfileSessionsRefreshAndReuse(string transport)
    {
        if (Client(transport) is not { } client)
        {
            return;
        }
        Assert.Equal(transport, client.Name);
        var email = $"live-{transport}-{Guid.NewGuid():N}@example.com";
        const string password = "correct horse battery staple 42";

        await client.RegisterAsync(new RegisterRequest(email, password, "Live Test"), Meta, default);

        var bad = await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync(email, "not the password", Meta, default));
        Assert.Equal("invalid_credentials", bad.Code);

        var tokens = await client.LoginAsync(email, password, Meta, default);
        Assert.NotEmpty(tokens.AccessToken);
        Assert.NotEmpty(tokens.SessionId);
        Assert.True(tokens.ExpiresIn > 0);

        var me = await client.MeAsync(tokens.AccessToken, Meta, default);
        Assert.Equal(email, me.Email, ignoreCase: true);
        Assert.Equal("Live Test", me.Name);

        var introspected = await client.IntrospectAsync(tokens.AccessToken, Meta, default);
        Assert.True(introspected.Active);
        Assert.Equal(me.Sub, introspected.Sub);

        var sessions = await client.SessionsAsync(tokens.AccessToken, Meta, default);
        Assert.Contains(sessions, s => s.Id == tokens.SessionId);
        Assert.All(sessions, s => Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", s.CreatedAt));

        var mfa = await client.MfaAsync(tokens.AccessToken, Meta, default);
        Assert.False(mfa.Enabled);

        var refreshed = await client.RefreshAsync(tokens.RefreshToken, Meta, default);
        Assert.NotEqual(tokens.RefreshToken, refreshed.RefreshToken);

        // The first refresh token was spent: using it again is reuse, which ends the session family.
        var reused = await Assert.ThrowsAsync<ChabiError>(() => client.RefreshAsync(tokens.RefreshToken, Meta, default));
        Assert.Equal("refresh_token_reused", reused.Code);
        Assert.Equal(401, reused.Status);
    }

    [Theory]
    [InlineData("rest")]
    [InlineData("graphql")]
    [InlineData("grpc")]
    public async Task TwoStepSignInSendsAnMfaTokenAndTotpTurnsOn(string transport)
    {
        if (Client(transport) is not { } client)
        {
            return;
        }
        var email = $"live-mfa-{transport}-{Guid.NewGuid():N}@example.com";
        const string password = "correct horse battery staple 42";
        await client.RegisterAsync(new RegisterRequest(email, password, ""), Meta, default);
        var tokens = await client.LoginAsync(email, password, Meta, default);

        var setup = await client.BeginTotpAsync(tokens.AccessToken, password, Meta, default);
        Assert.NotEmpty(setup.Secret);
        var codes = await client.ConfirmTotpAsync(tokens.AccessToken, Totp.Code(setup.Secret, DateTimeOffset.UtcNow), Meta, default);
        Assert.Equal(10, codes.Count);

        var mfaRequired = await Assert.ThrowsAsync<ChabiError>(() => client.LoginAsync(email, password, Meta, default));
        Assert.Equal("mfa_required", mfaRequired.Code);
        Assert.NotEmpty(mfaRequired.Details["mfa_token"]);
        Assert.True(int.Parse(mfaRequired.Details["expires_in"]) > 0);

        var signedIn = await client.LoginMfaAsync(mfaRequired.Details["mfa_token"], codes[0], Meta, default);
        Assert.NotEmpty(signedIn.AccessToken);
        Assert.True((await client.MfaAsync(signedIn.AccessToken, Meta, default)).Enabled);
    }

    [Fact]
    public void LiveChabiIsRequiredWhenAskedFor()
    {
        // With CHABI_EXAMPLE_REQUIRE_LIVE=1 and no Chabi configured this fails instead of skipping.
        _ = Client("rest");
    }
}

/// <summary>RFC 6238 (SHA-1, 6 digits, 30 seconds) for the authenticator secret Chabi returns in Base32.</summary>
internal static class Totp
{
    public static string Code(string base32Secret, DateTimeOffset now)
    {
        var key = Base32(base32Secret);
        var counter = BitConverter.GetBytes((long)(now.ToUnixTimeSeconds() / 30));
        if (BitConverter.IsLittleEndian)
        {
            Array.Reverse(counter);
        }
        var hash = System.Security.Cryptography.HMACSHA1.HashData(key, counter);
        var offset = hash[^1] & 0x0f;
        var binary = ((hash[offset] & 0x7f) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        return (binary % 1_000_000).ToString("D6");
    }

    private static byte[] Base32(string s)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var bits = 0;
        var buffer = 0;
        var output = new List<byte>();
        foreach (var ch in s.TrimEnd('=').ToUpperInvariant())
        {
            buffer = (buffer << 5) | alphabet.IndexOf(ch);
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                output.Add((byte)((buffer >> bits) & 0xff));
            }
        }
        return output.ToArray();
    }
}
