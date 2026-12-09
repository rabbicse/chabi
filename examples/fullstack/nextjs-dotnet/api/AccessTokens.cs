using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace ChabiFullstack;

/// <summary>The verified caller: from an access token's claims.</summary>
public sealed record Viewer(string Sub, string Email, string SessionId, IReadOnlyList<string> Roles, IReadOnlyList<string> Permissions)
{
    public bool Can(string permission) => Permissions.Contains(permission);
    public bool Is(string role) => Roles.Contains(role);

    public static Viewer From(ClaimsPrincipal p) => new(
        p.FindFirstValue("sub") ?? "",
        p.FindFirstValue("email") ?? "",
        p.FindFirstValue("sid") ?? "",
        p.FindAll("roles").Select(c => c.Value).ToList(),
        p.FindAll("permissions").Select(c => c.Value).ToList());
}

/// <summary>A token refused by one of the checks; <see cref="Code"/> is token_expired or invalid_token.</summary>
public sealed class TokenRefusedException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>
/// Access-token verification (CONTRACT.md §4.3) with the JwtBearer handler, registered twice:
/// for the bearer token of /api (audiences from API_AUDIENCES) and for the access token inside
/// the session cookie (audience CHABI_CLIENT_ID). Both share one key set: Chabi's JWKS from
/// CHABI_URL over HTTP, cached 5 minutes, fetched again for an unknown kid at most every 30 s.
/// </summary>
public static class AccessTokens
{
    public const string JwksClient = "chabi-jwks";
    public const string BearerScheme = "chabi-bearer";
    public const string CookieScheme = "chabi-cookie";
    private const string TokenItem = "chabi.access-token";
    private static readonly TimeSpan Leeway = TimeSpan.FromSeconds(5);

    public static void Add(IServiceCollection services, Config cfg)
    {
        services.AddHttpClient(JwksClient, c => c.Timeout = TimeSpan.FromSeconds(5))
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false });

        services.AddSingleton<IConfigurationManager<OpenIdConnectConfiguration>>(sp =>
            new ConfigurationManager<OpenIdConnectConfiguration>(
                cfg.JwksUrl,
                new JwksRetriever(cfg),
                new HttpDocumentRetriever(sp.GetRequiredService<IHttpClientFactory>().CreateClient(JwksClient))
                {
                    RequireHttps = cfg.JwksUrl.StartsWith("https://", StringComparison.Ordinal),
                })
            {
                AutomaticRefreshInterval = TimeSpan.FromMinutes(5),
                RefreshInterval = TimeSpan.FromSeconds(30),
            });

        services.AddAuthentication()
            .AddJwtBearer(BearerScheme)
            .AddJwtBearer(CookieScheme);
        services.AddOptions<JwtBearerOptions>(BearerScheme)
            .Configure<IConfigurationManager<OpenIdConnectConfiguration>, TimeProvider>((o, keys, clock) => Setup(o, keys, clock, cfg, cfg.ApiAudiences));
        services.AddOptions<JwtBearerOptions>(CookieScheme)
            .Configure<IConfigurationManager<OpenIdConnectConfiguration>, TimeProvider>((o, keys, clock) => Setup(o, keys, clock, cfg, [cfg.ClientId]));
    }

    private static void Setup(JwtBearerOptions o, IConfigurationManager<OpenIdConnectConfiguration> keys, TimeProvider clock,
        Config cfg, IReadOnlyList<string> audiences)
    {
        o.ConfigurationManager = keys;
        o.RefreshOnIssuerKeyNotFound = true;
        o.MapInboundClaims = false;
        o.TokenValidationParameters = new TokenValidationParameters
        {
            // Rule 1: the one pinned algorithm. Rule 2 and 3: the key named by kid, RSA,
            // published for that algorithm (JwksRetriever), and its signature.
            ValidAlgorithms = [cfg.AccessTokenAlg],
            RequireSignedTokens = true,
            TryAllIssuerSigningKeys = false,
            // Rule 5: the issuer, exactly.
            ValidateIssuer = true,
            ValidIssuer = cfg.ChabiIssuer,
            // Rule 6: an expected audience, exactly.
            ValidateAudience = true,
            ValidAudiences = audiences,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            // Rule 4 is checked in AfterSignature with the injected clock and 5 s of leeway.
            ValidateLifetime = false,
            NameClaimType = "sub",
            RoleClaimType = "roles",
        };
        o.Events = new JwtBearerEvents
        {
            // The token comes from the caller (Bearer header or session cookie), never from the
            // handler's own header parsing.
            OnMessageReceived = context =>
            {
                if (context.HttpContext.Items[TokenItem] is string token)
                {
                    context.Token = token;
                }
                else
                {
                    context.NoResult();
                }
                return Task.CompletedTask;
            },
            OnTokenValidated = context =>
            {
                try
                {
                    AfterSignature(context.SecurityToken as JsonWebToken, clock.GetUtcNow());
                }
                catch (TokenRefusedException e)
                {
                    context.Fail(e);
                }
                return Task.CompletedTask;
            },
        };
    }

    /// <summary>
    /// Rules 1 (kid), 4, 7 and 8, after the signature, issuer and audience have verified. The
    /// payload is read as plain JSON so a claim's JSON type is checked as sent (the token
    /// library turns a numeric sub into a string, for one).
    /// </summary>
    internal static void AfterSignature(JsonWebToken? jwt, DateTimeOffset now)
    {
        static TokenRefusedException Invalid(string why) => new("invalid_token", why);
        if (jwt is null)
        {
            throw Invalid("not a compact JWS");
        }
        if (string.IsNullOrEmpty(jwt.Kid))
        {
            throw Invalid("no kid");
        }
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload));
        }
        catch (Exception e) when (e is JsonException or FormatException or ArgumentException)
        {
            throw Invalid("unreadable payload");
        }
        using (doc)
        {
            var payload = doc.RootElement;
            if (payload.ValueKind != JsonValueKind.Object)
            {
                throw Invalid("payload is not an object");
            }
            // Rule 4: exp present and now < exp + 5 s; nbf, when present, nbf - 5 s <= now.
            if (Seconds(payload, "exp") is not { } exp)
            {
                throw Invalid("no exp");
            }
            if (now >= exp + Leeway)
            {
                throw new TokenRefusedException("token_expired", "the access token has expired");
            }
            if (payload.TryGetProperty("nbf", out _) && (Seconds(payload, "nbf") is not { } nbf || nbf - Leeway > now))
            {
                throw Invalid("not valid yet");
            }
            // Rule 7: an ID token has the same issuer and audience; only token_use keeps it out.
            if (Text(payload, "token_use") != "access")
            {
                throw Invalid("not an access token");
            }
            // Rule 8: a user's token (client-credentials tokens have no sid).
            if (Text(payload, "sub") is not { Length: > 0 } || Text(payload, "sid") is not { Length: > 0 })
            {
                throw Invalid("not a user's token");
            }
        }
    }

    private static string? Text(JsonElement payload, string name) =>
        payload.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static DateTimeOffset? Seconds(JsonElement payload, string name) =>
        payload.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n)
            && n is > -62135596000 and < 253402300000 // room for the 5 s leeway
            ? DateTimeOffset.FromUnixTimeSeconds(n)
            : null;

    /// <summary>
    /// Verifies a token for one scheme. Returns the viewer, or the error code
    /// (invalid_token, token_expired, chabi_unavailable when the key set cannot be fetched).
    /// </summary>
    public static async Task<(Viewer? Viewer, string? Code)> VerifyAsync(HttpContext ctx, string scheme, string token)
    {
        ctx.Items[TokenItem] = token;
        AuthenticateResult result;
        try
        {
            result = await ctx.AuthenticateAsync(scheme);
        }
        catch (Exception e) when (e is InvalidOperationException or HttpRequestException or IOException or TaskCanceledException)
        {
            return (null, Chabi.ChabiError.Unavailable);
        }
        finally
        {
            ctx.Items.Remove(TokenItem);
        }
        if (result.Succeeded)
        {
            return (Viewer.From(result.Principal!), null);
        }
        if (result.Failure is TokenRefusedException refused)
        {
            return (null, refused.Code);
        }
        // "No key for this token" is the token's fault when we hold Chabi's keys, and an
        // outage when the key set could never be fetched.
        return (null, await HasSigningKeys(ctx) ? "invalid_token" : Chabi.ChabiError.Unavailable);
    }

    private static async Task<bool> HasSigningKeys(HttpContext ctx)
    {
        try
        {
            var keys = ctx.RequestServices.GetRequiredService<IConfigurationManager<OpenIdConnectConfiguration>>();
            return (await keys.GetConfigurationAsync(ctx.RequestAborted)).SigningKeys.Count > 0;
        }
        catch (Exception e) when (e is InvalidOperationException or HttpRequestException or IOException or OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>
    /// The handler's configuration from Chabi's JWKS alone, keeping only RSA keys published
    /// for the pinned algorithm (rule 2).
    /// </summary>
    private sealed class JwksRetriever(Config cfg) : IConfigurationRetriever<OpenIdConnectConfiguration>
    {
        public async Task<OpenIdConnectConfiguration> GetConfigurationAsync(string address, IDocumentRetriever retriever, CancellationToken cancel)
        {
            var set = new JsonWebKeySet(await retriever.GetDocumentAsync(address, cancel));
            var configuration = new OpenIdConnectConfiguration { Issuer = cfg.ChabiIssuer, JwksUri = address };
            foreach (var key in set.Keys.Where(k => k.Kty == "RSA" && k.Alg == cfg.AccessTokenAlg && !string.IsNullOrEmpty(k.Kid)))
            {
                configuration.SigningKeys.Add(key);
            }
            return configuration;
        }
    }
}
