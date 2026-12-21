using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ChabiFullstack;
using ChabiFullstack.Chabi;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace ChabiFullstack.Tests;

/// <summary>A clock the tests move by hand.</summary>
public sealed class TestClock(DateTimeOffset start) : TimeProvider
{
    private long ticks = start.UtcTicks;
    public DateTimeOffset Now
    {
        get => new(Interlocked.Read(ref ticks), TimeSpan.Zero);
        set => Interlocked.Exchange(ref ticks, value.UtcTicks);
    }
    public long Unix => Now.ToUnixTimeSeconds();
    public void Advance(TimeSpan by) => Interlocked.Add(ref ticks, by.Ticks);
    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>Mints RS256/384/512 tokens and serves the matching key set.</summary>
public sealed class TokenFactory
{
    public const string Issuer = "http://chabi.test";
    public const string ClientId = "bff-client";
    public RSA Key { get; } = RSA.Create(2048);
    public RSA OtherKey { get; } = RSA.Create(2048);
    public string Kid { get; } = "key-1";
    public TestClock Clock { get; }

    /// <summary>Extra keys served in the JWKS: (kid, key, alg).</summary>
    public List<(string Kid, RSA Key, string Alg)> ExtraKeys { get; } = [];

    public TokenFactory(TestClock clock) => Clock = clock;

    public string Jwks(string alg = "RS512")
    {
        var keys = new List<object> { JwkOf(Kid, Key, alg) };
        keys.AddRange(ExtraKeys.Select(k => JwkOf(k.Kid, k.Key, k.Alg)));
        return JsonSerializer.Serialize(new { keys });
    }

    private static object JwkOf(string kid, RSA key, string alg)
    {
        var p = key.ExportParameters(false);
        return new
        {
            kty = "RSA",
            use = "sig",
            alg,
            kid,
            n = B64(p.Modulus!),
            e = B64(p.Exponent!),
        };
    }

    public Dictionary<string, object?> Claims(
        string sub = "user-1", string email = "ada@example.com", string sid = "sess-1",
        string[]? roles = null, string[]? permissions = null, string aud = ClientId)
    {
        var now = Clock.Unix;
        return new Dictionary<string, object?>
        {
            ["iss"] = Issuer,
            ["aud"] = aud,
            ["sub"] = sub,
            ["sid"] = sid,
            ["email"] = email,
            ["token_use"] = "access",
            ["iat"] = now,
            ["exp"] = now + 300,
            ["roles"] = roles ?? [],
            ["permissions"] = permissions ?? [],
        };
    }

    /// <summary>
    /// A signed compact JWS. <paramref name="alg"/> is both the header value and the
    /// signing hash; <paramref name="kid"/> null leaves the header without one.
    /// </summary>
    public string Make(Dictionary<string, object?> claims, string alg = "RS512", string? kid = "key-1", RSA? key = null)
    {
        var header = new Dictionary<string, object> { ["alg"] = alg, ["typ"] = "JWT" };
        if (kid is not null)
        {
            header["kid"] = kid;
        }
        var payload = claims.Where(c => c.Value is not null).ToDictionary(c => c.Key, c => c.Value);
        var signingInput = B64(JsonSerializer.SerializeToUtf8Bytes(header)) + "." + B64(JsonSerializer.SerializeToUtf8Bytes(payload));
        if (alg == "none")
        {
            return signingInput + ".";
        }
        var hash = alg switch
        {
            "RS256" => HashAlgorithmName.SHA256,
            "RS384" => HashAlgorithmName.SHA384,
            _ => HashAlgorithmName.SHA512,
        };
        var sig = (key ?? Key).SignData(Encoding.ASCII.GetBytes(signingInput), hash, RSASignaturePadding.Pkcs1);
        return signingInput + "." + B64(sig);
    }

    public string Access(string[]? roles = null, string[]? permissions = null, string sub = "user-1",
        string email = "ada@example.com", string sid = "sess-1") =>
        Make(Claims(sub, email, sid, roles, permissions));

    public static string B64(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

/// <summary>Answers GET .../.well-known/jwks.json with the factory's key set.</summary>
public sealed class JwksHandler(TokenFactory tokens, Func<string> alg) : HttpMessageHandler
{
    public int Fetches;
    public bool Fail { get; set; }
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        Interlocked.Increment(ref Fetches);
        if (Fail)
        {
            throw new HttpRequestException("connection refused");
        }
        if (request.RequestUri!.AbsolutePath != "/.well-known/jwks.json")
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(tokens.Jwks(alg()), Encoding.UTF8, "application/json"),
        });
    }
}

/// <summary>An in-memory Chabi. Every operation can be replaced; calls are counted.</summary>
public sealed class FakeChabi : IChabiClient
{
    public string Name => "fake";
    public int RefreshCalls;
    public int LoginCalls;
    public int AnyCalls;
    public List<string> LoggedOut { get; } = [];
    public List<string> Revoked { get; } = [];
    public List<ClientMeta> Metas { get; } = [];

    public Func<RegisterRequest, Task> OnRegister { get; set; } = _ => Task.CompletedTask;
    public Func<string, string, Task<Tokens>> OnLogin { get; set; } =
        (_, _) => throw new ChabiError("invalid_credentials", "invalid email or password");
    public Func<string, string, Task<Tokens>> OnLoginMfa { get; set; } =
        (_, _) => throw new ChabiError("invalid_mfa_code", "invalid code");
    public Func<string, Task<Tokens>> OnRefresh { get; set; } =
        _ => throw new ChabiError("invalid_refresh_token", "invalid refresh token");
    public Func<string, Task> OnLogout { get; set; } = _ => Task.CompletedTask;
    public Func<string, Task<Introspection>> OnIntrospect { get; set; } =
        _ => Task.FromResult(new Introspection(false, "", "", [], [], ""));
    public Func<string, Task<Profile>> OnMe { get; set; } =
        _ => Task.FromResult(new Profile("user-1", "ada@example.com", "Ada", ["reader"], ["notes:read"]));
    public Func<string, Task<IReadOnlyList<ChabiSession>>> OnSessions { get; set; } =
        _ => Task.FromResult<IReadOnlyList<ChabiSession>>([]);

    private void Seen(ClientMeta meta)
    {
        Interlocked.Increment(ref AnyCalls);
        lock (Metas)
        {
            Metas.Add(meta);
        }
    }

    public Task RegisterAsync(RegisterRequest request, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        return OnRegister(request);
    }

    public Task<Tokens> LoginAsync(string email, string password, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        Interlocked.Increment(ref LoginCalls);
        return OnLogin(email, password);
    }

    public Task<Tokens> LoginMfaAsync(string mfaToken, string code, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        return OnLoginMfa(mfaToken, code);
    }

    public Task<Tokens> RefreshAsync(string refreshToken, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        Interlocked.Increment(ref RefreshCalls);
        return OnRefresh(refreshToken);
    }

    public Task LogoutAsync(string refreshToken, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        lock (LoggedOut)
        {
            LoggedOut.Add(refreshToken);
        }
        return OnLogout(refreshToken);
    }

    public Task<Introspection> IntrospectAsync(string token, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        return OnIntrospect(token);
    }

    public Task<Profile> MeAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        return OnMe(accessToken);
    }

    public Task<IReadOnlyList<ChabiSession>> SessionsAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        return OnSessions(accessToken);
    }

    public Task RevokeSessionAsync(string accessToken, string sessionId, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        lock (Revoked)
        {
            Revoked.Add(sessionId);
        }
        return Task.CompletedTask;
    }

    public Task<MfaStatus> MfaAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        return Task.FromResult(new MfaStatus(false, 0));
    }

    public Task<TotpSetup> BeginTotpAsync(string accessToken, string password, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        return Task.FromResult(new TotpSetup("SECRET", "otpauth://totp/x"));
    }

    public Task<IReadOnlyList<string>> ConfirmTotpAsync(string accessToken, string code, ClientMeta meta, CancellationToken ct)
    {
        Seen(meta);
        return Task.FromResult<IReadOnlyList<string>>(["AAAA-BBBB-CCCC-DDDD"]);
    }
}

/// <summary>
/// TestServer leaves the request's RawTarget empty, which Kestrel fills in. A test that wants the
/// raw spelling checked sends it in X-Test-Raw-Target; this puts it where Kestrel would.
/// </summary>
public sealed class RawTargetFilter : Microsoft.AspNetCore.Hosting.IStartupFilter
{
    public Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> Configure(Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> next) =>
        app =>
        {
            app.Use(async (ctx, n) =>
            {
                if (ctx.Request.Headers.TryGetValue("X-Test-Raw-Target", out var raw))
                {
                    ctx.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>()!.RawTarget = raw.ToString();
                }
                await n(ctx);
            });
            next(app);
        };
}

public sealed class CapturingLoggerProvider(System.Collections.Concurrent.ConcurrentQueue<string> lines) : Microsoft.Extensions.Logging.ILoggerProvider
{
    public Microsoft.Extensions.Logging.ILogger CreateLogger(string category) => new Sink(lines);
    public void Dispose() { }

    private sealed class Sink(System.Collections.Concurrent.ConcurrentQueue<string> lines) : Microsoft.Extensions.Logging.ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel level) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel level, Microsoft.Extensions.Logging.EventId id,
            TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            lines.Enqueue(formatter(state, exception) + " " + exception);
    }
}

/// <summary>The backend in a test server, with a fake Chabi, a fake key set and a hand-moved clock.</summary>
public sealed class AppFactory : WebApplicationFactory<Program>
{
    public const string Secret = "test-session-secret-0123456789abcdef";
    public const string Origin = "http://localhost:3002";
    public const string CookieName = "chabi-nextjs-dotnet";

    public TestClock Clock { get; } = new(new DateTimeOffset(2026, 12, 9, 10, 0, 0, TimeSpan.Zero));
    public TokenFactory Tokens { get; }
    public FakeChabi Chabi { get; } = new();
    public JwksHandler Jwks { get; }
    public string JwksAlg { get; set; } = "RS512";

    /// <summary>Every formatted log line, with its exception text, for tests that look for secrets.</summary>
    public System.Collections.Concurrent.ConcurrentQueue<string> Logs { get; } = new();

    public Dictionary<string, string> Settings { get; } = new()
    {
        ["CHABI_URL"] = TokenFactory.Issuer,
        ["CHABI_ISSUER"] = TokenFactory.Issuer,
        ["CHABI_CLIENT_ID"] = TokenFactory.ClientId,
        ["CHABI_CLIENT_SECRET"] = "test-client-secret",
        ["SESSION_SECRET"] = Secret,
        ["APP_ORIGIN"] = Origin,
    };

    public AppFactory(Action<Dictionary<string, string>>? settings = null)
    {
        Tokens = new TokenFactory(Clock);
        Jwks = new JwksHandler(Tokens, () => JwksAlg);
        settings?.Invoke(Settings);
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        foreach (var (key, value) in Settings)
        {
            builder.UseSetting(key, value);
        }
        builder.ConfigureTestServices(services =>
        {
            services.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter, RawTargetFilter>();
            services.AddLogging(l => l.SetMinimumLevel(LogLevel.Trace)
                .AddProvider(new CapturingLoggerProvider(Logs)));
            services.RemoveAll<IChabiClient>();
            services.AddSingleton<IChabiClient>(Chabi);
            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddHttpClient(AccessTokens.JwksClient).ConfigurePrimaryHttpMessageHandler(() => Jwks);
        });
    }

    public HttpClient Client() => CreateClient(new WebApplicationFactoryClientOptions
    {
        AllowAutoRedirect = false,
        HandleCookies = false,
        BaseAddress = new Uri("http://localhost"),
    });

    public string CookieNameFor(bool mfa) => Settings.GetValueOrDefault("SESSION_COOKIE", CookieName) + (mfa ? "-mfa" : "");

    /// <summary>A session cookie value sealed the way the backend seals it.</summary>
    public string SessionCookie(string access, string refresh = "refresh-1", long? expiresAt = null, string sessionId = "sess-1")
    {
        var json = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["access_token"] = access,
            ["refresh_token"] = refresh,
            ["expires_at"] = expiresAt ?? Clock.Unix + 300,
            ["session_id"] = sessionId,
        });
        return new Sealer(Secret, Sealer.SessionInfo).Seal(CookieNameFor(false), Encoding.UTF8.GetBytes(json));
    }

    public string MfaCookie(string mfaToken = "mfa-1", long? expiresAt = null)
    {
        var json = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["mfa_token"] = mfaToken,
            ["expires_at"] = expiresAt ?? Clock.Unix + 300,
        });
        return new Sealer(Secret, Sealer.MfaInfo).Seal(CookieNameFor(true), Encoding.UTF8.GetBytes(json));
    }

    public Tokens NewTokens(string refresh = "refresh-2", string? sessionId = "sess-1", string[]? permissions = null, string[]? roles = null) =>
        new(Tokens.Access(roles, permissions ?? ["notes:read"]), 300, refresh, 86400, sessionId ?? "");
}

public static class Http
{
    public static HttpRequestMessage Request(HttpMethod method, string path, object? body = null,
        string? origin = AppFactory.Origin, string? contentType = "application/json", string? cookie = null, string? bearer = null)
    {
        var request = new HttpRequestMessage(method, path);
        if (body is not null || contentType is not null)
        {
            var text = body is null ? "" : body as string ?? JsonSerializer.Serialize(body);
            request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(text));
            if (contentType is not null)
            {
                request.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
            }
        }
        if (origin is not null)
        {
            request.Headers.TryAddWithoutValidation("Origin", origin);
        }
        if (cookie is not null)
        {
            request.Headers.TryAddWithoutValidation("Cookie", cookie);
        }
        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }
        return request;
    }

    public static HttpRequestMessage Get(string path, string? cookie = null, string? bearer = null) =>
        Request(HttpMethod.Get, path, origin: null, contentType: null, cookie: cookie, bearer: bearer);

    public static async Task<JsonElement> Json(this HttpResponseMessage response)
    {
        var text = await response.Content.ReadAsStringAsync();
        return JsonDocument.Parse(text).RootElement.Clone();
    }

    public static async Task<string> ErrorCode(this HttpResponseMessage response) =>
        (await response.Json()).GetProperty("error").GetProperty("code").GetString()!;

    public static List<string> SetCookies(this HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var values) ? values.ToList() : [];

    /// <summary>The value the response set for a cookie, "" when cleared, null when untouched.</summary>
    public static string? CookieValue(this HttpResponseMessage response, string name)
    {
        string? result = null;
        foreach (var line in response.SetCookies())
        {
            var first = line.Split(';')[0];
            var eq = first.IndexOf('=');
            if (first[..eq] == name)
            {
                result = line.Contains("Max-Age=0") ? "" : first[(eq + 1)..];
            }
        }
        return result;
    }
}
