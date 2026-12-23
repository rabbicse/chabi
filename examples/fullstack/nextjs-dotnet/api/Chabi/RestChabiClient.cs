using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace ChabiFullstack.Chabi;

/// <summary>
/// Chabi over REST (CONTRACT.md §10): <c>CHABI_URL/api/v1/…</c>, the <c>{"data": …}</c>
/// envelope on success and <c>{"error": {code, message, details}}</c> on failure (§8.4).
/// A typed <see cref="HttpClient"/>: 5 second timeout, no redirects, no cookies.
/// </summary>
public sealed class RestChabiClient(HttpClient http, ChabiCredentials credentials) : IChabiClient
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);
    private const int MaxUserAgentBytes = 512;

    public string Name => "rest";

    /// <summary>The primary handler the app uses: redirects are not followed, cookies not kept.</summary>
    public static SocketsHttpHandler NewHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
    };

    private enum Auth { App, User }

    public async Task RegisterAsync(RegisterRequest request, ClientMeta meta, CancellationToken ct)
    {
        var body = new Dictionary<string, string> { ["email"] = request.Email, ["password"] = request.Password };
        if (request.Name.Length > 0)
        {
            body["name"] = request.Name;
        }
        await Send(HttpMethod.Post, "api/v1/auth/register", body, Auth.App, null, meta, ct);
    }

    public async Task<Tokens> LoginAsync(string email, string password, ClientMeta meta, CancellationToken ct) =>
        ReadTokens(await Data(HttpMethod.Post, "api/v1/auth/login", new { email, password }, Auth.App, null, meta, ct));

    public async Task<Tokens> LoginMfaAsync(string mfaToken, string code, ClientMeta meta, CancellationToken ct) =>
        ReadTokens(await Data(HttpMethod.Post, "api/v1/auth/login/mfa", new { mfa_token = mfaToken, mfa_code = code }, Auth.App, null, meta, ct));

    public async Task<Tokens> RefreshAsync(string refreshToken, ClientMeta meta, CancellationToken ct) =>
        ReadTokens(await Data(HttpMethod.Post, "api/v1/auth/refresh", new { refresh_token = refreshToken }, Auth.App, null, meta, ct));

    public Task LogoutAsync(string refreshToken, ClientMeta meta, CancellationToken ct) =>
        Send(HttpMethod.Post, "api/v1/auth/logout", new { refresh_token = refreshToken }, Auth.App, null, meta, ct);

    public async Task<Introspection> IntrospectAsync(string token, ClientMeta meta, CancellationToken ct)
    {
        var d = await Data(HttpMethod.Post, "api/v1/auth/introspect", new { token }, Auth.App, null, meta, ct);
        return Read(() => new Introspection(
            Bool(d, "active"), OptStr(d, "sub"), OptStr(d, "email"), Strings(d, "roles"), Strings(d, "permissions"), OptStr(d, "sid")));
    }

    public async Task<Profile> MeAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        var d = await Data(HttpMethod.Get, "api/v1/users/me", null, Auth.User, accessToken, meta, ct);
        return Read(() => new Profile(Str(d, "id"), OptStr(d, "email"), OptStr(d, "name"), Strings(d, "roles"), Strings(d, "permissions")));
    }

    public async Task<IReadOnlyList<ChabiSession>> SessionsAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        var d = await Data(HttpMethod.Get, "api/v1/users/me/sessions?limit=100", null, Auth.User, accessToken, meta, ct);
        return Read(() =>
        {
            if (d.ValueKind != JsonValueKind.Array)
            {
                throw new FormatException("data is not an array");
            }
            return (IReadOnlyList<ChabiSession>)d.EnumerateArray()
                .Select(s => new ChabiSession(Str(s, "id"), OptStr(s, "ip"), OptStr(s, "user_agent"), Rfc3339(Str(s, "created_at"))))
                .ToList();
        });
    }

    public Task RevokeSessionAsync(string accessToken, string sessionId, ClientMeta meta, CancellationToken ct) =>
        Send(HttpMethod.Delete, "api/v1/users/me/sessions/" + Uri.EscapeDataString(sessionId), null, Auth.User, accessToken, meta, ct);

    public async Task<MfaStatus> MfaAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        var d = await Data(HttpMethod.Get, "api/v1/users/me/mfa", null, Auth.User, accessToken, meta, ct);
        return Read(() => new MfaStatus(Bool(d, "enabled"), d.GetProperty("recovery_codes_left").GetInt32()));
    }

    public async Task<TotpSetup> BeginTotpAsync(string accessToken, string password, ClientMeta meta, CancellationToken ct)
    {
        var d = await Data(HttpMethod.Post, "api/v1/users/me/mfa/totp", new { password }, Auth.User, accessToken, meta, ct);
        return Read(() => new TotpSetup(Str(d, "secret"), Str(d, "otpauth_uri")));
    }

    public async Task<IReadOnlyList<string>> ConfirmTotpAsync(string accessToken, string code, ClientMeta meta, CancellationToken ct)
    {
        var d = await Data(HttpMethod.Post, "api/v1/users/me/mfa/totp/confirm", new { mfa_code = code }, Auth.User, accessToken, meta, ct);
        return Read(() => Strings(d, "recovery_codes"));
    }

    /// <summary>Tokens from a <c>data</c> object (§10.2).</summary>
    public static Tokens ReadTokens(JsonElement d) => Read(() => new Tokens(
        Str(d, "access_token"),
        Lifetime(d.GetProperty("expires_in").GetInt64()),
        Str(d, "refresh_token"),
        d.TryGetProperty("refresh_expires_in", out var r) && r.ValueKind == JsonValueKind.Number ? r.GetInt64() : 0,
        OptStr(d, "session_id")));

    private async Task<JsonElement> Data(HttpMethod method, string path, object? body, Auth auth, string? accessToken, ClientMeta meta, CancellationToken ct)
    {
        var root = await Send(method, path, body, auth, accessToken, meta, ct);
        if (root is not { ValueKind: JsonValueKind.Object } r || !r.TryGetProperty("data", out var data))
        {
            throw ChabiError.BadAnswer("the answer has no data");
        }
        return data;
    }

    /// <summary>Sends one call; the parsed body on 2xx (null when empty), a ChabiError otherwise.</summary>
    private async Task<JsonElement?> Send(HttpMethod method, string path, object? body, Auth auth, string? accessToken, ClientMeta meta, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, path);
        if (body is not null)
        {
            request.Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(body));
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        // One call carries one credential, never both (§4.8).
        request.Headers.Authorization = auth == Auth.App
            ? new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{credentials.ClientId}:{credentials.ClientSecret}")))
            : new AuthenticationHeaderValue("Bearer", accessToken);
        if (meta.ForwardedFor.Length > 0)
        {
            request.Headers.TryAddWithoutValidation("X-Forwarded-For", meta.ForwardedFor);
        }
        var userAgent = HeaderSafe(meta.UserAgent);
        if (userAgent.Length > 0)
        {
            request.Headers.TryAddWithoutValidation("User-Agent", userAgent);
        }

        HttpResponseMessage response;
        string text;
        try
        {
            response = await http.SendAsync(request, ct);
            text = await response.Content.ReadAsStringAsync(ct);
        }
        catch (HttpRequestException e)
        {
            throw ChabiError.NotReachable("the sign-in service did not answer", e);
        }
        catch (TaskCanceledException e) when (!ct.IsCancellationRequested)
        {
            throw ChabiError.NotReachable("the sign-in service did not answer in time", e);
        }

        using (response)
        {
            var status = (int)response.StatusCode;
            if (status >= 400)
            {
                throw ErrorFrom(status, text);
            }
            if (status is < 200 or > 299)
            {
                throw ChabiError.BadAnswer($"unexpected status {status}");
            }
            if (text.Length == 0)
            {
                return null;
            }
            try
            {
                using var doc = JsonDocument.Parse(text);
                return doc.RootElement.Clone();
            }
            catch (JsonException e)
            {
                throw ChabiError.BadAnswer("the answer is not JSON", e);
            }
        }
    }

    /// <summary>§8.4 for REST: <c>error.code</c>, <c>error.message</c>, <c>error.details</c> (values as strings).</summary>
    private static ChabiError ErrorFrom(int status, string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var error)
                && error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.String
                && code.GetString() is { Length: > 0 } c)
            {
                var message = error.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String ? m.GetString() ?? "" : "";
                var details = new Dictionary<string, string>();
                if (error.TryGetProperty("details", out var d) && d.ValueKind == JsonValueKind.Object)
                {
                    foreach (var p in d.EnumerateObject())
                    {
                        details[p.Name] = p.Value.ValueKind switch
                        {
                            JsonValueKind.String => p.Value.GetString() ?? "",
                            JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => p.Value.GetRawText(),
                            _ => "",
                        };
                    }
                }
                return new ChabiError(c, message, details);
            }
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
        }
        return status is 502 or 503 or 504
            ? ChabiError.NotReachable($"the sign-in service answered {status}")
            : ChabiError.BadAnswer($"unexpected answer with status {status}");
    }

    /// <summary>Printable ASCII only (header-safe), at most 512 bytes.</summary>
    internal static string HeaderSafe(string value)
    {
        var safe = new string(value.Where(ch => ch is >= ' ' and <= '~').ToArray());
        return safe.Length > MaxUserAgentBytes ? safe[..MaxUserAgentBytes] : safe;
    }

    /// <summary>An access token's lifetime in seconds; one that is not positive is a bad answer.</summary>
    internal static long Lifetime(long seconds) => seconds > 0 ? seconds : throw new FormatException("expires_in");

    private static T Read<T>(Func<T> read)
    {
        try
        {
            return read();
        }
        catch (Exception e) when (e is KeyNotFoundException or InvalidOperationException or FormatException)
        {
            throw ChabiError.BadAnswer("the answer is not in the expected shape", e);
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.GetProperty(name) is { ValueKind: JsonValueKind.String } v ? v.GetString()! : throw new FormatException(name);

    private static string OptStr(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind != JsonValueKind.Null ? Str(e, name) : "";

    private static bool Bool(JsonElement e, string name) => e.GetProperty(name).GetBoolean();

    private static IReadOnlyList<string> Strings(JsonElement e, string name) =>
        !e.TryGetProperty(name, out var v) || v.ValueKind == JsonValueKind.Null
            ? []
            : v.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString()! : throw new FormatException(name)).ToList();

    /// <summary>RFC 3339 in UTC with whole seconds and Z (CONTRACT.md §7.3).</summary>
    public static string Rfc3339(string value)
    {
        // Go sends up to nine fractional digits; .NET parses at most seven. Whole seconds are kept.
        var whole = System.Text.RegularExpressions.Regex.Replace(value, @"(T\d{2}:\d{2}:\d{2})\.\d+", "$1");
        var t = DateTimeOffset.Parse(whole, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal).ToUniversalTime();
        return t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
    }
}
