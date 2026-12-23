using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace ChabiFullstack.Chabi;

/// <summary>
/// Chabi over GraphQL (CONTRACT.md §10): <c>POST CHABI_URL/graphql</c> with the documents in
/// <c>Chabi/Graphql/*.graphql</c> (embedded; the file name is the operation name). A failed
/// field is <c>null</c> with <c>errors[0].extensions.code</c> and <c>details</c> (§8.4).
/// Same HttpClient rules as REST: 5 second timeout, no redirects, no cookies.
/// </summary>
public sealed class GraphqlChabiClient(HttpClient http, ChabiCredentials credentials) : IChabiClient
{
    private enum Auth { App, User }

    public string Name => "graphql";

    private static readonly Dictionary<string, string> Documents = LoadDocuments();

    private static Dictionary<string, string> LoadDocuments()
    {
        var assembly = typeof(GraphqlChabiClient).Assembly;
        var prefix = "ChabiFullstack.Chabi.Graphql.";
        var documents = new Dictionary<string, string>();
        foreach (var resource in assembly.GetManifestResourceNames().Where(n => n.StartsWith(prefix) && n.EndsWith(".graphql")))
        {
            using var reader = new StreamReader(assembly.GetManifestResourceStream(resource)!, Encoding.UTF8);
            documents[resource[prefix.Length..^".graphql".Length]] = reader.ReadToEnd().Trim();
        }
        return documents;
    }

    public async Task RegisterAsync(RegisterRequest request, ClientMeta meta, CancellationToken ct)
    {
        var variables = new Dictionary<string, object?> { ["email"] = request.Email, ["password"] = request.Password };
        if (request.Name.Length > 0)
        {
            variables["name"] = request.Name;
        }
        await Field("Register", "register", variables, Auth.App, null, meta, ct);
    }

    public async Task<Tokens> LoginAsync(string email, string password, ClientMeta meta, CancellationToken ct) =>
        ReadTokens((await Field("Login", "login", new { email, password }, Auth.App, null, meta, ct)).GetProperty("tokens"));

    public async Task<Tokens> LoginMfaAsync(string mfaToken, string code, ClientMeta meta, CancellationToken ct) =>
        ReadTokens((await Field("LoginMfa", "loginMfa", new { mfaToken, mfaCode = code }, Auth.App, null, meta, ct)).GetProperty("tokens"));

    public async Task<Tokens> RefreshAsync(string refreshToken, ClientMeta meta, CancellationToken ct) =>
        ReadTokens(await Field("Refresh", "refresh", new { refreshToken }, Auth.App, null, meta, ct));

    public Task LogoutAsync(string refreshToken, ClientMeta meta, CancellationToken ct) =>
        Field("Logout", "logout", new { refreshToken }, Auth.App, null, meta, ct);

    public async Task<Introspection> IntrospectAsync(string token, ClientMeta meta, CancellationToken ct)
    {
        var d = await Field("IntrospectToken", "introspectToken", new { token }, Auth.App, null, meta, ct);
        return Read(() => new Introspection(
            Bool(d, "active"), OptStr(d, "subject"), OptStr(d, "email"), Strings(d, "roles"), Strings(d, "permissions"), OptStr(d, "sessionId")));
    }

    public async Task<Profile> MeAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        var d = await Field("Me", "me", null, Auth.User, accessToken, meta, ct);
        return Read(() =>
        {
            var user = d.GetProperty("user");
            return new Profile(Str(user, "id"), OptStr(user, "email"), OptStr(user, "name"), Strings(d, "roles"), Strings(d, "permissions"));
        });
    }

    public async Task<IReadOnlyList<ChabiSession>> SessionsAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        var d = await Field("MySessions", "mySessions", null, Auth.User, accessToken, meta, ct);
        return Read(() => (IReadOnlyList<ChabiSession>)d.GetProperty("items").EnumerateArray()
            .Select(s => new ChabiSession(Str(s, "id"), OptStr(s, "ip"), OptStr(s, "userAgent"), RestChabiClient.Rfc3339(Str(s, "createdAt"))))
            .ToList());
    }

    public Task RevokeSessionAsync(string accessToken, string sessionId, ClientMeta meta, CancellationToken ct) =>
        Field("RevokeMySession", "revokeMySession", new { sessionId }, Auth.User, accessToken, meta, ct);

    public async Task<MfaStatus> MfaAsync(string accessToken, ClientMeta meta, CancellationToken ct)
    {
        var d = await Field("MyMfa", "myMfa", null, Auth.User, accessToken, meta, ct);
        return Read(() => new MfaStatus(Bool(d, "enabled"), d.GetProperty("recoveryCodesLeft").GetInt32()));
    }

    public async Task<TotpSetup> BeginTotpAsync(string accessToken, string password, ClientMeta meta, CancellationToken ct)
    {
        var d = await Field("BeginTotp", "beginTotp", new { password }, Auth.User, accessToken, meta, ct);
        return Read(() => new TotpSetup(Str(d, "secret"), Str(d, "otpauthUri")));
    }

    public async Task<IReadOnlyList<string>> ConfirmTotpAsync(string accessToken, string code, ClientMeta meta, CancellationToken ct)
    {
        var d = await Field("ConfirmTotp", "confirmTotp", new { mfaCode = code }, Auth.User, accessToken, meta, ct);
        return Read(() => d.ValueKind == JsonValueKind.Array
            ? (IReadOnlyList<string>)d.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString()! : throw new FormatException("code")).ToList()
            : throw new FormatException("confirmTotp"));
    }

    private static Tokens ReadTokens(JsonElement d) => Read(() => new Tokens(
        Str(d, "accessToken"),
        RestChabiClient.Lifetime(d.GetProperty("expiresIn").GetInt64()),
        Str(d, "refreshToken"),
        d.TryGetProperty("refreshExpiresIn", out var r) && r.ValueKind == JsonValueKind.Number ? r.GetInt64() : 0,
        OptStr(d, "sessionId")));

    /// <summary>Runs one operation and returns <c>data.&lt;field&gt;</c>; a ChabiError for an error or a null field.</summary>
    private async Task<JsonElement> Field(string operation, string field, object? variables, Auth auth, string? accessToken, ClientMeta meta, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "graphql")
        {
            Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new
            {
                query = Documents[operation],
                operationName = operation,
                variables = variables ?? new { },
            })),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        // One call carries one credential, never both (§4.8).
        request.Headers.Authorization = auth == Auth.App
            ? new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{credentials.ClientId}:{credentials.ClientSecret}")))
            : new AuthenticationHeaderValue("Bearer", accessToken);
        if (meta.ForwardedFor.Length > 0)
        {
            request.Headers.TryAddWithoutValidation("X-Forwarded-For", meta.ForwardedFor);
        }
        var userAgent = RestChabiClient.HeaderSafe(meta.UserAgent);
        if (userAgent.Length > 0)
        {
            request.Headers.TryAddWithoutValidation("User-Agent", userAgent);
        }

        int status;
        string text;
        try
        {
            using var response = await http.SendAsync(request, ct);
            status = (int)response.StatusCode;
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

        JsonElement root;
        try
        {
            using var doc = JsonDocument.Parse(text);
            root = doc.RootElement.Clone();
        }
        catch (JsonException e)
        {
            throw status is 502 or 503 or 504
                ? ChabiError.NotReachable($"the sign-in service answered {status}", e)
                : ChabiError.BadAnswer($"the answer is not JSON (status {status})", e);
        }

        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("errors", out var errors)
            && errors.ValueKind == JsonValueKind.Array && errors.GetArrayLength() > 0)
        {
            throw ErrorFrom(errors[0]);
        }
        if (status is < 200 or > 299)
        {
            throw status is 502 or 503 or 504
                ? ChabiError.NotReachable($"the sign-in service answered {status}")
                : ChabiError.BadAnswer($"unexpected status {status}");
        }
        // No error but a null or missing field: unreadable (§8.4). Logout, revokeMySession are booleans.
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("data", out var data)
            || data.ValueKind != JsonValueKind.Object || !data.TryGetProperty(field, out var value)
            || value.ValueKind == JsonValueKind.Null)
        {
            throw ChabiError.BadAnswer($"the answer has no {field}");
        }
        return value;
    }

    /// <summary>§8.4 for GraphQL: <c>extensions.code</c> and <c>extensions.details</c> (values as strings).</summary>
    private static ChabiError ErrorFrom(JsonElement error)
    {
        if (error.ValueKind == JsonValueKind.Object
            && error.TryGetProperty("extensions", out var ext) && ext.ValueKind == JsonValueKind.Object
            && ext.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.String
            && code.GetString() is { Length: > 0 } c)
        {
            var message = error.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String ? m.GetString() ?? "" : "";
            var details = new Dictionary<string, string>();
            if (ext.TryGetProperty("details", out var d) && d.ValueKind == JsonValueKind.Object)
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
        return ChabiError.BadAnswer("the error has no code");
    }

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
}
