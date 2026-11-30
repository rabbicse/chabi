// A notes API protected by Chabi, as an ASP.NET Core minimal API.
//
// The application plays two roles:
//
//   - Backend for a frontend: /register, /login, /refresh and /logout forward to
//     Chabi with the application's client secret attached (ChabiClient.cs).
//   - Resource server: /me, /notes and /reports verify the access token locally
//     against Chabi's JWKS and check permissions and roles (ChabiAuth.cs).

using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using ChabiNotes;
using Microsoft.Net.Http.Headers;

static string Env(string key, string fallback = "") =>
    Environment.GetEnvironmentVariable(key) is { Length: > 0 } value ? value : fallback;

var chabiUrl = Env("CHABI_URL", "http://localhost:8080").TrimEnd('/');
var chabi = new ChabiSettings(chabiUrl, Env("CHABI_ISSUER", chabiUrl),
    Env("CHABI_ACCESS_TOKEN_ALG", "RS512"), Env("CHABI_CLIENT_ID"), Env("CHABI_CLIENT_SECRET"));
if (chabi.ClientId == "" || chabi.ClientSecret == "")
{
    Console.Error.WriteLine("CHABI_CLIENT_ID and CHABI_CLIENT_SECRET are required (run examples/setup.sh, then load examples/.env)");
    return 1;
}
// Only these three, so a typo can never enable another kind of algorithm.
if (chabi.AccessTokenAlg is not ("RS256" or "RS384" or "RS512"))
{
    Console.Error.WriteLine("CHABI_ACCESS_TOKEN_ALG must be RS256, RS384 or RS512");
    return 1;
}

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls($"http://*:{Env("PORT", "9007")}");

builder.Services.AddChabiAuthentication(chabi);
builder.Services.AddHttpClient<ChabiClient>(http =>
{
    http.BaseAddress = new Uri(chabi.Url + "/");
    http.Timeout = TimeSpan.FromSeconds(10);
    http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
        "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{chabi.ClientId}:{chabi.ClientSecret}")));
});

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

var notes = new List<Note> { new("Welcome to Chabi", "system") };
var notesLock = new object();

app.MapGet("/public", () => new { message = "anyone can read this" });

// Forwarded to Chabi. Success bodies are the envelope's `data`; errors keep
// Chabi's status and error code.
app.MapPost("/register", (HttpRequest req, ChabiClient k, CancellationToken ct) => Forward(req, k.RegisterAsync, ct));
app.MapPost("/login", (HttpRequest req, ChabiClient k, CancellationToken ct) => Forward(req, k.LoginAsync, ct));
app.MapPost("/refresh", (HttpRequest req, ChabiClient k, CancellationToken ct) => Forward(req, k.RefreshAsync, ct));
app.MapPost("/logout", (HttpRequest req, ChabiClient k, CancellationToken ct) => Forward(req, k.LogoutAsync, ct));

// Authentication only: any valid token. Everything comes from the token's claims.
app.MapGet("/me", (ClaimsPrincipal user) => new
{
    sub = user.FindFirstValue("sub"),
    email = user.FindFirstValue("email"),
    roles = Values(user, "roles"),
    permissions = Values(user, "permissions"),
}).RequireAuthorization();

// Remote introspection: one network call per request, but it sees logouts and
// role changes immediately. The JwtBearer handler is not involved here.
app.MapGet("/me/live", async (HttpRequest req, ChabiClient k, ILogger<ChabiClient> log, CancellationToken ct) =>
{
    if (!AuthenticationHeaderValue.TryParse(req.Headers[HeaderNames.Authorization], out var header)
        || !"Bearer".Equals(header.Scheme, StringComparison.OrdinalIgnoreCase)
        || string.IsNullOrEmpty(header.Parameter))
    {
        return ChabiAuth.Error(401, "missing_token", "a bearer access token is required");
    }
    try
    {
        var token = await k.IntrospectAsync(header.Parameter, ct);
        return token.Active
            ? Results.Json(new { sub = token.Sub, email = token.Email, roles = token.Roles ?? [], permissions = token.Permissions ?? [] })
            : ChabiAuth.Error(401, "invalid_token", "the access token is no longer active");
    }
    catch (ChabiUnavailableException ex)
    {
        log.LogError(ex, "Introspection failed");
        return ChabiAuth.Error(502, "identity_unavailable", "the identity service is unavailable");
    }
});

// Permission-based authorization.
app.MapGet("/notes", () =>
{
    lock (notesLock)
    {
        return new { notes = notes.ToArray() };
    }
}).RequirePermission("notes:read");

app.MapPost("/notes", async (HttpRequest req, ClaimsPrincipal user) =>
{
    var text = await ReadJson(req) is { ValueKind: JsonValueKind.Object } body
        && body.TryGetProperty("text", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() : null;
    if (string.IsNullOrEmpty(text))
    {
        return ChabiAuth.Error(400, "validation_failed", "text is required");
    }
    var note = new Note(text, user.FindFirstValue("email") ?? "");
    lock (notesLock)
    {
        notes.Add(note);
    }
    return Results.Json(note, statusCode: 201);
}).RequirePermission("notes:write");

// Role-based authorization.
app.MapGet("/reports", () =>
{
    lock (notesLock)
    {
        return new Dictionary<string, int> { ["total_notes"] = notes.Count };
    }
}).RequireRole("editor");

app.Logger.LogInformation("Notes API starting (Chabi at {ChabiUrl}, issuer {Issuer})", chabi.Url, chabi.Issuer);
app.Run();
return 0;

// Relays a JSON request body to Chabi and unwraps the envelope.
async Task<IResult> Forward(HttpRequest request, Func<JsonElement, CancellationToken, Task<ChabiResponse>> call, CancellationToken ct)
{
    if (await ReadJson(request) is not { } body)
    {
        return ChabiAuth.Error(400, "invalid_json", "request body must be JSON");
    }
    try
    {
        var res = await call(body, ct);
        if (res.Status >= 400)
        {
            return Results.Json(new { error = res.Error }, statusCode: res.Status);
        }
        return res.Data is { } data ? Results.Json(data, statusCode: res.Status) : Results.StatusCode(res.Status);
    }
    catch (ChabiUnavailableException ex)
    {
        app.Logger.LogError(ex, "Call to Chabi failed");
        return ChabiAuth.Error(502, "identity_unavailable", "the identity service is unavailable");
    }
}

// Reads the body as JSON whatever the Content-Type; null if it is not valid JSON.
static async Task<JsonElement?> ReadJson(HttpRequest request)
{
    try
    {
        return await JsonSerializer.DeserializeAsync<JsonElement>(request.Body, cancellationToken: request.HttpContext.RequestAborted);
    }
    catch (JsonException)
    {
        return null;
    }
}

// Chabi's `roles` and `permissions` are JSON arrays; the handler turns each
// element into its own claim.
static string[] Values(ClaimsPrincipal user, string claimType) =>
    user.FindAll(claimType).Select(c => c.Value).ToArray();

record Note(string Text, string Author);
