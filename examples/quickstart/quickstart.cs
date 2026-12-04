// Chabi quick start in C#: a .NET 10 file-based app. Nothing to install
// besides the .NET 10 SDK.
//
//   export CHABI_ADMIN_KEY=...   # the key Chabi was started with
//   dotnet run quickstart.cs
//
// It creates a tenant and an application, signs a user up and in, and asks
// Chabi who the access token belongs to. Every run uses new names, so you can
// run it as often as you like.

using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

var chabiUrl = (Environment.GetEnvironmentVariable("CHABI_URL") is { Length: > 0 } url ? url : "http://localhost:8080").TrimEnd('/');
var adminKey = Environment.GetEnvironmentVariable("CHABI_ADMIN_KEY");
if (string.IsNullOrEmpty(adminKey))
    Fail("CHABI_ADMIN_KEY is not set. Set it to the admin key you started Chabi with.");

using var http = new HttpClient();

// A short random suffix keeps names unique, so reruns never clash.
var suffix = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(3));
var admin = new AuthenticationHeaderValue("Bearer", adminKey);

// Step 1. As the administrator, create a tenant (an isolated set of users) and
// an application in it. A "confidential" application runs on a server and has
// a secret; your backend would keep these values in its configuration.
var tenant = await Call("POST", "/api/v1/tenants", admin,
    new JsonObject { ["slug"] = $"quickstart-{suffix}", ["name"] = $"Quick start {suffix}" });
var app = await Call("POST", $"/api/v1/tenants/{tenant["id"]}/applications", admin,
    new JsonObject { ["name"] = "quickstart-app", ["type"] = "confidential" });
var clientId = app["client_id"]!.GetValue<string>();
var clientSecret = app["client_secret"]!.GetValue<string>();
Console.WriteLine($"1. Created tenant \"quickstart-{suffix}\" and application {clientId}");

// The application proves who it is with its client ID and secret (HTTP Basic).
var client = new AuthenticationHeaderValue("Basic",
    Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}")));

// Step 2. Sign a user up: the request your own sign-up form would send.
var email = $"ada-{suffix}@example.com";
JsonObject Creds() => new() { ["email"] = email, ["password"] = "purple otter lamp 42" };
await Call("POST", "/api/v1/auth/register", client, Creds());
Console.WriteLine($"2. Signed up {email}");

// Step 3. Sign in with the same email and password. Chabi returns an access
// token: a short-lived, signed proof of who the user is.
var login = await Call("POST", "/api/v1/auth/login", client, Creds());
var token = login["access_token"]!.GetValue<string>();
Console.WriteLine($"3. Signed in and got an access token ({token[..8]}..., {token.Length} characters)");

// Step 4. Use the token like your app would, and ask Chabi whose it is.
var me = await Call("GET", "/api/v1/users/me", new AuthenticationHeaderValue("Bearer", token), null);
Console.WriteLine($"4. The token belongs to {me["email"]} (status: {me["status"]})");

// Step 5. Done.
Console.WriteLine("""
    5. Chabi works! Next:
       - Full examples in your language: https://github.com/rabbicse/chabi/tree/master/examples
       - Check tokens in your own API:   https://github.com/rabbicse/chabi#protecting-your-api
       - The full getting-started guide: https://github.com/rabbicse/chabi/blob/master/docs/getting-started.md
    """);

// Sends one request. Chabi answers with JSON: {"data": ...} when it works,
// and {"error": {"code": ..., "message": ...}} when it does not.
async Task<JsonNode> Call(string method, string path, AuthenticationHeaderValue auth, JsonObject? body)
{
    var request = new HttpRequestMessage(new HttpMethod(method), chabiUrl + path);
    request.Headers.Authorization = auth;
    if (body is not null)
        request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");

    HttpResponseMessage response;
    try
    {
        response = await http.SendAsync(request);
    }
    catch (HttpRequestException)
    {
        Fail($"Chabi is not reachable at {chabiUrl}. Is it running?");
        throw;
    }

    JsonNode? answer = null;
    try { answer = JsonNode.Parse(await response.Content.ReadAsStringAsync()); }
    catch (JsonException) { }
    if (!response.IsSuccessStatusCode)
    {
        var error = answer?["error"];
        Fail($"{method} {path} failed (HTTP {(int)response.StatusCode}): " +
             $"{error?["code"]?.ToString() ?? "unknown_error"}: {error?["message"]}");
    }
    return answer!["data"]!;
}

[System.Diagnostics.CodeAnalysis.DoesNotReturn]
static void Fail(string message)
{
    Console.Error.WriteLine("Error: " + message);
    Environment.Exit(1);
}
