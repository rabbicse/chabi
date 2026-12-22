// The .NET backend of the nextjs-dotnet full-stack example (examples/fullstack/CONTRACT.md):
// a backend-for-frontend for the Next.js web app (/bff/*) and a notes resource server for
// bearer tokens (/api/*). It holds the client secret of one confidential Chabi application,
// keeps each user's tokens in a sealed httpOnly cookie, and calls Chabi through IChabiClient.
// CHABI_TRANSPORT picks REST, GraphQL or gRPC for every call to Chabi. gRPC is plaintext
// HTTP/2 (Chabi's listener has no TLS): keep CHABI_GRPC_TARGET on loopback or a private network.

using System.Net.Http.Headers;
using ChabiFullstack;
using ChabiFullstack.Chabi;
using Microsoft.AspNetCore.DataProtection;

DotEnv.Load(Path.Combine(Directory.GetCurrentDirectory(), ".env"));
var builder = WebApplication.CreateBuilder(args);

Config cfg;
try
{
    cfg = Config.From(key => builder.Configuration[key]);
}
catch (ConfigException e)
{
    Console.Error.WriteLine($"error: {e.Message}");
    return 1;
}

builder.WebHost.UseUrls("http://" + cfg.ListenAddr);
builder.WebHost.ConfigureKestrel(k => k.AddServerHeader = false);
// HttpClient logs request URLs at Information; nothing secret is in them, but keep it quiet.
builder.Logging.AddFilter("System.Net.Http.HttpClient", LogLevel.Warning);

var services = builder.Services;
services.AddSingleton(cfg);
services.AddSingleton(TimeProvider.System);
services.AddSingleton<SessionCookies>();
services.AddSingleton<Refresher>();
services.AddHostedService<RefreshSweeper>();
services.AddSingleton<NoteStore>();
services.AddTransient<Bff>();
services.AddSingleton(new ChabiCredentials(cfg.ClientId, cfg.ClientSecret));
static void ChabiHttp(HttpClient http, Config cfg)
{
    http.BaseAddress = new Uri(cfg.ChabiUrl + "/");
    http.Timeout = RestChabiClient.Timeout;
    http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
}

switch (cfg.Transport)
{
    case "graphql":
        services.AddHttpClient<GraphqlChabiClient>(http => ChabiHttp(http, cfg))
            .ConfigurePrimaryHttpMessageHandler(RestChabiClient.NewHandler);
        services.AddTransient<IChabiClient>(sp => sp.GetRequiredService<GraphqlChabiClient>());
        break;
    case "grpc":
        // The HTTP client factory is not used: the channel owns its connection and lives as long as the app.
        services.AddSingleton<IChabiClient>(sp => new GrpcChabiClient(
            GrpcChabiClient.NewChannel("http://" + cfg.GrpcTarget), sp.GetRequiredService<ChabiCredentials>(), Config.StackId));
        break;
    default:
        services.AddHttpClient<RestChabiClient>(http => ChabiHttp(http, cfg))
            .ConfigurePrimaryHttpMessageHandler(RestChabiClient.NewHandler);
        services.AddTransient<IChabiClient>(sp => sp.GetRequiredService<RestChabiClient>());
        break;
}
AccessTokens.Add(services, cfg);
// Authentication brings ASP.NET Core Data Protection, which nothing here uses (the cookies
// are sealed by Sealer). Keep its keys in memory so it writes no key files to disk.
services.AddDataProtection().UseEphemeralDataProtectionProvider();

var app = builder.Build();

app.UseSecurityHeaders(cfg);
app.UseInternalErrors();
// Unknown paths and methods get the contract's error body (CONTRACT.md §5.17).
app.UseStatusCodePages(async context =>
{
    var response = context.HttpContext.Response;
    var result = response.StatusCode switch
    {
        404 => Errors.Write(404, "not_found", "not found"),
        405 => Errors.Write(405, "method_not_allowed", "method not allowed"),
        500 => Errors.Write(500, "internal_error", "something went wrong"),
        _ => null,
    };
    if (result is not null)
    {
        await result.ExecuteAsync(context.HttpContext);
    }
});
app.UseCanonicalPaths();
app.UseCrossSiteCheck(cfg);
app.UseRouting();

app.MapGet("/healthz", () => Results.Json(new { status = "ok" }));
Bff.Map(app);
Resource.Map(app);

app.Run();
return 0;

/// <summary>Visible to the tests' WebApplicationFactory.</summary>
public partial class Program;
