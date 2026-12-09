using ChabiFullstack.Chabi;

namespace ChabiFullstack;

/// <summary>
/// The bearer API, <c>/api/*</c> (CONTRACT.md §6), for mobile apps and tests. The access
/// token is verified locally against API_AUDIENCES; cookies are ignored, there is no
/// cross-site check and no Chabi call except fetching the key set.
/// </summary>
public static class Resource
{
    public static void Map(IEndpointRouteBuilder app)
    {
        // Typed as a Func so the handler's IResult is written (a bare HttpContext lambda would
        // bind as a RequestDelegate and drop it).
        app.MapGet("/api/me", (Func<HttpContext, Task<IResult>>)(c => WithBearer(c, v => Task.FromResult(Results.Json(new
        {
            sub = v.Sub,
            email = v.Email,
            roles = v.Roles,
            permissions = v.Permissions,
            session_id = v.SessionId,
        })))));
        app.MapGet("/api/notes", (HttpContext c, NoteStore notes) => WithBearer(c, v => Task.FromResult(notes.List(v))));
        app.MapPost("/api/notes", (HttpContext c, NoteStore notes) => WithBearer(c, v => notes.AddAsync(v, c.Request)));
        app.MapDelete("/api/notes/{id}", (HttpContext c, string id, NoteStore notes) => WithBearer(c, v => Task.FromResult(notes.Delete(v, id))));
        app.MapGet("/api/reports", (HttpContext c, NoteStore notes) => WithBearer(c, v => Task.FromResult(notes.Report(v))));
    }

    private static async Task<IResult> WithBearer(HttpContext ctx, Func<Viewer, Task<IResult>> handle)
    {
        var token = BearerToken(ctx.Request);
        if (token is null)
        {
            return Unauthorized(ctx, "missing_token", "a bearer access token is required");
        }
        var (viewer, code) = await AccessTokens.VerifyAsync(ctx, AccessTokens.BearerScheme, token);
        if (viewer is not null)
        {
            return await handle(viewer);
        }
        if (code == ChabiError.Unavailable)
        {
            return Errors.Write(503, code, "the sign-in service's keys are unavailable");
        }
        return Unauthorized(ctx, code!, code == "token_expired" ? "the access token has expired" : "the access token is invalid");
    }

    /// <summary>The token of <c>Authorization: Bearer &lt;token&gt;</c> (scheme case-insensitive), else null.</summary>
    internal static string? BearerToken(HttpRequest request)
    {
        var values = request.Headers.Authorization;
        if (values.Count != 1 || values[0] is not { } header)
        {
            return null;
        }
        var space = header.IndexOf(' ');
        if (space <= 0 || !header[..space].Equals("Bearer", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        var token = header[(space + 1)..].Trim();
        return token.Length > 0 && !token.Contains(' ') ? token : null;
    }

    private static IResult Unauthorized(HttpContext ctx, string code, string message)
    {
        ctx.Response.Headers.WWWAuthenticate = $"Bearer error=\"{code}\"";
        return Errors.Write(401, code, message);
    }
}
