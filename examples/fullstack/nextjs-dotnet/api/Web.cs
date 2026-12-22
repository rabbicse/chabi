using System.Net;
using System.Text;
using System.Text.Json;
using ChabiFullstack.Chabi;
using Microsoft.Net.Http.Headers;

namespace ChabiFullstack;

/// <summary>Error answers in the contract's shape (CONTRACT.md §8.1).</summary>
public static class Errors
{
    public static IResult Write(int status, string code, string message, IReadOnlyDictionary<string, string>? details = null)
    {
        object error = details is null
            ? new { code, message }
            : new { code, message, details };
        return Results.Json(new { error }, statusCode: status);
    }

    public static IResult Validation(string field, string message) =>
        Write(400, "validation_failed", "validation failed", new Dictionary<string, string> { [field] = message });

    /// <summary>
    /// A Chabi failure for the browser: its §8.3 code and status, <c>details</c> only for
    /// validation_failed (Chabi's other details can hold an MFA token), and Retry-After for
    /// 429 and 423.
    /// </summary>
    public static IResult FromChabi(HttpResponse response, ChabiError e)
    {
        var code = e.PublicCode;
        if (e.Status is 429 or 423 && e.Details.TryGetValue("retry_after_seconds", out var retry)
            && retry.Length is > 0 and < 10 && retry.All(char.IsAsciiDigit))
        {
            response.Headers.RetryAfter = retry;
        }
        var message = code == e.Code ? e.Message : "unexpected answer from the sign-in service";
        if (code == "validation_failed")
        {
            return Write(e.Status, code, message, e.Details);
        }
        return Write(e.Status, code, message);
    }
}

/// <summary>Request bodies: JSON objects of at most 16 KiB (CONTRACT.md §5).</summary>
public sealed class JsonBody
{
    public const int MaxBytes = 16 * 1024;
    private readonly JsonElement root;

    private JsonBody(JsonElement root) => this.root = root;

    /// <summary>The body, or the error answer (413 payload_too_large, 400 invalid_json).</summary>
    public static async Task<(JsonBody? Body, IResult? Error)> ReadAsync(HttpRequest request)
    {
        var buffer = new MemoryStream();
        var chunk = new byte[4096];
        int n;
        while ((n = await request.Body.ReadAsync(chunk, request.HttpContext.RequestAborted)) > 0)
        {
            buffer.Write(chunk, 0, n);
            if (buffer.Length > MaxBytes)
            {
                return (null, Errors.Write(413, "payload_too_large", "the request body is larger than 16 KiB"));
            }
        }
        try
        {
            using var doc = JsonDocument.Parse(buffer.ToArray());
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                return (new JsonBody(doc.RootElement.Clone()), null);
            }
        }
        catch (JsonException)
        {
        }
        return (null, Errors.Write(400, "invalid_json", "the request body must be a JSON object"));
    }

    /// <summary>A string member: "" when missing; an error answer when of another type.</summary>
    public bool TryString(string name, out string value, out IResult? error)
    {
        value = "";
        error = null;
        if (!root.TryGetProperty(name, out var v))
        {
            return true;
        }
        if (v.ValueKind == JsonValueKind.String)
        {
            try
            {
                value = v.GetString() ?? "";
                return true;
            }
            catch (InvalidOperationException)
            {
                // An escaped unpaired surrogate: not a valid string.
            }
        }
        error = Errors.Validation(name, "must be a string");
        return false;
    }
}

/// <summary>Who the browser is, as told to Chabi (CONTRACT.md §4.4).</summary>
public static class ClientMetaReader
{
    public const int MaxUserAgentBytes = 512;

    public static ClientMeta From(HttpContext ctx, bool trustProxyHeaders) =>
        new(UserAgent(ctx.Request.Headers.UserAgent.ToString()), Address(ctx, trustProxyHeaders));

    private static string Address(HttpContext ctx, bool trustProxyHeaders)
    {
        if (trustProxyHeaders)
        {
            // The right-most entry of the last X-Forwarded-For line: the one our proxy added.
            var lines = ctx.Request.Headers["X-Forwarded-For"];
            if (lines.Count > 0 && lines[^1] is { } last
                && IPAddress.TryParse(last.Split(',')[^1].Trim(), out var forwarded))
            {
                return Show(forwarded);
            }
        }
        return ctx.Connection.RemoteIpAddress is { } peer ? Show(peer) : "";
    }

    private static string Show(IPAddress ip) => (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();

    private static string UserAgent(string value)
    {
        if (Encoding.UTF8.GetByteCount(value) <= MaxUserAgentBytes)
        {
            return value;
        }
        var bytes = 0;
        var cut = new StringBuilder();
        foreach (var rune in value.EnumerateRunes())
        {
            bytes += rune.Utf8SequenceLength;
            if (bytes > MaxUserAgentBytes)
            {
                break;
            }
            cut.Append(rune.ToString());
        }
        return cut.ToString();
    }
}

/// <summary>Response headers and the cross-site request check (CONTRACT.md §4.1, §4.5).</summary>
public static class Guards
{
    public const string Csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

    /// <summary>Sets the security headers on every response, whatever produced it.</summary>
    public static IApplicationBuilder UseSecurityHeaders(this IApplicationBuilder app, Config cfg) =>
        app.Use((ctx, next) =>
        {
            ctx.Response.OnStarting(() =>
            {
                var h = ctx.Response.Headers;
                h.ContentSecurityPolicy = cfg.Secure ? Csp + "; upgrade-insecure-requests" : Csp;
                h.XContentTypeOptions = "nosniff";
                h["Referrer-Policy"] = "no-referrer";
                if (cfg.Secure)
                {
                    h.StrictTransportSecurity = "max-age=63072000; includeSubDomains";
                }
                // Everything this backend serves is /bff or /api: nothing is cached.
                h.CacheControl = "no-store";
                return Task.CompletedTask;
            });
            return next(ctx);
        });

    /// <summary>
    /// Anything unexpected is logged and answered 500 internal_error in the contract's error
    /// shape (the security headers still apply: they are added when the response starts).
    /// </summary>
    public static IApplicationBuilder UseInternalErrors(this IApplicationBuilder app) =>
        app.Use(async (ctx, next) =>
        {
            try
            {
                await next(ctx);
            }
            catch (Exception e) when (!ctx.Response.HasStarted && !ctx.RequestAborted.IsCancellationRequested)
            {
                ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("ChabiFullstack.Errors")
                    .LogError(e, "Unhandled error on {Method} {Path}", ctx.Request.Method, ctx.Request.Path);
                ctx.Response.Clear();
                await Errors.Write(500, "internal_error", "something went wrong").ExecuteAsync(ctx);
            }
        });

    /// <summary>
    /// Before everything that reads a path: the raw request target decides, not the decoded
    /// Request.Path. The raw path (without its query) must equal Request.Path.Value and be
    /// canonical: no '%' (except in the {id} of /bff/sessions and /bff/notes), ';', empty or '.'/'..'
    /// segments, no trailing slash, and a /bff or /api prefix in lower case. Anything else is
    /// refused with 404 before routing or sign-in, whatever Origin it carries. An empty RawTarget falls back to Request.Path.Value, and a
    /// non-origin-form target (absolute-form, '*') for an API path is 400. Fails closed.
    /// </summary>
    public static IApplicationBuilder UseCanonicalPaths(this IApplicationBuilder app) =>
        app.Use(async (ctx, next) =>
        {
            var decodedPath = ctx.Request.Path.Value ?? "";
            var raw = ctx.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>()?.RawTarget;
            if (string.IsNullOrEmpty(raw))
            {
                raw = decodedPath;
            }
            if (!raw.StartsWith('/'))
            {
                if (MentionsApi(decodedPath) || MentionsApi(raw))
                {
                    await Errors.Write(400, "validation_failed", "bad request target").ExecuteAsync(ctx);
                    return;
                }
                await next(ctx);
                return;
            }
            var end = raw.IndexOfAny(['?', '#']);
            var path = end < 0 ? raw : raw[..end];
            var segments = path.Split('/');
            // The one place a percent escape is legitimate: the {id} of /bff/sessions/{id} and
            // /bff/notes/{id}; the handler validates it (and answers 404 for a bad one).
            var idTail = segments.Length == 4 && segments[1] == "bff" && segments[2] is "sessions" or "notes";
            var routePart = idTail ? string.Join('/', segments[..3]) : path;
            // API-bound: the first segment cut at ';' and case-folded is api or bff. It must be
            // spelled exactly: no escapes, ';', empty or dot segments, trailing slash, upper case.
            var first = segments.Length > 1 ? segments[1] : "";
            var cut = first.Contains(';') ? first[..first.IndexOf(';')] : first;
            var apiBound = cut.Equals("api", StringComparison.OrdinalIgnoreCase) || cut.Equals("bff", StringComparison.OrdinalIgnoreCase)
                || Uri.UnescapeDataString(first).Equals("api", StringComparison.OrdinalIgnoreCase)
                || Uri.UnescapeDataString(first).Equals("bff", StringComparison.OrdinalIgnoreCase);
            var canonical = (idTail ? path.StartsWith(routePart + "/", StringComparison.Ordinal) : string.Equals(path, decodedPath, StringComparison.Ordinal))
                && !routePart.Contains('%') && !path.Contains(';') && !path.Contains("//")
                && !segments.Any(x => x is "." or "..")
                && !(path.Length > 1 && path.EndsWith('/'))
                && (!apiBound || first is "bff" or "api");
            if (!canonical)
            {
                await Errors.Write(404, "not_found", "not found").ExecuteAsync(ctx);
                return;
            }
            await next(ctx);
        });

    private static bool MentionsApi(string path) =>
        path.Contains("bff", StringComparison.OrdinalIgnoreCase) || path.Contains("api", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Before routing, reading the body or opening a cookie: every request that is not GET or
    /// HEAD needs Origin equal to APP_ORIGIN byte for byte and a JSON content type, else 403
    /// forbidden_origin. Only /api is exempt (it ignores cookies and needs a bearer token);
    /// checking everything else, not just /bff, leaves no path spelling to slip through.
    /// </summary>
    public static IApplicationBuilder UseCrossSiteCheck(this IApplicationBuilder app, Config cfg) =>
        app.Use(async (ctx, next) =>
        {
            var request = ctx.Request;
            if (!HttpMethods.IsGet(request.Method) && !HttpMethods.IsHead(request.Method)
                && !request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase)
                && !(SameOrigin(request, cfg.AppOrigin) && IsJson(request)))
            {
                await Errors.Write(403, "forbidden_origin", "cross-site request refused").ExecuteAsync(ctx);
                return;
            }
            await next(ctx);
        });

    private static bool SameOrigin(HttpRequest request, string origin)
    {
        var values = request.Headers.Origin;
        return values.Count == 1 && string.Equals(values[0], origin, StringComparison.Ordinal);
    }

    private static bool IsJson(HttpRequest request) =>
        request.Headers.ContentType.Count == 1
        && MediaTypeHeaderValue.TryParse(request.Headers.ContentType[0], out var type)
        && type.MediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase);
}
