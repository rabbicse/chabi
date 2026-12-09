using System.Text.Json;
using Microsoft.AspNetCore.Http;

namespace ChabiFullstack;

/// <summary>The session cookie's payload (CONTRACT.md §3.3). Never logged, never in a response body.</summary>
public sealed record SessionPayload(string AccessToken, string RefreshToken, long ExpiresAt, string SessionId)
{
    public override string ToString() => $"SessionPayload {{ SessionId = {SessionId}, ExpiresAt = {ExpiresAt} }}";
}

/// <summary>The MFA step cookie's payload.</summary>
public sealed record MfaPayload(string MfaToken, long ExpiresAt)
{
    public override string ToString() => $"MfaPayload {{ ExpiresAt = {ExpiresAt} }}";
}

/// <summary>What a request carried for one cookie.</summary>
public enum CookieState { Absent, Invalid, Valid }

/// <summary>Reads and writes the two sealed cookies (CONTRACT.md §3).</summary>
public sealed class SessionCookies(Config cfg, TimeProvider clock)
{
    /// <summary>Used when Chabi sends no refresh lifetime: 30 days.</summary>
    public const int DefaultSessionMaxAge = 2_592_000;
    public const int MfaMaxAge = 300;

    private readonly Sealer session = new(cfg.SessionSecret, Sealer.SessionInfo);
    private readonly Sealer mfa = new(cfg.SessionSecret, Sealer.MfaInfo);

    public string SessionName => cfg.SessionCookieName;
    public string MfaName => cfg.MfaCookieName;

    public (CookieState State, SessionPayload? Payload) ReadSession(HttpRequest request)
    {
        if (!request.Cookies.TryGetValue(SessionName, out var value))
        {
            return (CookieState.Absent, null);
        }
        var plain = session.Open(SessionName, value);
        var payload = plain is null ? null : ParseSession(plain);
        return payload is null ? (CookieState.Invalid, null) : (CookieState.Valid, payload);
    }

    public (CookieState State, MfaPayload? Payload) ReadMfa(HttpRequest request)
    {
        if (!request.Cookies.TryGetValue(MfaName, out var value))
        {
            return (CookieState.Absent, null);
        }
        var plain = mfa.Open(MfaName, value);
        var payload = plain is null ? null : ParseMfa(plain, clock.GetUtcNow().ToUnixTimeSeconds());
        return payload is null ? (CookieState.Invalid, null) : (CookieState.Valid, payload);
    }

    public void SetSession(HttpResponse response, SessionPayload payload, long refreshExpiresIn)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["access_token"] = payload.AccessToken,
            ["refresh_token"] = payload.RefreshToken,
            ["expires_at"] = payload.ExpiresAt,
            ["session_id"] = payload.SessionId,
        });
        var maxAge = refreshExpiresIn > 0 ? (int)Math.Min(refreshExpiresIn, int.MaxValue) : DefaultSessionMaxAge;
        Append(response, SessionName, session.Seal(SessionName, json), maxAge);
    }

    public void SetMfa(HttpResponse response, MfaPayload payload)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["mfa_token"] = payload.MfaToken,
            ["expires_at"] = payload.ExpiresAt,
        });
        Append(response, MfaName, mfa.Seal(MfaName, json), MfaMaxAge);
    }

    public void ClearSession(HttpResponse response) => Append(response, SessionName, "", 0);
    public void ClearMfa(HttpResponse response) => Append(response, MfaName, "", 0);

    // Written by hand so the attributes are exactly the contract's: never Domain, never
    // Partitioned. A later write for the same name replaces an earlier one in this response.
    private void Append(HttpResponse response, string name, string value, int maxAge)
    {
        var line = $"{name}={value}; Path=/; Max-Age={maxAge}; HttpOnly; SameSite=Lax" + (cfg.Secure ? "; Secure" : "");
        var others = response.Headers.SetCookie.Where(l => l is not null && !l.StartsWith(name + "=", StringComparison.Ordinal));
        response.Headers.SetCookie = new Microsoft.Extensions.Primitives.StringValues([.. others, line]);
    }

    /// <summary>A session payload, or null unless it is a JSON object with every member of the right type.</summary>
    public static SessionPayload? ParseSession(byte[] json)
    {
        using var doc = TryParseObject(json);
        if (doc is null)
        {
            return null;
        }
        var root = doc.RootElement;
        return Str(root, "access_token") is { } access
            && Str(root, "refresh_token") is { } refresh
            && Int(root, "expires_at") is { } expiresAt
            && Str(root, "session_id") is { } sessionId
            ? new SessionPayload(access, refresh, expiresAt, sessionId)
            : null;
    }

    /// <summary>An MFA payload, or null when malformed or when <c>expires_at</c> has passed.</summary>
    public static MfaPayload? ParseMfa(byte[] json, long now)
    {
        using var doc = TryParseObject(json);
        if (doc is null)
        {
            return null;
        }
        var root = doc.RootElement;
        return Str(root, "mfa_token") is { } token && Int(root, "expires_at") is { } expiresAt && now < expiresAt
            ? new MfaPayload(token, expiresAt)
            : null;
    }

    private static JsonDocument? TryParseObject(byte[] json)
    {
        try
        {
            var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                return doc;
            }
            doc.Dispose();
        }
        catch (JsonException)
        {
        }
        return null;
    }

    private static string? Str(JsonElement e, string name)
    {
        if (!e.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.String)
        {
            return null;
        }
        try
        {
            return v.GetString();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static long? Int(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : null;
}
