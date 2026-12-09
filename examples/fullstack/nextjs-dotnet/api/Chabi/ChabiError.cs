namespace ChabiFullstack.Chabi;

/// <summary>
/// A failure from Chabi, or from reaching it, with Chabi's code (CONTRACT.md §8). The HTTP
/// status comes from the code, never from the transport, so all three transports agree.
/// </summary>
public sealed class ChabiError : Exception
{
    public const string Unavailable = "chabi_unavailable";
    public const string Upstream = "upstream_error";

    private static readonly IReadOnlyDictionary<string, string> NoDetails = new Dictionary<string, string>();

    // CONTRACT.md §8.3: Chabi's codes passed through, with their status.
    private static readonly Dictionary<string, int> PassedThrough = new()
    {
        ["validation_failed"] = 400, ["invalid_json"] = 400, ["invalid_input"] = 400, ["invalid_request"] = 400,
        ["invalid_client"] = 401, ["invalid_credentials"] = 401, ["invalid_token"] = 401, ["unauthenticated"] = 401,
        ["invalid_refresh_token"] = 401, ["refresh_token_reused"] = 401, ["invalid_mfa_token"] = 401,
        ["invalid_mfa_code"] = 401, ["recent_sign_in_required"] = 401,
        ["forbidden"] = 403, ["account_disabled"] = 403, ["email_not_verified"] = 403, ["mfa_unavailable"] = 403,
        ["origin_not_allowed"] = 403,
        ["not_found"] = 404,
        ["email_taken"] = 409, ["conflict"] = 409, ["mfa_already_enabled"] = 409, ["mfa_not_enabled"] = 409,
        ["mfa_not_started"] = 409, ["mfa_busy"] = 409,
        ["payload_too_large"] = 413,
        ["account_locked"] = 423,
        ["rate_limited"] = 429,
    };

    public ChabiError(string code, string message, IReadOnlyDictionary<string, string>? details = null, Exception? inner = null)
        : base(message, inner)
    {
        Code = code;
        Details = details ?? NoDetails;
    }

    /// <summary>Chabi's code as received (or chabi_unavailable / upstream_error from the client itself).</summary>
    public string Code { get; }

    /// <summary>Chabi's details, all strings. May hold an MFA token: never sent to a browser as is.</summary>
    public IReadOnlyDictionary<string, string> Details { get; }

    /// <summary>The code the browser sees: Chabi's when §8.3 lists it, else upstream_error.</summary>
    public string PublicCode => PassedThrough.ContainsKey(Code) || Code == Unavailable ? Code : Upstream;

    /// <summary>The status the browser sees.</summary>
    public int Status => PassedThrough.TryGetValue(Code, out var s) ? s : Code == Unavailable ? 503 : 502;

    /// <summary>A refresh answered like this is refused for good (CONTRACT.md §4.2): status 400, 401 or 403.</summary>
    public bool RefusesRefresh => PassedThrough.TryGetValue(Code, out var s) && s is 400 or 401 or 403;

    public static ChabiError NotReachable(string message, Exception? inner = null) => new(Unavailable, message, null, inner);
    public static ChabiError BadAnswer(string message, Exception? inner = null) => new(Upstream, message, null, inner);
}
