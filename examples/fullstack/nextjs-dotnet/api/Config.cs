using System.Text;
using System.Text.RegularExpressions;

namespace ChabiFullstack;

/// <summary>A setting is missing or invalid. The message names the setting, never its value.</summary>
public sealed class ConfigException(string message) : Exception(message);

/// <summary>The backend's settings (CONTRACT.md §2.2), read once at start.</summary>
public sealed partial class Config
{
    public const string StackId = "nextjs-dotnet";
    public const string BackendName = "dotnet";

    public required string ChabiUrl { get; init; }
    public required string ChabiIssuer { get; init; }
    public required string AccessTokenAlg { get; init; }
    public required string ClientId { get; init; }
    public required string ClientSecret { get; init; }
    public required string Transport { get; init; }
    public required string GrpcTarget { get; init; }
    public required IReadOnlyList<string> ApiAudiences { get; init; }
    public required string AppOrigin { get; init; }
    public required string SessionSecret { get; init; }
    public required string SessionCookie { get; init; }
    public required int RefreshLeewaySeconds { get; init; }
    public required string ListenAddr { get; init; }
    public required bool TrustProxyHeaders { get; init; }

    /// <summary>An https origin turns on Secure cookies, the __Host- prefix and HSTS.</summary>
    public bool Secure => AppOrigin.StartsWith("https://", StringComparison.Ordinal);
    public string SessionCookieName => (Secure ? "__Host-" : "") + SessionCookie;
    public string MfaCookieName => SessionCookieName + "-mfa";
    public string JwksUrl => ChabiUrl + "/.well-known/jwks.json";

    // Never print the secrets.
    public override string ToString() =>
        $"Config {{ ChabiUrl = {ChabiUrl}, Transport = {Transport}, AppOrigin = {AppOrigin}, ListenAddr = {ListenAddr} }}";

    [GeneratedRegex(@"\A[a-z0-9-]{1,40}\z")]
    private static partial Regex CookieNamePattern();

    [GeneratedRegex(@"\Ahttps?://[^/?#@\s]+\z")]
    private static partial Regex OriginPattern();

    /// <summary>Reads and checks every setting; <paramref name="get"/> returns null for an unset one.</summary>
    public static Config From(Func<string, string?> get)
    {
        string Opt(string key, string fallback) => get(key) is { Length: > 0 } v ? v : fallback;
        string Req(string key) => get(key) is { Length: > 0 } v ? v : throw new ConfigException($"{key} is required");

        var chabiUrl = Opt("CHABI_URL", "http://localhost:8080").TrimEnd('/');
        if (!IsHttpUrl(chabiUrl))
        {
            throw new ConfigException("CHABI_URL must be an http or https URL");
        }
        var issuer = Opt("CHABI_ISSUER", chabiUrl).TrimEnd('/');

        // Only these three, so a typo can never turn on another kind of algorithm.
        var alg = Opt("CHABI_ACCESS_TOKEN_ALG", "RS512");
        if (alg is not ("RS256" or "RS384" or "RS512"))
        {
            throw new ConfigException("CHABI_ACCESS_TOKEN_ALG must be RS256, RS384 or RS512");
        }

        var clientId = Req("CHABI_CLIENT_ID");
        var clientSecret = Req("CHABI_CLIENT_SECRET");

        var transport = Opt("CHABI_TRANSPORT", "rest");
        if (transport is not ("rest" or "graphql" or "grpc"))
        {
            throw new ConfigException("CHABI_TRANSPORT must be rest, graphql or grpc");
        }

        // Checked here so a bad value stops the start instead of failing every gRPC call.
        var grpcTarget = Opt("CHABI_GRPC_TARGET", "127.0.0.1:9090");
        if (!IsHostPort(grpcTarget))
        {
            throw new ConfigException("CHABI_GRPC_TARGET must be host:port");
        }

        var audiences = Opt("API_AUDIENCES", clientId)
            .Split(',').Select(a => a.Trim()).Where(a => a.Length > 0).ToList();
        if (audiences.Count == 0 || audiences.Contains("*"))
        {
            throw new ConfigException("API_AUDIENCES must list at least one client ID and no *");
        }

        var origin = Opt("APP_ORIGIN", "http://localhost:3002");
        if (!OriginPattern().IsMatch(origin) || !Uri.TryCreate(origin, UriKind.Absolute, out _))
        {
            throw new ConfigException("APP_ORIGIN must be scheme://host[:port] with scheme http or https and no path, query or fragment");
        }

        var secret = Req("SESSION_SECRET");
        if (Encoding.UTF8.GetByteCount(secret) < 32)
        {
            throw new ConfigException("SESSION_SECRET must be at least 32 bytes");
        }

        var cookie = Opt("SESSION_COOKIE", "chabi-nextjs-dotnet");
        if (!CookieNamePattern().IsMatch(cookie))
        {
            throw new ConfigException("SESSION_COOKIE must be 1 to 40 characters from a-z, 0-9 and -");
        }

        var leewayText = Opt("SESSION_REFRESH_LEEWAY_SECONDS", "30");
        if (!int.TryParse(leewayText, System.Globalization.NumberStyles.None, null, out var leeway) || leeway > 3600)
        {
            throw new ConfigException("SESSION_REFRESH_LEEWAY_SECONDS must be an integer from 0 to 3600");
        }

        var trust = Opt("TRUST_PROXY_HEADERS", "false") switch
        {
            "true" => true,
            "false" => false,
            _ => throw new ConfigException("TRUST_PROXY_HEADERS must be true or false"),
        };

        return new Config
        {
            ChabiUrl = chabiUrl,
            ChabiIssuer = issuer,
            AccessTokenAlg = alg,
            ClientId = clientId,
            ClientSecret = clientSecret,
            Transport = transport,
            GrpcTarget = grpcTarget,
            ApiAudiences = audiences,
            AppOrigin = origin,
            SessionSecret = secret,
            SessionCookie = cookie,
            RefreshLeewaySeconds = leeway,
            ListenAddr = Opt("LISTEN_ADDR", "127.0.0.1:9022"),
            TrustProxyHeaders = trust,
        };
    }

    private static bool IsHostPort(string value)
    {
        var colon = value.LastIndexOf(':');
        if (colon <= 0 || !int.TryParse(value[(colon + 1)..], System.Globalization.NumberStyles.None, null, out var port)
            || port is < 1 or > 65535)
        {
            return false;
        }
        return Uri.TryCreate("http://" + value, UriKind.Absolute, out var uri) && uri.Host.Length > 0
            && uri.AbsolutePath == "/" && uri.Query == "" && uri.Fragment == "" && uri.UserInfo == "";
    }

    private static bool IsHttpUrl(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
        && value.StartsWith(uri.Scheme + "://", StringComparison.Ordinal);
}

/// <summary>Loads KEY=VALUE lines from a .env file into the environment, never over a set variable.</summary>
public static class DotEnv
{
    public static void Load(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }
        foreach (var raw in File.ReadAllLines(path))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            var eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }
            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (value.Length >= 2 && (value[0] == '"' || value[0] == '\'') && value[^1] == value[0])
            {
                value = value[1..^1];
            }
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable(key)))
            {
                Environment.SetEnvironmentVariable(key, value);
            }
        }
    }
}
