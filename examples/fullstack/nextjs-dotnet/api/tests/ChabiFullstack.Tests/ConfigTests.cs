namespace ChabiFullstack.Tests;

public class ConfigTests
{
    private static Dictionary<string, string> Minimal() => new()
    {
        ["CHABI_CLIENT_ID"] = "client",
        ["CHABI_CLIENT_SECRET"] = "the-client-secret-value",
        ["SESSION_SECRET"] = "0123456789abcdef0123456789abcdef",
    };

    private static Config Load(Dictionary<string, string> values) => Config.From(k => values.GetValueOrDefault(k));

    [Fact]
    public void Defaults()
    {
        var c = Load(Minimal());
        Assert.Equal("http://localhost:8080", c.ChabiUrl);
        Assert.Equal("http://localhost:8080", c.ChabiIssuer);
        Assert.Equal("RS512", c.AccessTokenAlg);
        Assert.Equal("rest", c.Transport);
        Assert.Equal("127.0.0.1:9090", c.GrpcTarget);
        Assert.Equal(["client"], c.ApiAudiences);
        Assert.Equal("http://localhost:3002", c.AppOrigin);
        Assert.False(c.Secure);
        Assert.Equal("chabi-nextjs-dotnet", c.SessionCookieName);
        Assert.Equal("chabi-nextjs-dotnet-mfa", c.MfaCookieName);
        Assert.Equal(30, c.RefreshLeewaySeconds);
        Assert.Equal("127.0.0.1:9022", c.ListenAddr);
        Assert.False(c.TrustProxyHeaders);
    }

    [Fact]
    public void TrailingSlashesAndAudiences()
    {
        var v = Minimal();
        v["CHABI_URL"] = "http://chabi:8080/";
        v["API_AUDIENCES"] = " a , ,b,";
        var c = Load(v);
        Assert.Equal("http://chabi:8080", c.ChabiUrl);
        Assert.Equal("http://chabi:8080", c.ChabiIssuer);
        Assert.Equal(["a", "b"], c.ApiAudiences);
    }

    [Fact]
    public void HttpsOriginUsesHostPrefix()
    {
        var v = Minimal();
        v["APP_ORIGIN"] = "https://notes.example.com";
        var c = Load(v);
        Assert.True(c.Secure);
        Assert.Equal("__Host-chabi-nextjs-dotnet", c.SessionCookieName);
        Assert.Equal("__Host-chabi-nextjs-dotnet-mfa", c.MfaCookieName);
    }

    [Theory]
    [InlineData("CHABI_CLIENT_ID", null)]
    [InlineData("CHABI_CLIENT_SECRET", null)]
    [InlineData("SESSION_SECRET", null)]
    [InlineData("SESSION_SECRET", "short-secret-not-32-bytes-long!")]
    [InlineData("CHABI_ACCESS_TOKEN_ALG", "HS256")]
    [InlineData("CHABI_ACCESS_TOKEN_ALG", "none")]
    [InlineData("CHABI_ACCESS_TOKEN_ALG", "rs512")]
    [InlineData("CHABI_TRANSPORT", "REST")]
    [InlineData("CHABI_TRANSPORT", "soap")]
    [InlineData("API_AUDIENCES", " , ")]
    [InlineData("API_AUDIENCES", "a,*")]
    [InlineData("APP_ORIGIN", "http://localhost:3002/")]
    [InlineData("APP_ORIGIN", "http://localhost:3002/app")]
    [InlineData("APP_ORIGIN", "http://localhost:3002?x=1")]
    [InlineData("APP_ORIGIN", "http://localhost:3002#x")]
    [InlineData("APP_ORIGIN", "ftp://localhost")]
    [InlineData("APP_ORIGIN", "localhost:3002")]
    [InlineData("SESSION_COOKIE", "Chabi")]
    [InlineData("SESSION_COOKIE", "chabi_x")]
    [InlineData("SESSION_COOKIE", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("SESSION_REFRESH_LEEWAY_SECONDS", "-1")]
    [InlineData("SESSION_REFRESH_LEEWAY_SECONDS", "3601")]
    [InlineData("SESSION_REFRESH_LEEWAY_SECONDS", "ten")]
    [InlineData("TRUST_PROXY_HEADERS", "yes")]
    [InlineData("CHABI_URL", "chabi:8080")]
    [InlineData("CHABI_GRPC_TARGET", "grpc")]
    [InlineData("CHABI_GRPC_TARGET", "127.0.0.1:")]
    [InlineData("CHABI_GRPC_TARGET", ":9090")]
    [InlineData("CHABI_GRPC_TARGET", "127.0.0.1:99999")]
    [InlineData("CHABI_GRPC_TARGET", "host:9090/path")]
    public void InvalidSettingStopsTheStartNamingTheSetting(string key, string? value)
    {
        var v = Minimal();
        if (value is null)
        {
            v.Remove(key);
        }
        else
        {
            v[key] = value;
        }
        var e = Assert.Throws<ConfigException>(() => Load(v));
        Assert.Contains(key, e.Message);
        if (!string.IsNullOrEmpty(value) && value.Length > 3)
        {
            Assert.DoesNotContain(value, e.Message);
        }
    }

    [Fact]
    public void ToStringHidesSecrets()
    {
        var c = Load(Minimal());
        Assert.DoesNotContain("the-client-secret-value", c.ToString());
        Assert.DoesNotContain("0123456789abcdef0123456789abcdef", c.ToString());
    }

    [Fact]
    public void DotEnvFillsOnlyWhatTheEnvironmentLacks()
    {
        var path = Path.Combine(Path.GetTempPath(), "chabi-dotenv-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(path, "# comment\n\nCHABI_TEST_DOTENV_A=from-file\nCHABI_TEST_DOTENV_B='quoted'\nCHABI_TEST_DOTENV_C=from-file\n");
        try
        {
            Environment.SetEnvironmentVariable("CHABI_TEST_DOTENV_C", "from-env");
            DotEnv.Load(path);
            Assert.Equal("from-file", Environment.GetEnvironmentVariable("CHABI_TEST_DOTENV_A"));
            Assert.Equal("quoted", Environment.GetEnvironmentVariable("CHABI_TEST_DOTENV_B"));
            Assert.Equal("from-env", Environment.GetEnvironmentVariable("CHABI_TEST_DOTENV_C"));
        }
        finally
        {
            File.Delete(path);
            foreach (var k in new[] { "A", "B", "C" })
            {
                Environment.SetEnvironmentVariable("CHABI_TEST_DOTENV_" + k, null);
            }
        }
    }
}
