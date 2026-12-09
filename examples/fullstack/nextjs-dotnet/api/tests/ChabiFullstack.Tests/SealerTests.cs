using System.Text;

namespace ChabiFullstack.Tests;

public class SealerTests
{
    private const string Secret = "0123456789abcdef0123456789abcdef";

    // CONTRACT.md §3.2, made by examples/fullstack/contract/tools/seal_vector.go (Go's
    // crypto/hkdf and crypto/cipher).
    private const string SessionKeyHex = "24d39f60f708e88e737e43929fa57625dd7273a99d5bb5e2f003483104a6a223";
    private const string MfaKeyHex = "efc7666b2ca36e27ba1927631ce7a7c3ca3a1a02031b5b2c7e94df38d02114e6";
    private const string SessionJson = """{"access_token":"a","refresh_token":"r","expires_at":1700000000,"session_id":"s"}""";
    private const string SessionVector = "AAECAwQFBgcICQoLTIA6TaaDoBQylQb0C-HkQ21XtL0YyDgF8h8DayDZnDNcPFmjGmVV_o7AUOlmJTtCS47iHgHg3DW7Q5ArXdL00MukAbjNFOOYRYmz83Ih-IWBTeJgHSU4A63KGXBEPOd4Dg";
    private const string MfaJson = """{"mfa_token":"m","expires_at":1700000300}""";
    private const string MfaVector = "AAECAwQFBgcICQoLsilGDERInaRxr7CB1_cK6wKG5BJAXHFmR_XNnPjRkq4NfXFK1f-i9aYBQeNElGHUvx6JvUxXv4Ur";
    private static readonly byte[] FixedNonce = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

    [Fact]
    public void RoundTrip()
    {
        var sealer = new Sealer(Secret, Sealer.SessionInfo);
        var sealed1 = sealer.Seal("chabi-nextjs-dotnet", Encoding.UTF8.GetBytes("{\"x\":1}"));
        var sealed2 = sealer.Seal("chabi-nextjs-dotnet", Encoding.UTF8.GetBytes("{\"x\":1}"));
        Assert.NotEqual(sealed1, sealed2); // a fresh nonce every time
        Assert.Equal("{\"x\":1}", Encoding.UTF8.GetString(sealer.Open("chabi-nextjs-dotnet", sealed1)!));
        Assert.Matches("^[A-Za-z0-9_-]+$", sealed1);
    }

    [Fact]
    public void TamperedValueDoesNotOpen()
    {
        var sealer = new Sealer(Secret, Sealer.SessionInfo);
        var value = sealer.Seal("n", Encoding.UTF8.GetBytes("{}"));
        foreach (var i in new[] { 0, 13, value.Length - 1 })
        {
            var chars = value.ToCharArray();
            chars[i] = chars[i] == 'A' ? 'B' : 'A';
            Assert.Null(sealer.Open("n", new string(chars)));
        }
    }

    [Fact]
    public void WrongCookieNameDoesNotOpen()
    {
        var sealer = new Sealer(Secret, Sealer.SessionInfo);
        var value = sealer.Seal("chabi-nextjs-dotnet", Encoding.UTF8.GetBytes("{}"));
        Assert.Null(sealer.Open("chabi-nextjs-dotnet-mfa", value));
        Assert.Null(sealer.Open("__Host-chabi-nextjs-dotnet", value));
    }

    [Fact]
    public void OtherPurposeKeyDoesNotOpen()
    {
        var value = new Sealer(Secret, Sealer.SessionInfo).Seal("n", Encoding.UTF8.GetBytes("{}"));
        Assert.Null(new Sealer(Secret, Sealer.MfaInfo).Open("n", value));
    }

    [Fact]
    public void ShortSecretIsRefused()
    {
        Assert.Throws<ArgumentException>(() => new Sealer(new string('x', 31), Sealer.SessionInfo));
        // Counted as UTF-8 bytes: 16 two-byte characters are 32 bytes.
        _ = new Sealer(new string('é', 16), Sealer.SessionInfo);
    }

    [Theory]
    [InlineData("")]
    [InlineData("AAECAwQFBgcICQoLsilGDERInaRxr7CB1_cK6wKG5BJAXHFmR_XNnPjRkq4NfXFK1f-i9aYBQeNElGHUvx6JvUxXv4Ur=")]
    [InlineData("AAECAwQFBgcICQoLsilGDERInaRxr7CB1/cK6wKG5BJAXHFmR_XNnPjRkq4NfXFK1f-i9aYBQeNElGHUvx6JvUxXv4Ur")]
    [InlineData("AAECAwQFBgcICQoLsilGDERInaRxr7CB1 cK6wKG5BJAXHFmR_XNnPjRkq4NfXFK1f-i9aYBQeNElGHUvx6JvUxXv4Ur")]
    [InlineData("AAECAwQFBgcICQoLAAAAAAAAAAAAAAAAAAAAAA")] // 38 characters: 28 bytes
    [InlineData("AAECAwQFBgcICQoLAAAAAAAA")] // 18 bytes: shorter than nonce and tag
    [InlineData("A")]
    public void MalformedValueDoesNotOpen(string value)
    {
        var sealer = new Sealer(Secret, Sealer.MfaInfo);
        Assert.Null(sealer.Open("chabi-vite-go-mfa", value));
    }

    [Fact]
    public void AlphabetIsStrict()
    {
        var session = new Sealer(Secret, Sealer.SessionInfo);
        Assert.NotNull(session.Open("chabi-vite-go", SessionVector));
        Assert.Equal(2, SessionVector.Length % 4); // so a padded form exists
        foreach (var variant in new[]
        {
            SessionVector + "==",
            SessionVector[..10] + " " + SessionVector[10..],
            SessionVector[..10] + "\n" + SessionVector[10..],
            SessionVector + "\t",
            SessionVector.Replace('-', '+').Replace('_', '/'),
        })
        {
            Assert.Null(session.Open("chabi-vite-go", variant));
        }
    }

    [Fact]
    public void ContractKeysMatchGo()
    {
        Assert.Equal(SessionKeyHex, Convert.ToHexStringLower(new Sealer(Secret, Sealer.SessionInfo).KeyForTests()));
        Assert.Equal(MfaKeyHex, Convert.ToHexStringLower(new Sealer(Secret, Sealer.MfaInfo).KeyForTests()));
    }

    [Fact]
    public void GoSealedVectorsOpenInDotnet()
    {
        var session = new Sealer(Secret, Sealer.SessionInfo);
        var mfa = new Sealer(Secret, Sealer.MfaInfo);
        Assert.Equal(SessionJson, Encoding.UTF8.GetString(session.Open("chabi-vite-go", SessionVector)!));
        Assert.Equal(MfaJson, Encoding.UTF8.GetString(mfa.Open("chabi-vite-go-mfa", MfaVector)!));
        // Each fails to open under the other name.
        Assert.Null(session.Open("chabi-vite-go-mfa", SessionVector));
        Assert.Null(mfa.Open("chabi-vite-go", MfaVector));
    }

    [Fact]
    public void GoVectorsOpenAsCookiePayloads()
    {
        var clock = new TestClock(DateTimeOffset.FromUnixTimeSeconds(1700000000));
        var s = SessionCookies.ParseSession(new Sealer(Secret, Sealer.SessionInfo).Open("chabi-vite-go", SessionVector)!);
        Assert.Equal(new SessionPayload("a", "r", 1700000000, "s"), s);
        var m = SessionCookies.ParseMfa(new Sealer(Secret, Sealer.MfaInfo).Open("chabi-vite-go-mfa", MfaVector)!, clock.Unix);
        Assert.Equal(new MfaPayload("m", 1700000300), m);
        // The same MFA cookie once its expires_at has passed.
        Assert.Null(SessionCookies.ParseMfa(new Sealer(Secret, Sealer.MfaInfo).Open("chabi-vite-go-mfa", MfaVector)!, 1700000300));
    }

    [Fact]
    public void DotnetSealsTheGoVectorsByteForByte()
    {
        Assert.Equal(SessionVector, new Sealer(Secret, Sealer.SessionInfo).Seal("chabi-vite-go", Encoding.UTF8.GetBytes(SessionJson), FixedNonce));
        Assert.Equal(MfaVector, new Sealer(Secret, Sealer.MfaInfo).Seal("chabi-vite-go-mfa", Encoding.UTF8.GetBytes(MfaJson), FixedNonce));
    }

    [Fact]
    public void VectorsAreTheOnesInTheContract()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "CONTRACT.md")))
        {
            dir = dir.Parent;
        }
        Assert.NotNull(dir);
        var contract = File.ReadAllText(Path.Combine(dir!.FullName, "CONTRACT.md"));
        foreach (var value in new[] { SessionKeyHex, MfaKeyHex, SessionVector, MfaVector, SessionJson, MfaJson, Secret })
        {
            Assert.Contains(value, contract);
        }
    }

    [Theory]
    [InlineData("""[]""")]
    [InlineData("""{"access_token":"a","refresh_token":"r","expires_at":1700000000}""")]
    [InlineData("""{"access_token":1,"refresh_token":"r","expires_at":1700000000,"session_id":"s"}""")]
    [InlineData("""{"access_token":"a","refresh_token":"r","expires_at":"1700000000","session_id":"s"}""")]
    [InlineData("""{"access_token":"a","refresh_token":"r","expires_at":1.5,"session_id":"s"}""")]
    [InlineData("""not json""")]
    public void SessionPayloadNeedsEveryMemberWithItsType(string json)
    {
        Assert.Null(SessionCookies.ParseSession(Encoding.UTF8.GetBytes(json)));
    }

    [Fact]
    public void SessionPayloadIgnoresUnknownMembers()
    {
        var s = SessionCookies.ParseSession(Encoding.UTF8.GetBytes(
            """{"session_id":"s","x":[1],"expires_at":5,"refresh_token":"r","access_token":"a"}"""));
        Assert.Equal(new SessionPayload("a", "r", 5, "s"), s);
    }
}
