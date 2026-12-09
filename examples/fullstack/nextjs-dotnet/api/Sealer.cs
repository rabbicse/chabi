using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace ChabiFullstack;

/// <summary>
/// Seals cookie values (CONTRACT.md §3.2): AES-256-GCM with a key from HKDF-SHA256 over
/// SESSION_SECRET, the cookie's full name as additional data, and
/// base64url(nonce ‖ ciphertext ‖ tag) as the value. A value sealed for one name or one
/// purpose (session, MFA) does not open under another.
/// </summary>
public sealed class Sealer
{
    public const string SessionInfo = "chabi-example session v1";
    public const string MfaInfo = "chabi-example mfa v1";
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int MinimumSealed = NonceSize + 1 + TagSize; // 29 bytes

    private readonly byte[] key;

    public Sealer(string secret, string info)
    {
        var ikm = Encoding.UTF8.GetBytes(secret);
        if (ikm.Length < 32)
        {
            throw new ArgumentException("SESSION_SECRET must be at least 32 bytes", nameof(secret));
        }
        // The salt is written out as 32 zero bytes, which RFC 5869 makes equal to "no salt".
        key = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, new byte[32], Encoding.UTF8.GetBytes(info));
    }

    internal byte[] KeyForTests() => (byte[])key.Clone();

    public string Seal(string name, ReadOnlySpan<byte> plaintext) =>
        Seal(name, plaintext, RandomNumberGenerator.GetBytes(NonceSize));

    /// <summary>Seals with a given nonce. Only the contract's test vectors use this.</summary>
    internal string Seal(string name, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> nonce)
    {
        var sealedBytes = new byte[NonceSize + plaintext.Length + TagSize];
        nonce.CopyTo(sealedBytes);
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext,
            sealedBytes.AsSpan(NonceSize, plaintext.Length),
            sealedBytes.AsSpan(NonceSize + plaintext.Length),
            Encoding.ASCII.GetBytes(name));
        return Base64Url.EncodeToString(sealedBytes);
    }

    /// <summary>The plaintext, or null when the value does not open under this name.</summary>
    public byte[]? Open(string name, string value)
    {
        if (value.Length == 0 || !value.All(IsBase64UrlChar))
        {
            return null;
        }
        byte[] sealedBytes;
        try
        {
            sealedBytes = Base64Url.DecodeFromChars(value);
        }
        catch (FormatException)
        {
            return null;
        }
        if (sealedBytes.Length < MinimumSealed)
        {
            return null;
        }
        var cipherLength = sealedBytes.Length - NonceSize - TagSize;
        var plaintext = new byte[cipherLength];
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(sealedBytes.AsSpan(0, NonceSize),
                sealedBytes.AsSpan(NonceSize, cipherLength),
                sealedBytes.AsSpan(NonceSize + cipherLength),
                plaintext,
                Encoding.ASCII.GetBytes(name));
        }
        catch (AuthenticationTagMismatchException)
        {
            return null;
        }
        return plaintext;
    }

    private static bool IsBase64UrlChar(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';
}
