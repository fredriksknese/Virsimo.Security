using System.Security.Cryptography;
using System.Text;

namespace Virsimo.Security;

/// <summary>
/// Convenience layer combining X25519 key agreement with <see cref="AES"/>, using base64 for all
/// keys and ciphertexts. The content encryption key is <c>SHA-256(shared secret)</c>.
/// </summary>
/// <remarks>
/// <para><b>Security note:</b> the payload is encrypted with unauthenticated AES-CBC — see
/// <see cref="AES"/>. The key is also derived with a bare SHA-256 rather than HKDF, so there is no
/// salt, no context binding and no direction separation, and static key pairs give no forward
/// secrecy.</para>
/// </remarks>
public static class Curve25519AES
{
    /// <summary>Generates a clamped random private key, base64-encoded.</summary>
    public static string CreateRandomPrivateKey() =>
        Convert.ToBase64String(Curve25519.CreateRandomPrivateKey());

    /// <summary>Derives the base64 public key for a base64 <paramref name="privateKey"/>.</summary>
    public static string GetPublicKey(string privateKey) =>
        Convert.ToBase64String(Curve25519.GetPublicKey(Convert.FromBase64String(privateKey)));

    /// <summary>Encrypts <paramref name="plainText"/> for the holder of <paramref name="publicKey"/>.</summary>
    public static string Encrypt(string plainText, string privateKey, string publicKey)
    {
        ArgumentNullException.ThrowIfNull(plainText);
        return Encrypt(
            Encoding.UTF8.GetBytes(plainText),
            Convert.FromBase64String(privateKey),
            Convert.FromBase64String(publicKey));
    }

    /// <inheritdoc cref="Encrypt(string, string, string)"/>
    public static string Encrypt(byte[] plainText, byte[] privateKey, byte[] publicKey)
    {
        byte[] key = DeriveKey(privateKey, publicKey);

        byte[] iv = new byte[AES.IvSize];
        RandomNumberGenerator.Fill(iv);

        try
        {
            return AES.Encrypt(plainText, key, iv);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Decrypts <paramref name="encryptedText"/> and decodes the plaintext as UTF-8.</summary>
    public static string Decrypt(string encryptedText, string privateKey, string publicKey) =>
        Encoding.UTF8.GetString(DecryptBytes(encryptedText, privateKey, publicKey));

    /// <summary>Decrypts <paramref name="encryptedText"/> and returns the raw plaintext bytes.</summary>
    public static byte[] DecryptBytes(string encryptedText, string privateKey, string publicKey)
    {
        ArgumentNullException.ThrowIfNull(encryptedText);

        byte[] key = DeriveKey(Convert.FromBase64String(privateKey), Convert.FromBase64String(publicKey));

        try
        {
            return AES.DecryptBytes(Convert.FromBase64String(encryptedText), key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static byte[] DeriveKey(byte[] privateKey, byte[] peerPublicKey)
    {
        byte[] sharedSecret = Curve25519.GetSharedSecret(privateKey, peerPublicKey);

        try
        {
            return SHA.ComputeSHA256Hash(sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
        }
    }
}
