using System.Security.Cryptography;
using System.Text;

namespace Virsimo.Security;

/// <summary>
/// AES-256-CBC helpers. The wire format is <c>base64(IV ‖ CBC-PKCS7 ciphertext)</c> with a 16-byte IV.
/// </summary>
/// <remarks>
/// <para><b>Security note:</b> this is unauthenticated encryption. CBC without a MAC is malleable and
/// exposes a padding oracle through <see cref="CryptographicException"/> on decryption. Prefer
/// <see cref="AesGcm"/> for new work; these members exist for compatibility with data written by
/// earlier versions.</para>
/// </remarks>
public static class AES
{
    /// <summary>Size of the IV prefix, in bytes.</summary>
    public const int IvSize = 16;

    /// <summary>Required key size, in bytes.</summary>
    public const int KeySize = 32;

    private static ReadOnlySpan<byte> Utf8Bom => [0xEF, 0xBB, 0xBF];

    /// <inheritdoc cref="Encrypt(byte[], string)"/>
    public static string Encrypt(string plainText, string password)
    {
        ArgumentNullException.ThrowIfNull(plainText);
        return Encrypt(Encoding.UTF8.GetBytes(plainText), password);
    }

    /// <summary>Encrypts using a key derived from <paramref name="key"/> by zero-padding.</summary>
    /// <remarks>
    /// <b>Security note:</b> <see cref="GetPaddedBytesWithZeros"/> is not a key derivation function.
    /// See its remarks before using this overload with a human-chosen password.
    /// </remarks>
    public static string Encrypt(byte[] plainTextbytes, string key) =>
        Encrypt(plainTextbytes, GetPaddedBytesWithZeros(key));

    /// <summary>Encrypts <paramref name="plainTextbytes"/> with a 32-byte <paramref name="key"/>.</summary>
    /// <param name="plainTextbytes">The plaintext to encrypt.</param>
    /// <param name="key">A 32-byte AES-256 key.</param>
    /// <param name="iv">A 16-byte IV; a random one is generated when <see langword="null"/>.</param>
    public static string Encrypt(byte[] plainTextbytes, byte[] key, byte[]? iv = null)
    {
        ArgumentNullException.ThrowIfNull(plainTextbytes);
        ValidateKey(key);

        if (iv is null)
        {
            iv = new byte[IvSize];
            RandomNumberGenerator.Fill(iv);
        }
        else
        {
            ArgumentOutOfRangeException.ThrowIfNotEqual(iv.Length, IvSize, nameof(iv));
        }

        using var aes = Aes.Create();
        aes.Key = key;

        byte[] cipherText = aes.EncryptCbc(plainTextbytes, iv, PaddingMode.PKCS7);
        return Convert.ToBase64String([.. iv, .. cipherText]);
    }

    /// <summary>Decrypts and decodes the plaintext as UTF-8.</summary>
    /// <remarks>
    /// A leading UTF-8 byte order mark is stripped. Bytes that are not valid UTF-8 are replaced
    /// with U+FFFD and cannot be recovered — use <see cref="DecryptBytes(byte[], byte[])"/> for
    /// binary payloads.
    /// </remarks>
    public static string Decrypt(byte[] encryptedTextBytes, byte[] key)
    {
        ReadOnlySpan<byte> plainText = DecryptBytes(encryptedTextBytes, key);

        // 0.0.4 decoded through a StreamReader, which detects and strips a leading BOM.
        // Preserve that so text written by 0.0.4 decodes to the same string here.
        if (plainText.StartsWith(Utf8Bom))
        {
            plainText = plainText[Utf8Bom.Length..];
        }

        return Encoding.UTF8.GetString(plainText);
    }

    /// <inheritdoc cref="Decrypt(byte[], byte[])"/>
    public static string Decrypt(string encryptedText, string key)
    {
        ArgumentNullException.ThrowIfNull(encryptedText);
        return Decrypt(Convert.FromBase64String(encryptedText), GetPaddedBytesWithZeros(key));
    }

    /// <summary>Decrypts <paramref name="encryptedTextBytes"/> and returns the raw plaintext bytes.</summary>
    public static byte[] DecryptBytes(byte[] encryptedTextBytes, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(encryptedTextBytes);
        ValidateKey(key);
        ArgumentOutOfRangeException.ThrowIfLessThan(encryptedTextBytes.Length, IvSize + 1, nameof(encryptedTextBytes));

        using var aes = Aes.Create();
        aes.Key = key;

        ReadOnlySpan<byte> input = encryptedTextBytes;
        return aes.DecryptCbc(input[IvSize..], input[..IvSize], PaddingMode.PKCS7);
    }

    /// <summary>Returns the UTF-8 bytes of <paramref name="key"/>, zero-padded or truncated to <paramref name="length"/>.</summary>
    /// <remarks>
    /// <para><b>Security note:</b> this is not a KDF. There is no salt, no iteration count and no
    /// memory hardness, so a passphrase maps to a trivially guessable key, and keys longer than
    /// <paramref name="length"/> are silently truncated. For passphrase-derived keys use
    /// PBKDF2 (<see cref="Rfc2898DeriveBytes"/>) or Argon2 instead.</para>
    /// </remarks>
    public static byte[] GetPaddedBytesWithZeros(string key, int length = KeySize)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);

        byte[] padded = new byte[length];
        byte[] bytes = Encoding.UTF8.GetBytes(key);
        bytes.AsSpan(0, Math.Min(bytes.Length, length)).CopyTo(padded);
        return padded;
    }

    private static void ValidateKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != KeySize)
        {
            throw new ArgumentException(
                $"key must be {KeySize} bytes long (but was {key.Length} bytes long)", nameof(key));
        }
    }
}
