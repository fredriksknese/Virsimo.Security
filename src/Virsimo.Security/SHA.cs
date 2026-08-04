using System.Security.Cryptography;
using System.Text;

namespace Virsimo.Security;

/// <summary>SHA-256 helpers.</summary>
public static class SHA
{
    /// <summary>Hashes the UTF-8 bytes of <paramref name="stringToHash"/> and returns lowercase hex.</summary>
    public static string ComputeSHA256Hash(string stringToHash)
    {
        ArgumentNullException.ThrowIfNull(stringToHash);

        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(Encoding.UTF8.GetBytes(stringToHash), hash);
        return Convert.ToHexStringLower(hash);
    }

    /// <summary>Returns the SHA-256 hash of <paramref name="bytes"/>.</summary>
    public static byte[] ComputeSHA256Hash(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        return SHA256.HashData(bytes);
    }

    /// <summary>Writes the SHA-256 hash of <paramref name="source"/> into <paramref name="destination"/>.</summary>
    public static int ComputeSHA256Hash(ReadOnlySpan<byte> source, Span<byte> destination) =>
        SHA256.HashData(source, destination);
}
