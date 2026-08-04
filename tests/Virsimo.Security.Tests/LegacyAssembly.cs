using System.Reflection;
using System.Runtime.Loader;

namespace Virsimo.Security.Tests;

/// <summary>
/// Loads the published 0.0.4 assembly into its own <see cref="AssemblyLoadContext"/> and exposes
/// its API by reflection.
/// </summary>
/// <remarks>
/// 0.0.4 and the current build share the assembly simple name <c>Virsimo.Security</c>, so they
/// cannot both be referenced at compile time. Isolating 0.0.4 in a separate load context lets the
/// two run side by side in one test process.
/// </remarks>
public static class LegacyAssembly
{
    // Kept in a subdirectory of the output so the host never probes it as a normal reference.
    private const string SubDirectory = "legacy";
    private const string FileName = "Virsimo.Security.0.0.4.dll";

    private static readonly Assembly Legacy = Load();

    private static readonly Type AesType = GetType("Virsimo.Security.AES");
    private static readonly Type ShaType = GetType("Virsimo.Security.SHA");
    private static readonly Type CurveType = GetType("Virsimo.Security.Curve25519");
    private static readonly Type CurveAesType = GetType("Virsimo.Security.Curve25519AES");

    /// <summary>The version of the loaded legacy assembly, for sanity checking.</summary>
    public static Version Version => Legacy.GetName().Version!;

    private static Assembly Load()
    {
        string directory = Path.GetDirectoryName(typeof(LegacyAssembly).Assembly.Location)!;
        string path = Path.Combine(directory, SubDirectory, FileName);

        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"Legacy assembly not found at '{path}'.", path);
        }

        var context = new AssemblyLoadContext("Virsimo.Security.Legacy", isCollectible: false);
        return context.LoadFromAssemblyPath(path);
    }

    private static Type GetType(string fullName) =>
        Legacy.GetType(fullName, throwOnError: true)!;

    private static object? Invoke(Type type, string name, Type[] signature, params object?[] args)
    {
        MethodInfo method = type.GetMethod(name, BindingFlags.Public | BindingFlags.Static, signature)
            ?? throw new MissingMethodException(type.FullName, name);

        try
        {
            return method.Invoke(null, args);
        }
        catch (TargetInvocationException ex) when (ex.InnerException is not null)
        {
            // Surface the real exception so tests can assert on it.
            throw ex.InnerException;
        }
    }

    // --- AES ---

    public static string AesEncrypt(byte[] plainText, byte[] key, byte[]? iv = null) =>
        (string)Invoke(AesType, "Encrypt", [typeof(byte[]), typeof(byte[]), typeof(byte[])], plainText, key, iv)!;

    public static string AesEncrypt(string plainText, string password) =>
        (string)Invoke(AesType, "Encrypt", [typeof(string), typeof(string)], plainText, password)!;

    public static string AesDecrypt(byte[] cipherText, byte[] key) =>
        (string)Invoke(AesType, "Decrypt", [typeof(byte[]), typeof(byte[])], cipherText, key)!;

    public static string AesDecrypt(string cipherText, string password) =>
        (string)Invoke(AesType, "Decrypt", [typeof(string), typeof(string)], cipherText, password)!;

    public static byte[] AesGetPaddedBytesWithZeros(string key, int length = 32) =>
        (byte[])Invoke(AesType, "GetPaddedBytesWithZeros", [typeof(string), typeof(int)], key, length)!;

    // --- SHA ---

    public static string ShaHash(string input) =>
        (string)Invoke(ShaType, "ComputeSHA256Hash", [typeof(string)], input)!;

    public static byte[] ShaHash(byte[] input) =>
        (byte[])Invoke(ShaType, "ComputeSHA256Hash", [typeof(byte[])], input)!;

    // --- Curve25519 ---

    public static byte[] CurveCreateRandomPrivateKey() =>
        (byte[])Invoke(CurveType, "CreateRandomPrivateKey", [])!;

    public static byte[] CurveClampPrivateKey(byte[] rawKey) =>
        (byte[])Invoke(CurveType, "ClampPrivateKey", [typeof(byte[])], rawKey)!;

    public static byte[] CurveGetPublicKey(byte[] privateKey) =>
        (byte[])Invoke(CurveType, "GetPublicKey", [typeof(byte[])], privateKey)!;

    public static byte[] CurveGetSharedSecret(byte[] privateKey, byte[] peerPublicKey) =>
        (byte[])Invoke(CurveType, "GetSharedSecret", [typeof(byte[]), typeof(byte[])], privateKey, peerPublicKey)!;

    public static byte[] CurveGetSigningKey(byte[] privateKey) =>
        (byte[])Invoke(CurveType, "GetSigningKey", [typeof(byte[])], privateKey)!;

    // --- Curve25519AES ---

    public static string CurveAesCreateRandomPrivateKey() =>
        (string)Invoke(CurveAesType, "CreateRandomPrivateKey", [])!;

    public static string CurveAesGetPublicKey(string privateKey) =>
        (string)Invoke(CurveAesType, "GetPublicKey", [typeof(string)], privateKey)!;

    public static string CurveAesEncrypt(string plainText, string privateKey, string publicKey) =>
        (string)Invoke(CurveAesType, "Encrypt", [typeof(string), typeof(string), typeof(string)],
            plainText, privateKey, publicKey)!;

    public static string CurveAesDecrypt(string cipherText, string privateKey, string publicKey) =>
        (string)Invoke(CurveAesType, "Decrypt", [typeof(string), typeof(string), typeof(string)],
            cipherText, privateKey, publicKey)!;
}
