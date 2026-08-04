using System.Diagnostics;
using System.Reflection;
using System.Runtime.Loader;
using System.Text;
using Virsimo.Security;

namespace Virsimo.Security.Bench;

/// <summary>
/// Compares the published 0.0.4 package against the current build for throughput.
/// </summary>
/// <remarks>
/// Legacy methods are called through delegates bound once via <see cref="MethodInfo.CreateDelegate"/>,
/// so per-call reflection overhead does not skew the comparison.
/// </remarks>
internal static class Program
{
    private static void Main()
    {
        Legacy.Initialize();

        Console.WriteLine($"Runtime : {Environment.Version}");
        Console.WriteLine($"Legacy  : {Legacy.Version} (netstandard2.1)");
        Console.WriteLine($"Current : {typeof(AES).Assembly.GetName().Version} (net11.0)");
        Console.WriteLine();

        byte[] privateKey = Curve25519.CreateRandomPrivateKey();
        byte[] peerPublic = Curve25519.GetPublicKey(Curve25519.CreateRandomPrivateKey());
        byte[] key = new byte[32];
        Random.Shared.NextBytes(key);

        byte[] small = Encoding.UTF8.GetBytes("a short message");
        byte[] large = new byte[64 * 1024];
        Random.Shared.NextBytes(large);

        // The string-returning API is for text, so measure it on text. `large` stays random
        // bytes for the binary path, where UTF-8 decoding would be meaningless anyway.
        byte[] largeText = Encoding.UTF8.GetBytes(string.Concat(
            Enumerable.Repeat("the quick brown fox jumps over the lazy dog. ", 1500)));

        byte[] cipherSmall = Convert.FromBase64String(AES.Encrypt(small, key));
        byte[] cipherLarge = Convert.FromBase64String(AES.Encrypt(large, key));
        byte[] cipherLargeText = Convert.FromBase64String(AES.Encrypt(largeText, key));

        string b64Private = Convert.ToBase64String(privateKey);
        string b64Public = Convert.ToBase64String(Curve25519.GetPublicKey(privateKey));

        Header();

        Compare("Curve25519.GetPublicKey", 300,
            () => Legacy.CurveGetPublicKey(privateKey),
            () => Curve25519.GetPublicKey(privateKey));

        Compare("Curve25519.GetSharedSecret", 300,
            () => Legacy.CurveGetSharedSecret(privateKey, peerPublic),
            () => Curve25519.GetSharedSecret(privateKey, peerPublic));

        Compare("AES.Encrypt (15 B)", 20_000,
            () => Legacy.AesEncrypt(small, key, null),
            () => AES.Encrypt(small, key));

        Compare("AES.Decrypt (15 B)", 20_000,
            () => Legacy.AesDecrypt(cipherSmall, key),
            () => AES.Decrypt(cipherSmall, key));

        Compare("AES.Encrypt (64 KiB)", 2_000,
            () => Legacy.AesEncrypt(large, key, null),
            () => AES.Encrypt(large, key));

        // Like for like: both sides decrypt UTF-8 text and return a string.
        Compare("AES.Decrypt (64 KiB text)", 2_000,
            () => Legacy.AesDecrypt(cipherLargeText, key),
            () => AES.Decrypt(cipherLargeText, key));

        // DecryptBytes has no 0.0.4 equivalent; the legacy column shows what callers with
        // binary payloads had to pay before (and it corrupted the data on the way out).
        Compare("AES.DecryptBytes (64 KiB binary)", 2_000,
            () => Legacy.AesDecrypt(cipherLarge, key),
            () => AES.DecryptBytes(cipherLarge, key));

        Compare("SHA.ComputeSHA256Hash (string)", 200_000,
            () => Legacy.ShaHashString("the quick brown fox"),
            () => SHA.ComputeSHA256Hash("the quick brown fox"));

        Compare("SHA.ComputeSHA256Hash (bytes)", 200_000,
            () => Legacy.ShaHashBytes(large),
            () => SHA.ComputeSHA256Hash(large));

        Compare("Curve25519AES.Encrypt", 300,
            () => Legacy.CurveAesEncrypt("payload", b64Private, b64Public),
            () => Curve25519AES.Encrypt("payload", b64Private, b64Public));
    }

    private static void Header()
    {
        Console.WriteLine($"{"Operation",-34} {"0.0.4",12} {"0.0.5",12} {"Change",10}");
        Console.WriteLine(new string('-', 72));
    }

    private static void Compare(string name, int iterations, Func<object?> legacy, Func<object?> current)
    {
        double legacyUs = Measure(legacy, iterations);
        double currentUs = Measure(current, iterations);

        double delta = (legacyUs - currentUs) / legacyUs * 100.0;
        string change = delta >= 0 ? $"-{delta:F1}%" : $"+{-delta:F1}%";

        Console.WriteLine($"{name,-34} {Format(legacyUs),12} {Format(currentUs),12} {change,10}");
    }

    private static string Format(double microseconds) =>
        microseconds >= 1000 ? $"{microseconds / 1000:F3} ms" : $"{microseconds:F3} us";

    private static double Measure(Func<object?> action, int iterations)
    {
        // Warm up the JIT and settle allocations before timing.
        int warmup = Math.Max(1, iterations / 10);
        for (int i = 0; i < warmup; i++)
        {
            action();
        }

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        // Take the best of several runs to reduce scheduler noise.
        double best = double.MaxValue;
        for (int run = 0; run < 3; run++)
        {
            var stopwatch = Stopwatch.StartNew();
            for (int i = 0; i < iterations; i++)
            {
                action();
            }
            stopwatch.Stop();

            double perOp = stopwatch.Elapsed.TotalMilliseconds * 1000.0 / iterations;
            best = Math.Min(best, perOp);
        }

        return best;
    }
}

/// <summary>Binds the published 0.0.4 assembly, loaded in its own context, to typed delegates.</summary>
internal static class Legacy
{
    private static Assembly assembly = null!;

    public static Version Version => assembly.GetName().Version!;

    public static Func<byte[], byte[]> CurveGetPublicKey { get; private set; } = null!;
    public static Func<byte[], byte[], byte[]> CurveGetSharedSecret { get; private set; } = null!;
    public static Func<byte[], byte[], byte[]?, string> AesEncrypt { get; private set; } = null!;
    public static Func<byte[], byte[], string> AesDecrypt { get; private set; } = null!;
    public static Func<string, string> ShaHashString { get; private set; } = null!;
    public static Func<byte[], byte[]> ShaHashBytes { get; private set; } = null!;
    public static Func<string, string, string, string> CurveAesEncrypt { get; private set; } = null!;

    public static void Initialize()
    {
        string directory = Path.GetDirectoryName(typeof(Legacy).Assembly.Location)!;
        string path = Path.Combine(directory, "legacy", "Virsimo.Security.0.0.4.dll");

        var context = new AssemblyLoadContext("Virsimo.Security.Legacy", isCollectible: false);
        assembly = context.LoadFromAssemblyPath(path);

        Type aes = Get("Virsimo.Security.AES");
        Type sha = Get("Virsimo.Security.SHA");
        Type curve = Get("Virsimo.Security.Curve25519");
        Type curveAes = Get("Virsimo.Security.Curve25519AES");

        CurveGetPublicKey = Bind<Func<byte[], byte[]>>(curve, "GetPublicKey", [typeof(byte[])]);
        CurveGetSharedSecret = Bind<Func<byte[], byte[], byte[]>>(
            curve, "GetSharedSecret", [typeof(byte[]), typeof(byte[])]);
        AesEncrypt = Bind<Func<byte[], byte[], byte[]?, string>>(
            aes, "Encrypt", [typeof(byte[]), typeof(byte[]), typeof(byte[])]);
        AesDecrypt = Bind<Func<byte[], byte[], string>>(
            aes, "Decrypt", [typeof(byte[]), typeof(byte[])]);
        ShaHashString = Bind<Func<string, string>>(sha, "ComputeSHA256Hash", [typeof(string)]);
        ShaHashBytes = Bind<Func<byte[], byte[]>>(sha, "ComputeSHA256Hash", [typeof(byte[])]);
        CurveAesEncrypt = Bind<Func<string, string, string, string>>(
            curveAes, "Encrypt", [typeof(string), typeof(string), typeof(string)]);
    }

    private static Type Get(string fullName) => assembly.GetType(fullName, throwOnError: true)!;

    private static TDelegate Bind<TDelegate>(Type type, string name, Type[] signature)
        where TDelegate : Delegate
    {
        MethodInfo method = type.GetMethod(name, BindingFlags.Public | BindingFlags.Static, signature)
            ?? throw new MissingMethodException(type.FullName, name);

        return method.CreateDelegate<TDelegate>();
    }
}
