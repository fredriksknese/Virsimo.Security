using System.Security.Cryptography;

namespace Virsimo.Security;

/// <summary>
/// Curve25519 / X25519 scalar multiplication, conformant with RFC 7748 for clamped private keys.
/// </summary>
/// <remarks>
/// <para>This is a managed port of the classic curve25519-donna-style reference implementation. It is
/// <b>not</b> hardened against side channels: the Montgomery ladder selects points by indexing an
/// array with a secret bit, and <c>Pack</c> branches on secret data. Do not use it where an attacker
/// can measure timing or cache behaviour of the process.</para>
/// <para><see cref="GetSharedSecret"/> does not reject small-order peer public keys. Callers that
/// accept peer keys from the network should validate the result — see the README.</para>
/// </remarks>
public class Curve25519
{
    private sealed class Long10(
        long n0 = 0, long n1 = 0, long n2 = 0, long n3 = 0, long n4 = 0,
        long n5 = 0, long n6 = 0, long n7 = 0, long n8 = 0, long n9 = 0)
    {
        public long N0 = n0;
        public long N1 = n1;
        public long N2 = n2;
        public long N3 = n3;
        public long N4 = n4;
        public long N5 = n5;
        public long N6 = n6;
        public long N7 = n7;
        public long N8 = n8;
        public long N9 = n9;
    }

    /// <summary>Size of every key handled by this type, in bytes.</summary>
    public const int KeySize = 32;

    private const int P25 = 33554431;
    private const int P26 = 67108863;

    private static ReadOnlySpan<byte> Order =>
    [
        237, 211, 245, 92, 26, 99, 18, 88, 214, 156,
        247, 162, 222, 249, 222, 20, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 16
    ];

    private static ReadOnlySpan<byte> OrderTimes8 =>
    [
        104, 159, 174, 231, 210, 24, 147, 192, 178, 230,
        188, 23, 245, 206, 247, 166, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 128
    ];

    private static readonly Long10 BaseR2Y =
        new(5744L, 8160848L, 4790893L, 13779497L, 35730846L, 12541209L, 49101323L, 30047407L, 40071253L, 6226132L);

    /// <summary>Clamps <paramref name="key"/> in place per RFC 7748.</summary>
    public static void ClampPrivateKeyInline(byte[] key)
    {
        ValidateKey(key, nameof(key));

        key[31] &= 127;
        key[31] |= 64;
        key[0] &= 248;
    }

    /// <summary>Returns a clamped copy of <paramref name="rawKey"/> per RFC 7748.</summary>
    public static byte[] ClampPrivateKey(byte[] rawKey)
    {
        ValidateKey(rawKey, nameof(rawKey));

        byte[] clamped = [.. rawKey];
        clamped[31] &= 127;
        clamped[31] |= 64;
        clamped[0] &= 248;
        return clamped;
    }

    /// <summary>Generates a cryptographically random, clamped private key.</summary>
    public static byte[] CreateRandomPrivateKey()
    {
        byte[] privateKey = new byte[KeySize];
        RandomNumberGenerator.Fill(privateKey);
        ClampPrivateKeyInline(privateKey);
        return privateKey;
    }

    /// <summary>Generates a random key pair into the supplied 32-byte buffers.</summary>
    public static void KeyGenInline(byte[] publicKey, byte[] signingKey, byte[] privateKey)
    {
        ValidateKey(publicKey, nameof(publicKey));
        ValidateKey(signingKey, nameof(signingKey));
        ValidateKey(privateKey, nameof(privateKey));

        RandomNumberGenerator.Fill(privateKey);
        ClampPrivateKeyInline(privateKey);
        Core(publicKey, signingKey, privateKey, null);
    }

    /// <summary>
    /// Derives the public key for <paramref name="privateKey"/>.
    /// </summary>
    /// <remarks>
    /// The private key is used as supplied; it is <b>not</b> clamped here. Pass a key from
    /// <see cref="CreateRandomPrivateKey"/> or <see cref="ClampPrivateKey"/> for RFC 7748 results.
    /// </remarks>
    public static byte[] GetPublicKey(byte[] privateKey)
    {
        byte[] publicKey = new byte[KeySize];
        Core(publicKey, null, privateKey, null);
        return publicKey;
    }

    /// <summary>Derives the signing key associated with <paramref name="privateKey"/>.</summary>
    /// <remarks>
    /// This belongs to the legacy, non-standard curve25519 signature scheme and has no known-answer
    /// tests here. Prefer Ed25519 for signatures.
    /// </remarks>
    public static byte[] GetSigningKey(byte[] privateKey)
    {
        byte[] signingKey = new byte[KeySize];
        byte[] publicKey = new byte[KeySize];
        Core(publicKey, signingKey, privateKey, null);
        return signingKey;
    }

    /// <summary>
    /// Computes the X25519 shared secret between <paramref name="privateKey"/> and
    /// <paramref name="peerPublicKey"/>.
    /// </summary>
    /// <remarks>
    /// Small-order peer public keys are not rejected; a peer can force an all-zero shared secret.
    /// Validate untrusted peer keys before use.
    /// </remarks>
    public static byte[] GetSharedSecret(byte[] privateKey, byte[] peerPublicKey)
    {
        byte[] sharedSecret = new byte[KeySize];
        Core(sharedSecret, null, privateKey, peerPublicKey);
        return sharedSecret;
    }

    private static void ValidateKey(byte[] key, string paramName)
    {
        ArgumentNullException.ThrowIfNull(key, paramName);
        if (key.Length != KeySize)
        {
            throw new ArgumentException(
                $"{paramName} must be {KeySize} bytes long (but was {key.Length} bytes long)", paramName);
        }
    }

    private static void Copy32(ReadOnlySpan<byte> source, Span<byte> destination) =>
        source[..KeySize].CopyTo(destination);

    private static int MultiplyArraySmall(Span<byte> p, ReadOnlySpan<byte> q, int m, ReadOnlySpan<byte> x, int n, int z)
    {
        int v = 0;
        for (int i = 0; i < n; i++)
        {
            v += (q[i + m] & 0xFF) + z * (x[i] & 0xFF);
            p[i + m] = (byte)v;
            v >>= 8;
        }
        return v;
    }

    private static void MultiplyArray32(Span<byte> p, ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, int t, int z)
    {
        int v = 0;
        int i;
        for (i = 0; i < t; i++)
        {
            int zy = z * (y[i] & 0xFF);
            v += MultiplyArraySmall(p, p, i, x, 31, zy) + (p[i + 31] & 0xFF) + zy * (x[31] & 0xFF);
            p[i + 31] = (byte)v;
            v >>= 8;
        }
        p[i + 31] = (byte)(v + (p[i + 31] & 0xFF));
    }

    private static void DivMod(Span<byte> q, Span<byte> r, int n, ReadOnlySpan<byte> d, int t)
    {
        int rn = 0;
        int dt = (d[t - 1] & 0xFF) << 8;
        if (t > 1)
        {
            dt |= d[t - 2] & 0xFF;
        }
        while (n-- >= t)
        {
            int z = (rn << 16) | ((r[n] & 0xFF) << 8);
            if (n > 0)
            {
                z |= r[n - 1] & 0xFF;
            }
            z /= dt;
            rn += MultiplyArraySmall(r, r, n - t + 1, d, t, -z);
            q[n - t + 1] = (byte)((z + rn) & 0xFF);
            MultiplyArraySmall(r, r, n - t + 1, d, t, -rn);
            rn = r[n] & 0xFF;
            r[n] = 0;
        }
        r[t - 1] = (byte)rn;
    }

    /// <summary>Returns one past the index of the highest non-zero byte in <paramref name="num"/>.</summary>
    private static int GetNumSize(ReadOnlySpan<byte> num, int maxSize)
    {
        int n = maxSize;
        while (n-- != 0 && num[n] == 0)
        {
        }
        return n + 1;
    }

    private static byte[] Egcd32(byte[] x, byte[] y, byte[] a, byte[] b)
    {
        int bn = 32;
        for (int i = 0; i < 32; i++)
        {
            x[i] = y[i] = 0;
        }
        x[0] = 1;

        int an = GetNumSize(a, 32);
        if (an == 0)
        {
            return y;
        }

        byte[] temp = new byte[32];
        while (true)
        {
            int qn = bn - an + 1;
            DivMod(temp, b, bn, a, an);
            bn = GetNumSize(b, bn);
            if (bn == 0)
            {
                return x;
            }
            MultiplyArray32(y, x, temp, qn, -1);

            qn = an - bn + 1;
            DivMod(temp, a, an, b, bn);
            an = GetNumSize(a, an);
            if (an == 0)
            {
                return y;
            }
            MultiplyArray32(x, y, temp, qn, -1);
        }
    }

    private static void Unpack(Long10 x, ReadOnlySpan<byte> m)
    {
        x.N0 = (m[0] & 0xFF) | ((m[1] & 0xFF) << 8) | ((m[2] & 0xFF) << 16) | ((m[3] & 0xFF & 3) << 24);
        x.N1 = ((m[3] & 0xFF & -4) >> 2) | ((m[4] & 0xFF) << 6) | ((m[5] & 0xFF) << 14) | ((m[6] & 0xFF & 7) << 22);
        x.N2 = ((m[6] & 0xFF & -8) >> 3) | ((m[7] & 0xFF) << 5) | ((m[8] & 0xFF) << 13) | ((m[9] & 0xFF & 0x1F) << 21);
        x.N3 = ((m[9] & 0xFF & -32) >> 5) | ((m[10] & 0xFF) << 3) | ((m[11] & 0xFF) << 11) | ((m[12] & 0xFF & 0x3F) << 19);
        x.N4 = ((m[12] & 0xFF & -64) >> 6) | ((m[13] & 0xFF) << 2) | ((m[14] & 0xFF) << 10) | ((m[15] & 0xFF) << 18);
        x.N5 = (m[16] & 0xFF) | ((m[17] & 0xFF) << 8) | ((m[18] & 0xFF) << 16) | ((m[19] & 0xFF & 1) << 24);
        x.N6 = ((m[19] & 0xFF & -2) >> 1) | ((m[20] & 0xFF) << 7) | ((m[21] & 0xFF) << 15) | ((m[22] & 0xFF & 7) << 23);
        x.N7 = ((m[22] & 0xFF & -8) >> 3) | ((m[23] & 0xFF) << 5) | ((m[24] & 0xFF) << 13) | ((m[25] & 0xFF & 0xF) << 21);
        x.N8 = ((m[25] & 0xFF & -16) >> 4) | ((m[26] & 0xFF) << 4) | ((m[27] & 0xFF) << 12) | ((m[28] & 0xFF & 0x3F) << 20);
        x.N9 = ((m[28] & 0xFF & -64) >> 6) | ((m[29] & 0xFF) << 2) | ((m[30] & 0xFF) << 10) | ((m[31] & 0xFF) << 18);
    }

    private static bool IsOverflow(Long10 x) =>
        ((x.N0 > P26 - 19) & ((x.N1 & x.N3 & x.N5 & x.N7 & x.N9) == P25) & ((x.N2 & x.N4 & x.N6 & x.N8) == P26))
        || x.N9 > P25;

    private static void Pack(Long10 x, Span<byte> m)
    {
        int ld = (IsOverflow(x) ? 1 : 0) - ((x.N9 < 0) ? 1 : 0);
        int ud = ld * -(P25 + 1);
        ld *= 19;

        long t = ld + x.N0 + (x.N1 << 26);
        m[0] = (byte)t;
        m[1] = (byte)(t >> 8);
        m[2] = (byte)(t >> 16);
        m[3] = (byte)(t >> 24);
        t = (t >> 32) + (x.N2 << 19);
        m[4] = (byte)t;
        m[5] = (byte)(t >> 8);
        m[6] = (byte)(t >> 16);
        m[7] = (byte)(t >> 24);
        t = (t >> 32) + (x.N3 << 13);
        m[8] = (byte)t;
        m[9] = (byte)(t >> 8);
        m[10] = (byte)(t >> 16);
        m[11] = (byte)(t >> 24);
        t = (t >> 32) + (x.N4 << 6);
        m[12] = (byte)t;
        m[13] = (byte)(t >> 8);
        m[14] = (byte)(t >> 16);
        m[15] = (byte)(t >> 24);
        t = (t >> 32) + x.N5 + (x.N6 << 25);
        m[16] = (byte)t;
        m[17] = (byte)(t >> 8);
        m[18] = (byte)(t >> 16);
        m[19] = (byte)(t >> 24);
        t = (t >> 32) + (x.N7 << 19);
        m[20] = (byte)t;
        m[21] = (byte)(t >> 8);
        m[22] = (byte)(t >> 16);
        m[23] = (byte)(t >> 24);
        t = (t >> 32) + (x.N8 << 12);
        m[24] = (byte)t;
        m[25] = (byte)(t >> 8);
        m[26] = (byte)(t >> 16);
        m[27] = (byte)(t >> 24);
        t = (t >> 32) + (x.N9 + ud << 6);
        m[28] = (byte)t;
        m[29] = (byte)(t >> 8);
        m[30] = (byte)(t >> 16);
        m[31] = (byte)(t >> 24);
    }

    private static void Copy(Long10 numOut, Long10 numIn)
    {
        numOut.N0 = numIn.N0;
        numOut.N1 = numIn.N1;
        numOut.N2 = numIn.N2;
        numOut.N3 = numIn.N3;
        numOut.N4 = numIn.N4;
        numOut.N5 = numIn.N5;
        numOut.N6 = numIn.N6;
        numOut.N7 = numIn.N7;
        numOut.N8 = numIn.N8;
        numOut.N9 = numIn.N9;
    }

    private static void Set(Long10 numOut, int numIn)
    {
        numOut.N0 = numIn;
        numOut.N1 = 0L;
        numOut.N2 = 0L;
        numOut.N3 = 0L;
        numOut.N4 = 0L;
        numOut.N5 = 0L;
        numOut.N6 = 0L;
        numOut.N7 = 0L;
        numOut.N8 = 0L;
        numOut.N9 = 0L;
    }

    private static void Add(Long10 xy, Long10 x, Long10 y)
    {
        xy.N0 = x.N0 + y.N0;
        xy.N1 = x.N1 + y.N1;
        xy.N2 = x.N2 + y.N2;
        xy.N3 = x.N3 + y.N3;
        xy.N4 = x.N4 + y.N4;
        xy.N5 = x.N5 + y.N5;
        xy.N6 = x.N6 + y.N6;
        xy.N7 = x.N7 + y.N7;
        xy.N8 = x.N8 + y.N8;
        xy.N9 = x.N9 + y.N9;
    }

    private static void Sub(Long10 xy, Long10 x, Long10 y)
    {
        xy.N0 = x.N0 - y.N0;
        xy.N1 = x.N1 - y.N1;
        xy.N2 = x.N2 - y.N2;
        xy.N3 = x.N3 - y.N3;
        xy.N4 = x.N4 - y.N4;
        xy.N5 = x.N5 - y.N5;
        xy.N6 = x.N6 - y.N6;
        xy.N7 = x.N7 - y.N7;
        xy.N8 = x.N8 - y.N8;
        xy.N9 = x.N9 - y.N9;
    }

    private static void MulSmall(Long10 xy, Long10 x, long y)
    {
        long t = x.N8 * y;
        xy.N8 = t & 0x3FFFFFF;
        t = (t >> 26) + x.N9 * y;
        xy.N9 = t & 0x1FFFFFF;
        t = 19 * (t >> 25) + x.N0 * y;
        xy.N0 = t & 0x3FFFFFF;
        t = (t >> 26) + x.N1 * y;
        xy.N1 = t & 0x1FFFFFF;
        t = (t >> 25) + x.N2 * y;
        xy.N2 = t & 0x3FFFFFF;
        t = (t >> 26) + x.N3 * y;
        xy.N3 = t & 0x1FFFFFF;
        t = (t >> 25) + x.N4 * y;
        xy.N4 = t & 0x3FFFFFF;
        t = (t >> 26) + x.N5 * y;
        xy.N5 = t & 0x1FFFFFF;
        t = (t >> 25) + x.N6 * y;
        xy.N6 = t & 0x3FFFFFF;
        t = (t >> 26) + x.N7 * y;
        xy.N7 = t & 0x1FFFFFF;
        t = (t >> 25) + xy.N8;
        xy.N8 = t & 0x3FFFFFF;
        xy.N9 += t >> 26;
    }

    private static void Multiply(Long10 xy, Long10 x, Long10 y)
    {
        long x0 = x.N0, x1 = x.N1, x2 = x.N2, x3 = x.N3, x4 = x.N4;
        long x5 = x.N5, x6 = x.N6, x7 = x.N7, x8 = x.N8, x9 = x.N9;
        long y0 = y.N0, y1 = y.N1, y2 = y.N2, y3 = y.N3, y4 = y.N4;
        long y5 = y.N5, y6 = y.N6, y7 = y.N7, y8 = y.N8, y9 = y.N9;

        long t = x0 * y8 + x2 * y6 + x4 * y4 + x6 * y2 + x8 * y0
                 + 2 * (x1 * y7 + x3 * y5 + x5 * y3 + x7 * y1) + 38 * (x9 * y9);
        xy.N8 = t & 0x3FFFFFF;
        t = (t >> 26) + x0 * y9 + x1 * y8 + x2 * y7 + x3 * y6 + x4 * y5
            + x5 * y4 + x6 * y3 + x7 * y2 + x8 * y1 + x9 * y0;
        xy.N9 = t & 0x1FFFFFF;
        t = x0 * y0 + 19 * ((t >> 25) + x2 * y8 + x4 * y6 + x6 * y4 + x8 * y2)
            + 38 * (x1 * y9 + x3 * y7 + x5 * y5 + x7 * y3 + x9 * y1);
        xy.N0 = t & 0x3FFFFFF;
        t = (t >> 26) + x0 * y1 + x1 * y0
            + 19 * (x2 * y9 + x3 * y8 + x4 * y7 + x5 * y6 + x6 * y5 + x7 * y4 + x8 * y3 + x9 * y2);
        xy.N1 = t & 0x1FFFFFF;
        t = (t >> 25) + x0 * y2 + x2 * y0 + 19 * (x4 * y8 + x6 * y6 + x8 * y4)
            + 2 * (x1 * y1) + 38 * (x3 * y9 + x5 * y7 + x7 * y5 + x9 * y3);
        xy.N2 = t & 0x3FFFFFF;
        t = (t >> 26) + x0 * y3 + x1 * y2 + x2 * y1 + x3 * y0
            + 19 * (x4 * y9 + x5 * y8 + x6 * y7 + x7 * y6 + x8 * y5 + x9 * y4);
        xy.N3 = t & 0x1FFFFFF;
        t = (t >> 25) + x0 * y4 + x2 * y2 + x4 * y0 + 19 * (x6 * y8 + x8 * y6)
            + 2 * (x1 * y3 + x3 * y1) + 38 * (x5 * y9 + x7 * y7 + x9 * y5);
        xy.N4 = t & 0x3FFFFFF;
        t = (t >> 26) + x0 * y5 + x1 * y4 + x2 * y3 + x3 * y2 + x4 * y1 + x5 * y0
            + 19 * (x6 * y9 + x7 * y8 + x8 * y7 + x9 * y6);
        xy.N5 = t & 0x1FFFFFF;
        t = (t >> 25) + x0 * y6 + x2 * y4 + x4 * y2 + x6 * y0 + 19 * (x8 * y8)
            + 2 * (x1 * y5 + x3 * y3 + x5 * y1) + 38 * (x7 * y9 + x9 * y7);
        xy.N6 = t & 0x3FFFFFF;
        t = (t >> 26) + x0 * y7 + x1 * y6 + x2 * y5 + x3 * y4 + x4 * y3 + x5 * y2 + x6 * y1 + x7 * y0
            + 19 * (x8 * y9 + x9 * y8);
        xy.N7 = t & 0x1FFFFFF;
        t = (t >> 25) + xy.N8;
        xy.N8 = t & 0x3FFFFFF;
        xy.N9 += t >> 26;
    }

    private static void Square(Long10 xsqr, Long10 x)
    {
        long x0 = x.N0, x1 = x.N1, x2 = x.N2, x3 = x.N3, x4 = x.N4;
        long x5 = x.N5, x6 = x.N6, x7 = x.N7, x8 = x.N8, x9 = x.N9;

        long t = x4 * x4 + 2 * (x0 * x8 + x2 * x6) + 38 * (x9 * x9) + 4 * (x1 * x7 + x3 * x5);
        xsqr.N8 = t & 0x3FFFFFF;
        t = (t >> 26) + 2 * (x0 * x9 + x1 * x8 + x2 * x7 + x3 * x6 + x4 * x5);
        xsqr.N9 = t & 0x1FFFFFF;
        t = 19 * (t >> 25) + x0 * x0 + 38 * (x2 * x8 + x4 * x6 + x5 * x5) + 76 * (x1 * x9 + x3 * x7);
        xsqr.N0 = t & 0x3FFFFFF;
        t = (t >> 26) + 2 * (x0 * x1) + 38 * (x2 * x9 + x3 * x8 + x4 * x7 + x5 * x6);
        xsqr.N1 = t & 0x1FFFFFF;
        t = (t >> 25) + 19 * (x6 * x6) + 2 * (x0 * x2 + x1 * x1) + 38 * (x4 * x8) + 76 * (x3 * x9 + x5 * x7);
        xsqr.N2 = t & 0x3FFFFFF;
        t = (t >> 26) + 2 * (x0 * x3 + x1 * x2) + 38 * (x4 * x9 + x5 * x8 + x6 * x7);
        xsqr.N3 = t & 0x1FFFFFF;
        t = (t >> 25) + x2 * x2 + 2 * (x0 * x4) + 38 * (x6 * x8 + x7 * x7) + 4 * (x1 * x3) + 76 * (x5 * x9);
        xsqr.N4 = t & 0x3FFFFFF;
        t = (t >> 26) + 2 * (x0 * x5 + x1 * x4 + x2 * x3) + 38 * (x6 * x9 + x7 * x8);
        xsqr.N5 = t & 0x1FFFFFF;
        t = (t >> 25) + 19 * (x8 * x8) + 2 * (x0 * x6 + x2 * x4 + x3 * x3) + 4 * (x1 * x5) + 76 * (x7 * x9);
        xsqr.N6 = t & 0x3FFFFFF;
        t = (t >> 26) + 2 * (x0 * x7 + x1 * x6 + x2 * x5 + x3 * x4) + 38 * (x8 * x9);
        xsqr.N7 = t & 0x1FFFFFF;
        t = (t >> 25) + xsqr.N8;
        xsqr.N8 = t & 0x3FFFFFF;
        xsqr.N9 += t >> 26;
    }

    private static void Reciprocal(Long10 y, Long10 x, bool sqrtAssist)
    {
        Long10 t0 = new();
        Long10 t1 = new();
        Long10 t2 = new();
        Long10 t3 = new();
        Long10 t4 = new();

        Square(t1, x);
        Square(t2, t1);
        Square(t0, t2);
        Multiply(t2, t0, x);
        Multiply(t0, t2, t1);
        Square(t1, t0);
        Multiply(t3, t1, t2);
        Square(t1, t3);
        Square(t2, t1);
        Square(t1, t2);
        Square(t2, t1);
        Square(t1, t2);
        Multiply(t2, t1, t3);
        Square(t1, t2);
        Square(t3, t1);
        for (int i = 1; i < 5; i++)
        {
            Square(t1, t3);
            Square(t3, t1);
        }
        Multiply(t1, t3, t2);
        Square(t3, t1);
        Square(t4, t3);
        for (int i = 1; i < 10; i++)
        {
            Square(t3, t4);
            Square(t4, t3);
        }
        Multiply(t3, t4, t1);
        for (int i = 0; i < 5; i++)
        {
            Square(t1, t3);
            Square(t3, t1);
        }
        Multiply(t1, t3, t2);
        Square(t2, t1);
        Square(t3, t2);
        for (int i = 1; i < 25; i++)
        {
            Square(t2, t3);
            Square(t3, t2);
        }
        Multiply(t2, t3, t1);
        Square(t3, t2);
        Square(t4, t3);
        for (int i = 1; i < 50; i++)
        {
            Square(t3, t4);
            Square(t4, t3);
        }
        Multiply(t3, t4, t2);
        for (int i = 0; i < 25; i++)
        {
            Square(t4, t3);
            Square(t3, t4);
        }
        Multiply(t2, t3, t1);
        Square(t1, t2);
        Square(t2, t1);
        if (sqrtAssist)
        {
            Multiply(y, x, t2);
            return;
        }
        Square(t1, t2);
        Square(t2, t1);
        Square(t1, t2);
        Multiply(y, t1, t0);
    }

    private static int IsNegative(Long10 x) =>
        (int)(((IsOverflow(x) | (x.N9 < 0)) ? 1 : 0) ^ (x.N0 & 1));

    private static void MontyPrepare(Long10 t1, Long10 t2, Long10 ax, Long10 az)
    {
        Add(t1, ax, az);
        Sub(t2, ax, az);
    }

    private static void MontyAdd(Long10 t1, Long10 t2, Long10 t3, Long10 t4, Long10 ax, Long10 az, Long10 dx)
    {
        Multiply(ax, t2, t3);
        Multiply(az, t1, t4);
        Add(t1, ax, az);
        Sub(t2, ax, az);
        Square(ax, t1);
        Square(t1, t2);
        Multiply(az, t1, dx);
    }

    private static void MontyDouble(Long10 t1, Long10 t2, Long10 t3, Long10 t4, Long10 bx, Long10 bz)
    {
        Square(t1, t3);
        Square(t2, t4);
        Multiply(bx, t1, t2);
        Sub(t2, t1, t2);
        MulSmall(bz, t2, 121665L);
        Add(t1, t1, bz);
        Multiply(bz, t1, t2);
    }

    private static void CurveEquationInline(Long10 y2, Long10 x, Long10 temp)
    {
        Square(temp, x);
        MulSmall(y2, x, 486662L);
        Add(temp, temp, y2);
        temp.N0++;
        Multiply(y2, temp, x);
    }

    private static void Core(byte[] publicKey, byte[]? signingKey, byte[] privateKey, byte[]? peerPublicKey)
    {
        ValidateKey(publicKey, nameof(publicKey));
        ValidateKey(privateKey, nameof(privateKey));

        if (signingKey is not null && signingKey.Length != KeySize)
        {
            throw new ArgumentException(
                $"signingKey must be null or {KeySize} bytes long (but was {signingKey.Length} bytes long)",
                nameof(signingKey));
        }
        if (peerPublicKey is not null && peerPublicKey.Length != KeySize)
        {
            throw new ArgumentException(
                $"peerPublicKey must be null or {KeySize} bytes long (but was {peerPublicKey.Length} bytes long)",
                nameof(peerPublicKey));
        }

        Long10 dx = new();
        Long10 t1 = new();
        Long10 t2 = new();
        Long10 t3 = new();
        Long10 t4 = new();
        Long10[] x = [new Long10(), new Long10()];
        Long10[] z = [new Long10(), new Long10()];

        if (peerPublicKey is not null)
        {
            Unpack(dx, peerPublicKey);
        }
        else
        {
            Set(dx, 9);
        }

        Set(x[0], 1);
        Set(z[0], 0);
        Copy(x[1], dx);
        Set(z[1], 1);

        int i = 32;
        while (i-- != 0)
        {
            int j = 8;
            while (j-- != 0)
            {
                int bit1 = ((privateKey[i] & 0xFF) >> j) & 1;
                int bit0 = (~(privateKey[i] & 0xFF) >> j) & 1;
                Long10 ax = x[bit0];
                Long10 az = z[bit0];
                Long10 bx = x[bit1];
                Long10 bz = z[bit1];
                MontyPrepare(t1, t2, ax, az);
                MontyPrepare(t3, t4, bx, bz);
                MontyAdd(t1, t2, t3, t4, ax, az, dx);
                MontyDouble(t1, t2, t3, t4, bx, bz);
            }
        }

        Reciprocal(t1, z[0], sqrtAssist: false);
        Multiply(dx, x[0], t1);
        Pack(dx, publicKey);

        if (signingKey is null)
        {
            return;
        }

        CurveEquationInline(t1, dx, t2);
        Reciprocal(t3, z[1], sqrtAssist: false);
        Multiply(t2, x[1], t3);
        Add(t2, t2, dx);
        t2.N0 += 486671L;
        dx.N0 -= 9L;
        Square(t3, dx);
        Multiply(dx, t2, t3);
        Sub(dx, dx, t1);
        dx.N0 -= 39420360L;
        Multiply(t1, dx, BaseR2Y);

        if (IsNegative(t1) != 0)
        {
            Copy32(privateKey, signingKey);
        }
        else
        {
            MultiplyArraySmall(signingKey, OrderTimes8, 0, privateKey, 32, -1);
        }

        byte[] temp = new byte[32];
        byte[] egcdX = new byte[64];
        byte[] egcdY = new byte[64];
        Copy32(Order, temp);
        Copy32(Egcd32(egcdX, egcdY, signingKey, temp), signingKey);

        if ((signingKey[31] & 0x80) != 0)
        {
            MultiplyArraySmall(signingKey, signingKey, 0, Order, 32, 1);
        }
    }
}
