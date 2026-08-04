using System.Text;
using Virsimo.Security;
using Xunit;

namespace Virsimo.Security.Tests;

/// <summary>
/// Verifies that the current source stays wire-compatible with the published 0.0.4 package,
/// which is loaded side by side via <see cref="LegacyAssembly"/>.
/// </summary>
public class LegacyInteropTests
{
    private static byte[] Key()
    {
        byte[] key = new byte[32];
        for (int i = 0; i < key.Length; i++)
        {
            key[i] = (byte)i;
        }
        return key;
    }

    [Fact]
    public void LoadedLegacyAssemblyIs0_0_4()
    {
        Assert.Equal(new Version(0, 0, 4, 0), LegacyAssembly.Version);
    }

    [Theory]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("a longer message that spans several AES blocks for good measure")]
    [InlineData("unicode: åäö 日本語")]
    public void Aes_LegacyEncrypt_CurrentDecrypt(string plainText)
    {
        byte[] key = Key();
        string cipherText = LegacyAssembly.AesEncrypt(Encoding.UTF8.GetBytes(plainText), key);

        Assert.Equal(plainText, AES.Decrypt(Convert.FromBase64String(cipherText), key));
    }

    [Theory]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("a longer message that spans several AES blocks for good measure")]
    [InlineData("unicode: åäö 日本語")]
    public void Aes_CurrentEncrypt_LegacyDecrypt(string plainText)
    {
        byte[] key = Key();
        string cipherText = AES.Encrypt(Encoding.UTF8.GetBytes(plainText), key);

        Assert.Equal(plainText, LegacyAssembly.AesDecrypt(Convert.FromBase64String(cipherText), key));
    }

    [Fact]
    public void Aes_PasswordPath_IsCompatibleBothWays()
    {
        const string password = "correct horse battery staple";
        const string plainText = "password path";

        Assert.Equal(plainText, AES.Decrypt(LegacyAssembly.AesEncrypt(plainText, password), password));
        Assert.Equal(plainText, LegacyAssembly.AesDecrypt(AES.Encrypt(plainText, password), password));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a")]
    [InlineData("hunter2")]
    [InlineData("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")]
    public void Aes_KeyDerivation_IsIdentical(string password)
    {
        Assert.Equal(
            LegacyAssembly.AesGetPaddedBytesWithZeros(password),
            AES.GetPaddedBytesWithZeros(password));
    }

    [Fact]
    public void Curve25519_PublicKeysAreIdentical()
    {
        for (int i = 0; i < 16; i++)
        {
            byte[] privateKey = LegacyAssembly.CurveCreateRandomPrivateKey();

            Assert.Equal(
                LegacyAssembly.CurveGetPublicKey(privateKey),
                Curve25519.GetPublicKey(privateKey));
        }
    }

    [Fact]
    public void Curve25519_SharedSecretsAreIdentical()
    {
        for (int i = 0; i < 16; i++)
        {
            byte[] a = LegacyAssembly.CurveCreateRandomPrivateKey();
            byte[] b = Curve25519.CreateRandomPrivateKey();

            Assert.Equal(
                LegacyAssembly.CurveGetSharedSecret(a, LegacyAssembly.CurveGetPublicKey(b)),
                Curve25519.GetSharedSecret(a, Curve25519.GetPublicKey(b)));
        }
    }

    [Fact]
    public void Curve25519_ClampingIsIdentical()
    {
        byte[] raw = Convert.FromHexString(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");

        Assert.Equal(LegacyAssembly.CurveClampPrivateKey(raw), Curve25519.ClampPrivateKey(raw));
    }

    [Theory]
    [InlineData("")]
    [InlineData("abc")]
    [InlineData("unicode: åäö")]
    public void Sha_IsIdentical(string input)
    {
        Assert.Equal(LegacyAssembly.ShaHash(input), SHA.ComputeSHA256Hash(input));
        Assert.Equal(
            LegacyAssembly.ShaHash(Encoding.UTF8.GetBytes(input)),
            SHA.ComputeSHA256Hash(Encoding.UTF8.GetBytes(input)));
    }

    [Fact]
    public void Curve25519Aes_LegacyEncrypt_CurrentDecrypt()
    {
        string privateKey = LegacyAssembly.CurveAesCreateRandomPrivateKey();
        string publicKey = LegacyAssembly.CurveAesGetPublicKey(privateKey);
        const string plainText = "legacy to current: åäö 日本語";

        string cipherText = LegacyAssembly.CurveAesEncrypt(plainText, privateKey, publicKey);

        Assert.Equal(plainText, Curve25519AES.Decrypt(cipherText, privateKey, publicKey));
    }

    [Fact]
    public void Curve25519Aes_CurrentEncrypt_LegacyDecrypt()
    {
        string privateKey = Curve25519AES.CreateRandomPrivateKey();
        string publicKey = Curve25519AES.GetPublicKey(privateKey);
        const string plainText = "current to legacy: åäö 日本語";

        string cipherText = Curve25519AES.Encrypt(plainText, privateKey, publicKey);

        Assert.Equal(plainText, LegacyAssembly.CurveAesDecrypt(cipherText, privateKey, publicKey));
    }

    [Fact]
    public void Curve25519Aes_TwoPartyExchangeInteroperates()
    {
        string alicePrivate = LegacyAssembly.CurveAesCreateRandomPrivateKey();
        string alicePublic = LegacyAssembly.CurveAesGetPublicKey(alicePrivate);
        string bobPrivate = Curve25519AES.CreateRandomPrivateKey();
        string bobPublic = Curve25519AES.GetPublicKey(bobPrivate);

        const string plainText = "two party";
        string cipherText = LegacyAssembly.CurveAesEncrypt(plainText, alicePrivate, bobPublic);

        Assert.Equal(plainText, Curve25519AES.Decrypt(cipherText, bobPrivate, alicePublic));
    }

    [Fact]
    public void LeadingBomIsStrippedLikeLegacy()
    {
        // 0.0.4 decoded through a StreamReader, which strips a leading UTF-8 BOM. The current
        // version must agree, or text written by 0.0.4 would decode with a stray U+FEFF.
        byte[] key = Key();
        byte[] payload = [0xEF, 0xBB, 0xBF, .. "hello"u8];
        byte[] cipherText = Convert.FromBase64String(AES.Encrypt(payload, key));

        Assert.Equal("hello", AES.Decrypt(cipherText, key));
        Assert.Equal(LegacyAssembly.AesDecrypt(cipherText, key), AES.Decrypt(cipherText, key));

        // The raw bytes are still recoverable through DecryptBytes.
        Assert.Equal(payload, AES.DecryptBytes(cipherText, key));
    }

    [Fact]
    public void BinaryPayloads_LegacyCorruptsThem_CurrentDoesNot()
    {
        // 0.0.4 only exposed a string-returning Decrypt, so non-UTF8 bytes came back mangled
        // with U+FFFD. DecryptBytes on the current version is lossless.
        byte[] key = Key();
        byte[] payload = [0x00, 0x01, 0x02, 0xFF, 0xFE, 0x80, 0x00, 0x42];

        byte[] cipherText = Convert.FromBase64String(AES.Encrypt(payload, key));

        byte[] legacyResult = Encoding.UTF8.GetBytes(LegacyAssembly.AesDecrypt(cipherText, key));
        byte[] currentResult = AES.DecryptBytes(cipherText, key);

        Assert.NotEqual(payload, legacyResult);
        Assert.Equal(payload, currentResult);
    }

    [Fact]
    public void GetSigningKey_WasBrokenInLegacy_WorksNow()
    {
        byte[] privateKey = Curve25519.CreateRandomPrivateKey();

        Assert.Throws<IndexOutOfRangeException>(() => LegacyAssembly.CurveGetSigningKey(privateKey));

        Assert.Equal(32, Curve25519.GetSigningKey(privateKey).Length);
    }
}
