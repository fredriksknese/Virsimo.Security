using System.Security.Cryptography;
using System.Text;
using Virsimo.Security;
using Xunit;

namespace Virsimo.Security.Tests;

public class AesTests
{
    private static byte[] Key(byte seed = 1)
    {
        byte[] key = new byte[32];
        for (int i = 0; i < key.Length; i++)
        {
            key[i] = (byte)(i + seed);
        }
        return key;
    }

    [Theory]
    [InlineData("")]
    [InlineData("a")]
    [InlineData("exactly sixteen!")]
    [InlineData("a longer message that spans several AES blocks for good measure")]
    [InlineData("unicode: åäö 日本語 🔐")]
    public void RoundTripsText(string plainText)
    {
        byte[] key = Key();
        string cipherText = AES.Encrypt(Encoding.UTF8.GetBytes(plainText), key);

        Assert.Equal(plainText, AES.Decrypt(Convert.FromBase64String(cipherText), key));
    }

    [Fact]
    public void RoundTripsArbitraryBinary()
    {
        byte[] key = Key();
        byte[] payload = new byte[257];
        RandomNumberGenerator.Fill(payload);

        string cipherText = AES.Encrypt(payload, key);
        byte[] actual = AES.DecryptBytes(Convert.FromBase64String(cipherText), key);

        Assert.Equal(payload, actual);
    }

    [Fact]
    public void CipherTextIsIvPlusBlocks()
    {
        byte[] cipherText = Convert.FromBase64String(AES.Encrypt(new byte[16], Key()));

        Assert.Equal(AES.IvSize + 32, cipherText.Length);
    }

    [Fact]
    public void UsesRandomIvByDefault()
    {
        byte[] key = Key();
        byte[] plainText = Encoding.UTF8.GetBytes("same input");

        string first = AES.Encrypt(plainText, key);
        string second = AES.Encrypt(plainText, key);

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void ExplicitIvIsHonouredAndPrefixed()
    {
        byte[] iv = new byte[16];
        RandomNumberGenerator.Fill(iv);

        byte[] cipherText = Convert.FromBase64String(AES.Encrypt(new byte[8], Key(), iv));

        Assert.Equal(iv, cipherText[..16]);
    }

    [Fact]
    public void ExplicitIvIsDeterministic()
    {
        byte[] key = Key();
        byte[] iv = new byte[16];
        byte[] plainText = Encoding.UTF8.GetBytes("deterministic");

        Assert.Equal(AES.Encrypt(plainText, key, iv), AES.Encrypt(plainText, key, iv));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    public void RejectsWrongKeySize(int length)
    {
        Assert.Throws<ArgumentException>(() => AES.Encrypt(new byte[8], new byte[length]));
        Assert.Throws<ArgumentException>(() => AES.DecryptBytes(new byte[32], new byte[length]));
    }

    [Fact]
    public void RejectsWrongIvSize()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => AES.Encrypt(new byte[8], Key(), new byte[15]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(16)]
    public void RejectsTruncatedCipherText(int length)
    {
        // 0.0.4 threw ArgumentOutOfRangeException from an internal slice for short input,
        // and produced an empty string for a 16-byte input. Both are now rejected up front.
        Assert.Throws<ArgumentOutOfRangeException>(() => AES.DecryptBytes(new byte[length], Key()));
    }

    [Fact]
    public void WrongKeyFailsToDecrypt()
    {
        byte[] cipherText = Convert.FromBase64String(AES.Encrypt(Encoding.UTF8.GetBytes("secret"), Key(1)));

        Assert.ThrowsAny<CryptographicException>(() => AES.DecryptBytes(cipherText, Key(2)));
    }

    [Fact]
    public void GetPaddedBytesWithZeros_PadsAndTruncates()
    {
        Assert.Equal(
            "68756e7465723200000000000000000000000000000000000000000000000000",
            Convert.ToHexStringLower(AES.GetPaddedBytesWithZeros("hunter2")));

        // Documents the silent truncation weakness: the 33rd character is discarded.
        Assert.Equal(
            AES.GetPaddedBytesWithZeros(new string('a', 32)),
            AES.GetPaddedBytesWithZeros(new string('a', 33)));
    }

    [Fact]
    public void CbcCipherTextIsMalleable()
    {
        // Documents that this is unauthenticated encryption: flipping a bit in the IV
        // deterministically flips the same bit in the first plaintext block, and
        // decryption still succeeds.
        byte[] key = Key();
        byte[] cipherText = Convert.FromBase64String(
            AES.Encrypt(Encoding.UTF8.GetBytes("user=guest      "), key));

        cipherText[5] ^= 0x04;

        Assert.Equal("user=cuest      ", AES.Decrypt(cipherText, key));
    }
}
