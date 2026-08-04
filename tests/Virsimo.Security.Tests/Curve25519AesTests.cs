using System.Security.Cryptography;
using Virsimo.Security;
using Xunit;

namespace Virsimo.Security.Tests;

public class Curve25519AesTests
{
    [Theory]
    [InlineData("")]
    [InlineData("hello")]
    [InlineData("unicode: åäö 日本語 🔐")]
    [InlineData("a longer message that spans several AES blocks for good measure")]
    public void RoundTripsBetweenTwoParties(string plainText)
    {
        string alicePrivate = Curve25519AES.CreateRandomPrivateKey();
        string alicePublic = Curve25519AES.GetPublicKey(alicePrivate);
        string bobPrivate = Curve25519AES.CreateRandomPrivateKey();
        string bobPublic = Curve25519AES.GetPublicKey(bobPrivate);

        string cipherText = Curve25519AES.Encrypt(plainText, alicePrivate, bobPublic);

        Assert.Equal(plainText, Curve25519AES.Decrypt(cipherText, bobPrivate, alicePublic));
    }

    [Fact]
    public void RoundTripsBinaryPayload()
    {
        string privateKey = Curve25519AES.CreateRandomPrivateKey();
        string publicKey = Curve25519AES.GetPublicKey(privateKey);

        byte[] payload = new byte[129];
        RandomNumberGenerator.Fill(payload);

        string cipherText = Curve25519AES.Encrypt(
            payload, Convert.FromBase64String(privateKey), Convert.FromBase64String(publicKey));

        Assert.Equal(payload, Curve25519AES.DecryptBytes(cipherText, privateKey, publicKey));
    }

    [Fact]
    public void GeneratedKeysAreBase64EncodedAnd32Bytes()
    {
        string privateKey = Curve25519AES.CreateRandomPrivateKey();
        string publicKey = Curve25519AES.GetPublicKey(privateKey);

        Assert.Equal(32, Convert.FromBase64String(privateKey).Length);
        Assert.Equal(32, Convert.FromBase64String(publicKey).Length);
    }

    [Fact]
    public void PublicKeyDerivationIsDeterministic()
    {
        string privateKey = Curve25519AES.CreateRandomPrivateKey();

        Assert.Equal(Curve25519AES.GetPublicKey(privateKey), Curve25519AES.GetPublicKey(privateKey));
    }

    [Fact]
    public void EncryptionIsNonDeterministic()
    {
        string privateKey = Curve25519AES.CreateRandomPrivateKey();
        string publicKey = Curve25519AES.GetPublicKey(privateKey);

        Assert.NotEqual(
            Curve25519AES.Encrypt("same", privateKey, publicKey),
            Curve25519AES.Encrypt("same", privateKey, publicKey));
    }

    [Fact]
    public void WrongRecipientCannotDecrypt()
    {
        string alicePrivate = Curve25519AES.CreateRandomPrivateKey();
        string bobPublic = Curve25519AES.GetPublicKey(Curve25519AES.CreateRandomPrivateKey());
        string eavesdropperPrivate = Curve25519AES.CreateRandomPrivateKey();
        string alicePublic = Curve25519AES.GetPublicKey(alicePrivate);

        string cipherText = Curve25519AES.Encrypt("secret", alicePrivate, bobPublic);

        Assert.ThrowsAny<CryptographicException>(
            () => Curve25519AES.Decrypt(cipherText, eavesdropperPrivate, alicePublic));
    }
}
