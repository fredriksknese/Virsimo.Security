using Virsimo.Security;
using Xunit;

namespace Virsimo.Security.Tests;

/// <summary>Known-answer tests for X25519 scalar multiplication, from RFC 7748.</summary>
public class Curve25519Tests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);
    private static string Hex(byte[] b) => Convert.ToHexStringLower(b);

    // RFC 7748 section 6.1
    private const string AlicePrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    private const string AlicePublic = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    private const string BobPrivate = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    private const string BobPublic = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    private const string SharedSecret = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    [Theory]
    [InlineData(AlicePrivate, AlicePublic)]
    [InlineData(BobPrivate, BobPublic)]
    public void GetPublicKey_MatchesRfc7748(string privateKey, string expectedPublicKey)
    {
        byte[] clamped = Curve25519.ClampPrivateKey(Hex(privateKey));
        Assert.Equal(expectedPublicKey, Hex(Curve25519.GetPublicKey(clamped)));
    }

    [Fact]
    public void GetSharedSecret_MatchesRfc7748()
    {
        byte[] alice = Curve25519.ClampPrivateKey(Hex(AlicePrivate));
        byte[] bob = Curve25519.ClampPrivateKey(Hex(BobPrivate));

        Assert.Equal(SharedSecret, Hex(Curve25519.GetSharedSecret(alice, Hex(BobPublic))));
        Assert.Equal(SharedSecret, Hex(Curve25519.GetSharedSecret(bob, Hex(AlicePublic))));
    }

    // RFC 7748 section 5.2
    [Theory]
    [InlineData(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")]
    public void ScalarMultiplication_MatchesRfc7748(string scalar, string uCoordinate, string expected)
    {
        byte[] clamped = Curve25519.ClampPrivateKey(Hex(scalar));
        Assert.Equal(expected, Hex(Curve25519.GetSharedSecret(clamped, Hex(uCoordinate))));
    }

    [Fact]
    public void AgreementIsSymmetric_ForRandomKeyPairs()
    {
        for (int i = 0; i < 32; i++)
        {
            byte[] a = Curve25519.CreateRandomPrivateKey();
            byte[] b = Curve25519.CreateRandomPrivateKey();

            byte[] fromA = Curve25519.GetSharedSecret(a, Curve25519.GetPublicKey(b));
            byte[] fromB = Curve25519.GetSharedSecret(b, Curve25519.GetPublicKey(a));

            Assert.Equal(Hex(fromA), Hex(fromB));
        }
    }

    [Fact]
    public void CreateRandomPrivateKey_IsClamped()
    {
        for (int i = 0; i < 64; i++)
        {
            byte[] key = Curve25519.CreateRandomPrivateKey();

            Assert.Equal(32, key.Length);
            Assert.Equal(0, key[0] & 0b0000_0111);
            Assert.Equal(0, key[31] & 0b1000_0000);
            Assert.Equal(0b0100_0000, key[31] & 0b0100_0000);
        }
    }

    [Fact]
    public void ClampPrivateKey_DoesNotMutateInput()
    {
        byte[] raw = Hex(AlicePrivate);
        byte[] copy = [.. raw];

        Curve25519.ClampPrivateKey(raw);

        Assert.Equal(copy, raw);
    }

    [Fact]
    public void Core_DoesNotClampInternally()
    {
        // Documents a real sharp edge: an unclamped private key produces a non-RFC7748 public key.
        byte[] raw = Hex(AlicePrivate);
        Assert.NotEqual(AlicePublic, Hex(Curve25519.GetPublicKey(raw)));
        Assert.Equal(AlicePublic, Hex(Curve25519.GetPublicKey(Curve25519.ClampPrivateKey(raw))));
    }

    [Fact]
    public void GetSharedSecret_DoesNotRejectSmallOrderPoints()
    {
        // Documents a real weakness: the all-zero point yields an all-zero shared secret
        // rather than being rejected. Callers must validate untrusted peer public keys.
        byte[] alice = Curve25519.CreateRandomPrivateKey();
        byte[] shared = Curve25519.GetSharedSecret(alice, new byte[32]);

        Assert.All(shared, b => Assert.Equal(0, b));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void RejectsWrongKeyLength(int length)
    {
        Assert.Throws<ArgumentException>(() => Curve25519.ClampPrivateKey(new byte[length]));
        Assert.Throws<ArgumentException>(() => Curve25519.GetPublicKey(new byte[length]));
    }

    [Fact]
    public void RejectsNullKey()
    {
        Assert.Throws<ArgumentNullException>(() => Curve25519.ClampPrivateKey(null!));
        Assert.Throws<ArgumentNullException>(() => Curve25519.GetPublicKey(null!));
    }

    [Fact]
    public void GetSigningKey_NoLongerThrows()
    {
        // In 0.0.4 this always threw IndexOutOfRangeException because GetNumSize
        // incremented its loop counter instead of decrementing it.
        byte[] signingKey = Curve25519.GetSigningKey(Curve25519.CreateRandomPrivateKey());

        Assert.Equal(32, signingKey.Length);
        Assert.Contains(signingKey, b => b != 0);
    }

    [Fact]
    public void GetSigningKey_IsDeterministic()
    {
        byte[] privateKey = Curve25519.CreateRandomPrivateKey();

        Assert.Equal(
            Hex(Curve25519.GetSigningKey(privateKey)),
            Hex(Curve25519.GetSigningKey(privateKey)));
    }
}
