using System.Text;
using Virsimo.Security;
using Xunit;

namespace Virsimo.Security.Tests;

public class ShaTests
{
    [Theory]
    [InlineData("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")]
    [InlineData("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]
    [InlineData("The quick brown fox jumps over the lazy dog",
        "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592")]
    public void ComputeSHA256Hash_MatchesKnownVectors(string input, string expected)
    {
        Assert.Equal(expected, SHA.ComputeSHA256Hash(input));
        Assert.Equal(expected, Convert.ToHexStringLower(SHA.ComputeSHA256Hash(Encoding.UTF8.GetBytes(input))));
    }

    [Fact]
    public void SpanOverload_MatchesArrayOverload()
    {
        byte[] input = Encoding.UTF8.GetBytes("span overload");
        Span<byte> destination = stackalloc byte[32];

        int written = SHA.ComputeSHA256Hash(input, destination);

        Assert.Equal(32, written);
        Assert.Equal(SHA.ComputeSHA256Hash(input), destination.ToArray());
    }

    [Fact]
    public void HexOutputIsLowercaseAndFixedWidth()
    {
        string hash = SHA.ComputeSHA256Hash("x");

        Assert.Equal(64, hash.Length);
        Assert.Equal(hash.ToLowerInvariant(), hash);
    }

    [Fact]
    public void RejectsNull()
    {
        Assert.Throws<ArgumentNullException>(() => SHA.ComputeSHA256Hash((string)null!));
        Assert.Throws<ArgumentNullException>(() => SHA.ComputeSHA256Hash((byte[])null!));
    }
}
