using System.Security.Cryptography;
using System.Text.Json;

namespace ZanAuth;

/// <summary>
/// JWS signature verification using .NET's built-in cryptography. .NET does not support EdDSA, so
/// EdDSA tokens are rejected and the organization must sign with another algorithm.
/// </summary>
internal static class Verify
{
    public static bool Signature(string alg, JsonElement jwk, byte[] input, byte[] signature)
    {
        try
        {
            switch (alg)
            {
                case "ES256":
                case "ES384":
                    var small = alg == "ES256";
                    var size = small ? 32 : 48;
                    Expect(jwk, "EC", small ? "P-256" : "P-384");
                    var x = Member(jwk, "x");
                    var y = Member(jwk, "y");
                    if (x.Length != size || y.Length != size)
                    {
                        throw new TokenException("invalid_key", "The signing key's coordinates have the wrong size.");
                    }
                    using (var key = ECDsa.Create(new ECParameters
                    {
                        Curve = small ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
                        Q = new ECPoint { X = x, Y = y },
                    }))
                    {
                        return signature.Length == 2 * size
                            && key.VerifyData(input, signature, small ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384,
                                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    }
                case "RS256":
                    Expect(jwk, "RSA", null);
                    using (var key = RSA.Create(new RSAParameters { Modulus = Member(jwk, "n"), Exponent = Member(jwk, "e") }))
                    {
                        return key.KeySize >= 2048
                            && key.VerifyData(input, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    }
#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10.
                case "ML-DSA-44":
                case "ML-DSA-65":
                case "ML-DSA-87":
                    Expect(jwk, "AKP", null);
                    var algorithm = alg == "ML-DSA-44" ? MLDsaAlgorithm.MLDsa44 : alg == "ML-DSA-65" ? MLDsaAlgorithm.MLDsa65 : MLDsaAlgorithm.MLDsa87;
                    if (!MLDsa.IsSupported)
                    {
                        throw Unsupported(alg);
                    }
                    using (var key = MLDsa.ImportMLDsaPublicKey(algorithm, Member(jwk, "pub")))
                    {
                        return signature.Length == algorithm.SignatureSizeInBytes && key.VerifyData(input, signature);
                    }
#pragma warning restore SYSLIB5006
                default:
                    throw Unsupported(alg);
            }
        }
        catch (Exception error) when (error is CryptographicException or ArgumentException)
        {
            throw new TokenException("invalid_key", "The signing key is not a valid public key.");
        }
        catch (PlatformNotSupportedException)
        {
            throw Unsupported(alg);
        }
    }

    private static UnsupportedAlgorithmException Unsupported(string alg) => new(
        $".NET cannot verify '{alg}' on this system. Choose ES384 or RS256 as token_signing_algo in the organization's settings.");

    private static void Expect(JsonElement jwk, string type, string? curve)
    {
        if (jwk.Text("kty") != type || curve is not null && jwk.Text("crv") != curve)
        {
            throw new TokenException("invalid_key", "The signing key does not fit the token's algorithm.");
        }
    }

    private static byte[] Member(JsonElement jwk, string name) =>
        (jwk.Text(name) is { } text ? Json.FromBase64Url(text) : null)
        ?? throw new TokenException("invalid_key", $"The signing key's '{name}' is missing or not base64url.");
}
