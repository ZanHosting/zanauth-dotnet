using System.Security.Cryptography;

namespace ZanAuth;

/// <summary>
/// Private key for <c>private_key_jwt</c> client assertions (RFC 7523): an unencrypted PKCS#8 PEM and
/// its signing algorithm (ES256, ES384, RS256, ML-DSA-44, ML-DSA-65, or ML-DSA-87). .NET does not
/// support EdDSA.
/// </summary>
public sealed class PrivateKey
{
    private readonly Func<byte[], byte[]> sign;
    private readonly Lock turn = new();

    public string Alg { get; }
    public string? Kid { get; }

    public PrivateKey(string key, string alg, string? kid = null)
    {
        Alg = alg;
        Kid = kid;
        try
        {
            switch (alg)
            {
                case "ES256":
                case "ES384":
                    var small = alg == "ES256";
                    var ec = ECDsa.Create();
                    ec.ImportFromPem(key);
                    var curve = small ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384;
                    if (ec.ExportParameters(false).Curve.Oid.Value != curve.Oid.Value)
                    {
                        throw Unreadable(alg);
                    }
                    sign = data => ec.SignData(data, small ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384,
                        DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    break;
                case "RS256":
                    var rsa = RSA.Create();
                    rsa.ImportFromPem(key);
                    sign = data => rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    break;
#pragma warning disable SYSLIB5006 // ML-DSA is marked experimental in .NET 10.
                case "ML-DSA-44":
                case "ML-DSA-65":
                case "ML-DSA-87":
                    var lattice = MLDsa.ImportFromPem(key);
                    if (lattice.Algorithm.Name != alg)
                    {
                        throw Unreadable(alg);
                    }
                    sign = data =>
                    {
                        var signature = new byte[lattice.Algorithm.SignatureSizeInBytes];
                        lattice.SignData(data.AsSpan(), signature.AsSpan());
                        return signature;
                    };
                    break;
#pragma warning restore SYSLIB5006
                default:
                    throw new UnsupportedAlgorithmException(
                        $".NET cannot sign '{alg}'. Use an ES384, RS256 or ML-DSA key, or a client secret.");
            }
        }
        catch (Exception error) when (error is CryptographicException or ArgumentException)
        {
            throw Unreadable(alg);
        }
        catch (PlatformNotSupportedException)
        {
            throw new UnsupportedAlgorithmException($".NET cannot sign '{alg}' on this system.");
        }
    }

    private static ConfigException Unreadable(string alg) =>
        new("invalid_key", $"The private key is not an unencrypted PEM key for '{alg}'.");

    internal byte[] Sign(byte[] data)
    {
        // The underlying key objects are not guaranteed to be thread-safe.
        lock (turn)
        {
            return sign(data);
        }
    }

    public override string ToString() => $"PrivateKey {{ Alg = {Alg}, Kid = {Kid} }}";
}
