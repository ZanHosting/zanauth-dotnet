using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Buffers.Text;

#pragma warning disable SYSLIB5006

/// <summary>In-memory mock ZanAuth server that records incoming requests for offline tests.</summary>
sealed class FakeIssuer : HttpMessageHandler
{
    public const string Url = "https://auth.example.test";
    public long Now = 1_800_000_000;
    public bool Down;
    public readonly List<(string Method, string Path, string Body, Dictionary<string, string> Headers)> Asked = [];
    public readonly Dictionary<string, Func<HttpResponseMessage>> Routes = new();
    public readonly JsonObject Document;
    public readonly JsonArray Keys = [];
    public Dictionary<string, object?> Token = new();

    public FakeIssuer()
    {
        Document = new JsonObject
        {
            ["issuer"] = Url,
            ["authorization_endpoint"] = Url + "/authorize",
            ["token_endpoint"] = Url + "/token",
            ["jwks_uri"] = Url + "/jwks",
            ["introspection_endpoint"] = Url + "/introspect",
            ["end_session_endpoint"] = Url + "/logout",
            ["za_account_endpoint"] = Url + "/account",
            ["authorization_response_iss_parameter_supported"] = true,
            ["id_token_signing_alg_values_supported"] = new JsonArray("EdDSA", "ES256", "ES384", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"),
        };
        Routes["/.well-known/openid-configuration"] = () => Answer(200, Document.ToJsonString());
        Routes["/jwks"] = () => Answer(200, new JsonObject { ["keys"] = Keys.DeepClone() }.ToJsonString());
        Routes["/token"] = () => Answer(200, JsonSerializer.Serialize(Token));
    }

    public int Count(string path) => Asked.Count(one => one.Path == path);

    public static HttpResponseMessage Answer(int status, string body, string? location = null)
    {
        var response = new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        response.Headers.Add("x-request-id", "req-1");
        if (location is not null)
        {
            response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
        }
        return response;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancel)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancel);
        var headers = request.Headers.ToDictionary(one => one.Key, one => string.Join(",", one.Value), StringComparer.OrdinalIgnoreCase);
        var path = request.RequestUri!.AbsolutePath;
        Asked.Add((request.Method.Method, path, body, headers));
        if (Down)
        {
            throw new HttpRequestException("down");
        }
        return Routes.TryGetValue(path, out var route) ? route() : Answer(404, "{}");
    }

    public static string B64(ReadOnlySpan<byte> bytes) => Base64Url.EncodeToString(bytes);

    /// <summary>Adds a signing key to the JWKS and returns its signer.</summary>
    public Func<byte[], byte[]> AddKey(string alg, string kid)
    {
        var jwk = new JsonObject { ["kid"] = kid, ["alg"] = alg, ["use"] = "sig" };
        Func<byte[], byte[]> sign;
        if (alg.StartsWith("ES"))
        {
            var key = ECDsa.Create(alg == "ES256" ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
            var at = key.ExportParameters(false);
            jwk["kty"] = "EC";
            jwk["crv"] = alg == "ES256" ? "P-256" : "P-384";
            jwk["x"] = B64(at.Q.X);
            jwk["y"] = B64(at.Q.Y);
            sign = data => key.SignData(data, alg == "ES256" ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384);
        }
        else if (alg == "RS256")
        {
            var key = RSA.Create(2048);
            var at = key.ExportParameters(false);
            jwk["kty"] = "RSA";
            jwk["n"] = B64(at.Modulus);
            jwk["e"] = B64(at.Exponent);
            sign = data => key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        else if (alg.StartsWith("ML-DSA") && !MLDsa.IsSupported)
        {
            // This runtime lacks ML-DSA (requires OpenSSL 3.5 or a recent Windows): use a dummy key of the right
            // size so tests can verify the SDK rejects the algorithm with a clear error message.
            jwk["kty"] = "AKP";
            jwk["pub"] = B64(new byte[alg == "ML-DSA-44" ? 1312 : alg == "ML-DSA-65" ? 1952 : 2592]);
            sign = _ => new byte[alg == "ML-DSA-44" ? 2420 : alg == "ML-DSA-65" ? 3309 : 4627];
        }
        else if (alg.StartsWith("ML-DSA"))
        {
            var key = MLDsa.GenerateKey(alg == "ML-DSA-44" ? MLDsaAlgorithm.MLDsa44 : alg == "ML-DSA-65" ? MLDsaAlgorithm.MLDsa65 : MLDsaAlgorithm.MLDsa87);
            jwk["kty"] = "AKP";
            jwk["pub"] = B64(key.ExportMLDsaPublicKey());
            sign = data =>
            {
                var signature = new byte[key.Algorithm.SignatureSizeInBytes];
                key.SignData(data.AsSpan(), signature.AsSpan());
                return signature;
            };
        }
        else
        {
            jwk["kty"] = "OKP";
            jwk["crv"] = "Ed25519";
            jwk["x"] = B64(new byte[32]);
            sign = _ => new byte[64];
        }
        Keys.Add(jwk);
        return sign;
    }

    /// <summary>Creates an access token by default; claims set to null are omitted.</summary>
    public string Jwt(Func<byte[], byte[]> sign, string alg, string kid, string? typ = "at+jwt", Dictionary<string, object?>? claims = null, Dictionary<string, object?>? head = null)
    {
        var header = new Dictionary<string, object?> { ["alg"] = alg, ["kid"] = kid, ["typ"] = typ };
        foreach (var (name, value) in head ?? [])
        {
            header[name] = value;
        }
        var payload = new Dictionary<string, object?> { ["iss"] = Url, ["sub"] = "u1", ["aud"] = "api", ["iat"] = Now, ["exp"] = Now + 300 };
        foreach (var (name, value) in claims ?? [])
        {
            payload[name] = value;
        }
        static string Part(Dictionary<string, object?> part) =>
            B64(JsonSerializer.SerializeToUtf8Bytes(part.Where(one => one.Value is not null).ToDictionary()));
        var input = Part(header) + "." + Part(payload);
        return input + "." + B64(sign(Encoding.ASCII.GetBytes(input)));
    }
}
