using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ZanAuth;

/// <summary>Authenticates the client at the token and introspection endpoints.</summary>
internal sealed class ClientAuth(string clientId, string? secret, PrivateKey? key, Func<long> clock)
{
    public string ClientId => clientId;

    public bool Confidential => key is not null || !string.IsNullOrEmpty(secret);

    /// <summary>Populates the form parameters and returns the headers to send with the request.</summary>
    public Dictionary<string, string> Apply(string tokenEndpoint, IDictionary<string, string> form)
    {
        if (key is not null)
        {
            var now = clock();
            var header = new JsonObject { ["alg"] = key.Alg, ["typ"] = "JWT" };
            if (key.Kid is not null)
            {
                header["kid"] = key.Kid;
            }
            var claims = new JsonObject
            {
                ["iss"] = clientId,
                ["sub"] = clientId,
                ["aud"] = tokenEndpoint,
                ["jti"] = Json.ToBase64Url(RandomNumberGenerator.GetBytes(24)),
                ["iat"] = now,
                ["exp"] = now + 60,
            };
            var input = Part(header) + "." + Part(claims);
            form["client_id"] = clientId;
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
            form["client_assertion"] = input + "." + Json.ToBase64Url(key.Sign(Encoding.ASCII.GetBytes(input)));
            return [];
        }
        if (Confidential)
        {
            var pair = Uri.EscapeDataString(clientId) + ":" + Uri.EscapeDataString(secret!);
            return new() { ["Authorization"] = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(pair)) };
        }
        form["client_id"] = clientId;
        return [];
    }

    private static string Part(JsonObject part) => Json.ToBase64Url(Encoding.UTF8.GetBytes(part.ToJsonString()));
}
