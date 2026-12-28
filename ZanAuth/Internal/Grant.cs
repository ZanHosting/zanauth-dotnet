using System.Text.Json;

namespace ZanAuth;

/// <summary>Sends a request to the token endpoint.</summary>
internal sealed class Grant(Discovery discovery, ClientAuth auth, Http http)
{
    public async Task<JsonElement> RequestAsync(Dictionary<string, string> form, CancellationToken cancel)
    {
        var endpoint = await discovery.EndpointAsync("token_endpoint", cancel).ConfigureAwait(false);
        var headers = auth.Apply(endpoint, form);
        var data = await http.JsonAsync("POST", endpoint, headers, form, cancel).ConfigureAwait(false);
        if (string.IsNullOrEmpty(data.Text("access_token")) || data.Whole("expires_in") is not > 0)
        {
            throw new TokenException("invalid_token", "The token answer is missing access_token or expires_in.");
        }
        return data;
    }
}
