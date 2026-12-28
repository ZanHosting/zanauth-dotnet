// Example: obtain a machine-to-machine access token using a client secret or private_key_jwt assertion.
using ZanAuth;

static class MachineToken
{
    public static async Task RunAsync()
    {
        var keyFile = Environment.GetEnvironmentVariable("ZANAUTH_KEY_FILE");
        var client = new Client(Setting.Get("ZANAUTH_ISSUER"), Setting.Get("ZANAUTH_CLIENT_ID"), keyFile is null
            ? new ClientOptions { ClientSecret = Setting.Get("ZANAUTH_CLIENT_SECRET") }
            // ES384, RS256, or ML-DSA (.NET does not support EdDSA).
            : new ClientOptions { PrivateKey = new PrivateKey(File.ReadAllText(keyFile), "ES384") });
        var token = await client.Machine.TokenAsync([], Setting.Get("ZANAUTH_AUDIENCE"));
        Console.WriteLine($"A token until {DateTimeOffset.FromUnixTimeSeconds(token.ExpiresAt):u}");

        // Set EXAMPLE_API_URL to the address of an API, such as the protect-api example's http://localhost:8766/, to
        // send it the token. Never log or print the token.
        var api = Environment.GetEnvironmentVariable("EXAMPLE_API_URL");
        if (api is not null)
        {
            using var http = new HttpClient();
            http.DefaultRequestHeaders.Authorization = new("Bearer", token.Token);
            using var answer = await http.GetAsync(api);
            Console.WriteLine($"{api} answered {(int)answer.StatusCode}: {await answer.Content.ReadAsStringAsync()}");
        }
    }
}
