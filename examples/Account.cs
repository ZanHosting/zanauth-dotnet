// Example: fetch a service's own account and list its client secrets using an account token.
// ZANAUTH_CLIENT_ID and ZANAUTH_CLIENT_SECRET are a service's here: a web app's do not open the account.
using ZanAuth;

static class Account
{
    public static async Task RunAsync()
    {
        var client = new Client(Setting.Get("ZANAUTH_ISSUER"), Setting.Get("ZANAUTH_CLIENT_ID"),
            new ClientOptions { ClientSecret = Setting.Get("ZANAUTH_CLIENT_SECRET") });
        // Use the machine token whose audience is the account page—never the organization's API key.
        var accountToken = (await client.Machine.TokenAsync([], await client.Account.UrlAsync())).Token;

        var account = (await client.Account.GetAsync(accountToken))!.Value;
        Console.WriteLine($"Account {account.GetProperty("username")} in {account.GetProperty("solar_system_name")}");
        await foreach (var credential in client.Account.Credentials.ListAsync(accountToken, new { kind = "client_secret" }))
        {
            Console.WriteLine($"{credential.GetProperty("credential_id")} {credential.GetProperty("name")}");
        }
    }
}
