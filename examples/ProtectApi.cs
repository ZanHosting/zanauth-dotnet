// Example: protect an API so it only accepts callers with a valid token or static API key.
using System.Net;
using System.Text;
using ZanAuth;

static class ProtectApi
{
    public static async Task RunAsync()
    {
        // A client secret is only required to accept static API keys, which are introspected with ZanAuth.
        var client = new Client(Setting.Get("ZANAUTH_ISSUER"), Setting.Get("ZANAUTH_CLIENT_ID"),
            new ClientOptions { ClientSecret = Environment.GetEnvironmentVariable("ZANAUTH_CLIENT_SECRET") });
        var audience = Setting.Get("ZANAUTH_AUDIENCE");
        using var listener = new HttpListener();
        listener.Prefixes.Add("http://localhost:8766/");
        listener.Start();
        Console.WriteLine("http://localhost:8766/");
        while (true)
        {
            var context = await listener.GetContextAsync();
            var found = await client.Request.AuthenticateAsync(name => context.Request.Headers[name], audience);
            var (status, text) = found switch
            {
                SignedIn caller => (200, $"Hello {caller.Claims.Subject}"),
                SignedOut refused => (401, refused.Code),
                _ => (401, "missing_credential"),
            };
            context.Response.StatusCode = status;
            context.Response.OutputStream.Write(Encoding.UTF8.GetBytes(text + "\n"));
            context.Response.Close();
        }
    }
}
