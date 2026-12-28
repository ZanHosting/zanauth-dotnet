// Example: public CLI app that signs a user in with PKCE and no client secret.
using System.Net;
using System.Text;
using ZanAuth;

static class PublicPkce
{
    public static async Task RunAsync()
    {
        var client = new Client(Setting.Get("ZANAUTH_ISSUER"), Setting.Get("ZANAUTH_PUBLIC_CLIENT_ID"));
        using var listener = new HttpListener();
        listener.Prefixes.Add("http://localhost:8765/");
        listener.Start();
        var start = await client.SignIn.StartAsync("http://localhost:8765/callback");
        Console.WriteLine("Open this address and sign in:\n" + start.Url);
        var context = await listener.GetContextAsync();
        var session = await client.SignIn.FinishAsync("http://localhost:8765" + context.Request.RawUrl, start.Pending);
        context.Response.OutputStream.Write(Encoding.UTF8.GetBytes("Signed in. You can close this page.\n"));
        context.Response.Close();
        Console.WriteLine($"Signed in as {session.Claims?.Subject}");
    }
}
