// Example: web app that signs users in using the standard HttpListener.
using System.Net;
using System.Text;
using ZanAuth;

static class WebSignIn
{
    const string App = "http://localhost:8765";

    public static async Task RunAsync()
    {
        var client = new Client(Setting.Get("ZANAUTH_ISSUER"), Setting.Get("ZANAUTH_CLIENT_ID"),
            new ClientOptions { ClientSecret = Setting.Get("ZANAUTH_CLIENT_SECRET") });
        var keys = Setting.SessionKeys();
        using var listener = new HttpListener();
        listener.Prefixes.Add(App + "/");
        listener.Start();
        Console.WriteLine(App);
        while (true)
        {
            var context = await listener.GetContextAsync();
            await HandleAsync(client, keys, context);
        }
    }

    static async Task HandleAsync(Client client, byte[][] keys, HttpListenerContext context)
    {
        var cookies = RequestClient.Cookies(context.Request.Headers["Cookie"]);
        var response = context.Response;
        try
        {
            switch (context.Request.Url!.AbsolutePath)
            {
                case "/login":
                    var start = await client.SignIn.StartAsync(App + "/callback");
                    Keep(response, client.Session.Seal(start.Pending, keys), start.Pending.ExpiresAt);
                    response.Redirect(start.Url);
                    break;
                case "/callback":
                    var pending = client.Session.OpenPending(cookies, keys);
                    var session = await client.SignIn.FinishAsync(App + context.Request.RawUrl, pending, ClientIp(context.Request));
                    Forget(response, SessionClient.PendingCookie);
                    Keep(response, client.Session.Seal(session, keys), session.ExpiresAt);
                    response.Redirect(App + "/");
                    break;
                case "/logout":
                    // Only this app's own form signs out: another site's link is a GET, and its POST brings no SameSite=Lax cookie.
                    if (context.Request.HttpMethod != "POST" || !cookies.ContainsKey(SessionClient.SessionCookie))
                    {
                        response.Redirect(App + "/");
                        break;
                    }
                    Forget(response, SessionClient.SessionCookie);
                    response.Redirect(await client.SignOut.UrlAsync(returnTo: App + "/"));
                    break;
                default:
                    if (!cookies.ContainsKey(SessionClient.SessionCookie))
                    {
                        Page(response, 200, "<a href=\"/login\">Sign in</a>");
                        break;
                    }
                    // A cookie this app cannot read, or a session that has ended, is removed, so the next visit starts over.
                    Session current;
                    try
                    {
                        current = client.Session.Open(cookies, keys);
                    }
                    catch (ZanAuthException)
                    {
                        Forget(response, SessionClient.SessionCookie);
                        throw;
                    }
                    if (current.AccessTokenExpiresAt <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 30 && current.RefreshToken is not null)
                    {
                        try
                        {
                            current = await client.Session.RefreshAsync(current, ClientIp(context.Request));
                        }
                        catch (ZanAuthException error)
                        {
                            // Only invalid_grant ends the session. After anything else, such as an outage, it stays and the next request tries again.
                            if (error.OAuthError != "invalid_grant")
                            {
                                Console.Error.WriteLine($"Refresh failed: {error.Code} {error.OAuthError}: {error.Message}");
                                Page(response, 503, "We couldn't refresh your session right now. Reload the page to try again.");
                                break;
                            }
                            Forget(response, SessionClient.SessionCookie);
                            throw;
                        }
                        Keep(response, client.Session.Seal(current, keys), current.ExpiresAt);
                    }
                    var claims = await client.Tokens.VerifyAccessTokenAsync(current.AccessToken, Setting.Get("ZANAUTH_AUDIENCE"));
                    Page(response, 200, $"Signed in as {WebUtility.HtmlEncode(claims.Subject)}. "
                        + $"<a href=\"{WebUtility.HtmlEncode(await client.Account.UrlAsync())}\">Account</a> <form method=\"post\" action=\"/logout\"><button>Sign out</button></form>");
                    break;
            }
        }
        catch (ZanAuthException error)
        {
            Page(response, 400, WebUtility.HtmlEncode($"{error.Code}: {error.Message}") + " <a href=\"/login\">Sign in again</a>");
        }
        response.Close();
    }

    // The user's IP address, as this server saw the request come from. Behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set.
    static string ClientIp(HttpListenerRequest request)
    {
        // A link-local IPv6 address is written with its network interface after a %, which is no part of the address.
        return request.RemoteEndPoint.Address.ToString().Split('%')[0];
    }

    static void Cookie(HttpListenerResponse response, string name, string value, long seconds)
    {
        // Mark cookies Secure everywhere except plain http://localhost, where Safari drops Secure cookies.
        var secure = App.StartsWith("http://localhost") ? "" : "; Secure";
        response.Headers.Add("Set-Cookie", $"{name}={value}; Path=/; HttpOnly; SameSite=Lax{secure}; Max-Age={seconds}");
    }

    // A sealed session can span two cookies; any leftover cookie is cleared.
    static void Keep(HttpListenerResponse response, SealedCookies sealedCookies, long ends)
    {
        var seconds = ends - DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var (name, value) in sealedCookies.Cookies)
        {
            Cookie(response, name, value, seconds);
        }
        foreach (var name in sealedCookies.Clear)
        {
            Cookie(response, name, "", 0);
        }
    }

    static void Forget(HttpListenerResponse response, string cookieName)
    {
        foreach (var name in SessionClient.CookieNames(cookieName))
        {
            Cookie(response, name, "", 0);
        }
    }

    static void Page(HttpListenerResponse response, int status, string html)
    {
        var body = Encoding.UTF8.GetBytes(html);
        response.StatusCode = status;
        response.ContentType = "text/html; charset=utf-8";
        response.OutputStream.Write(body);
    }
}
