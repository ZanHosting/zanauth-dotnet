# Sign in with ZanAuth from .NET

To follow this guide, you'll need .NET 10 or later and a ZanAuth organization (you can create one at [zanauth.com](https://zanauth.com)).

## 1. Set up ZanAuth

1. In your organization's settings, set **Token signing algorithm** to **ES384** or RS256, because .NET doesn't support EdDSA. Do this before the first sign-in: a later change takes effect on the date the settings page shows.
2. Create a server application (which comes with a client secret). Register `http://localhost:8765/callback` as its redirect URI and `http://localhost:8765/` as its sign-out redirect URI.
3. Copy the app's client ID, client secret, and audience from the app's page.

## 2. Run the example

Clone this repository, set the environment variables, and run the web example:

```sh
export ZANAUTH_ISSUER=https://your-organization.zanauth.com   # your organization's issuer URL, no trailing slash
export ZANAUTH_CLIENT_ID=…
export ZANAUTH_CLIENT_SECRET=…
export ZANAUTH_AUDIENCE=…                # the app's audience
export ZANAUTH_SESSION_KEY=$(openssl rand -base64 32)
dotnet run --project examples -- web
```

Open http://localhost:8765/ in your browser and sign in. Once signed in, the page displays your signed-in identity.

On your first visit, choose **Create an account**, pick **Email code** (or set a password), and choose **Continue without one** when ZanAuth offers a backup sign-in method. Users of your app are stored separately from your ZanAuth dashboard account. If port 8765 is already in use, update the port in `WebSignIn.cs` and update the redirect URI registered for your app in ZanAuth.

## 3. Add ZanAuth to your own app

Add the package to your project:

```sh
dotnet add package ZanAuth
```

```csharp
using ZanAuth;

var client = new Client(issuer, clientId, new ClientOptions { ClientSecret = clientSecret });

// 1. Redirect the user to ZanAuth.
var start = await client.SignIn.StartAsync(redirectUri);
foreach (var (name, value) in client.Session.Seal(start.Pending, keys).Cookies) SetCookie(name, value);
Redirect(start.Url);

// 2. Handle the callback.
var pending = client.Session.OpenPending(cookies, keys);
var session = await client.SignIn.FinishAsync(callbackUrl, pending);
var sealedCookies = client.Session.Seal(session, keys);
foreach (var (name, value) in sealedCookies.Cookies) SetCookie(name, value);
foreach (var name in sealedCookies.Clear) DeleteCookie(name);
var userId = session.Claims!.Subject;

// 3. On later requests, see who is signed in.
var signedIn = client.Session.Open(cookies, keys); // throws once the session has ended
var signedInUser = signedIn.Subject;
```

`keys` is a `byte[][]` of 32-byte session keys stored alongside your app's other secrets (the example generates one with `openssl rand -base64 32`). Create a single `Client` instance and share it across your application. See [README.md](README.md) for the rest of the API.
