# ZanAuth SDK for .NET

This package is the official .NET SDK for [ZanAuth](https://zanauth.com). It helps .NET 10 and newer applications sign users in, protect APIs, obtain machine tokens, and call the ZanAuth management API. It relies only on the .NET standard library and brings in no external packages.

Because ZanAuth implements standard OpenID Connect, you can connect with any OpenID Connect library and don't need to use this SDK. It is an optional, open-source shortcut that handles the parts that are easy to get wrong (such as PKCE, `state`, `nonce`, the `iss` callback check, local token verification, and sealed session cookies) so you don't have to build them yourself.

This is version 2027.1.0.

```sh
dotnet add package ZanAuth
```

- **Sign-in:** Always uses OAuth 2.0 with PKCE, `state`, and `nonce`, and validates the `iss` parameter returned on the callback.
- **Tokens:** Verifies access tokens and ID tokens locally, supports token introspection, and requests machine tokens with a client secret or private key.
- **Sessions:** Stores sessions in sealed cookies using the shared format understood by every ZanAuth SDK, with key rotation support.
- **ZanAuth's API:** Provides the customer-area management API under `client.Api` and program account management under `client.Account`.

Start with [QUICKSTART.md](QUICKSTART.md) to get a working sign-in running in a few minutes. The [examples](examples/) directory covers web sign-in, protecting an API, machine tokens, the management API, a public app, and program accounts. For release notes, see [CHANGELOG.md](CHANGELOG.md).

## Signature algorithms: choose ES384 or RS256

**.NET doesn't support EdDSA.** If a ZanAuth organization signs tokens with EdDSA, .NET applications can't verify those tokens, and every sign-in or token check fails with `unsupported_algorithm`. Change **Token signing algorithm** to ES384, RS256, or ML-DSA-44 in your organization's settings. Choose the algorithm before the first sign-in: a later change takes effect on the date shown on ZanAuth's settings page, and until then .NET applications keep failing.

This SDK signs and verifies ES256, ES384, RS256, and ML-DSA. ML-DSA requires OpenSSL 3.5 or a recent version of Windows.

## Before you start

Create a server application in ZanAuth (which comes with a client secret) and register the two URLs used by the examples:

- Your **redirect URI**: `http://localhost:8765/callback`, where users return after signing in.
- Your **sign-out redirect URI**: `http://localhost:8765/`, where users return after signing out.

ZanAuth requires an exact match for both URLs, including the trailing slash. See [QUICKSTART.md](QUICKSTART.md) for a step-by-step walkthrough. The examples are in the repository, not in the installed package: get it with `git clone https://github.com/zanhosting/zanauth-dotnet`.

The public-app example needs a second app, a public one without a secret, with `http://localhost:8765/callback` as its redirect URI. Its client ID goes in `ZANAUTH_PUBLIC_CLIENT_ID`.

## The client

```csharp
var client = new Client(issuer, clientId, new ClientOptions { ClientSecret = secret });
// or PrivateKey = new PrivateKey(key, "ES384", kid); neither for a public app
```

Create a single client instance and share it across your application. Because `issuer` is matched exactly against each token's `iss` claim, write it exactly as ZanAuth shows it, without a trailing slash. Methods that may perform network I/O end in `Async`.

| Part | Calls |
|---|---|
| `SignIn` | `StartAsync(redirectUri, options)`, `FinishAsync(callbackUrl, pending)` |
| `Session` | `Seal`, `Open`, `OpenPending`, `RefreshAsync`, `SessionClient.GenerateSessionKey()` |
| `SignOut` | `UrlAsync(session, returnTo)` |
| `Tokens` | `VerifyAccessTokenAsync(token, audience)`, `VerifyIdTokenAsync(token, nonce)`, `IntrospectAsync(staticKey)` returns `Active`, `Subject`, `ClientId`, `Scope`, `ExpiresAt` and `Raw` |
| `Request` | `AuthenticateAsync(headerByName, audience, sessionKeys)` returns `SignedIn` or `SignedOut` |
| `Machine` | `TokenAsync(scopes, resource)` |
| `Api` | Customer-area API, such as `client.Api.Galaxies.SolarSystems.Planets.ListAsync(galaxyId, solarSystemId)` |
| `Account` | `UrlAsync()` |

`SignInOptions` has `Scopes` (a list, `openid profile email` by default), `Prompt`, `LoginHint`, `UiLocales`, `Resource`, `InviteKey` (sent as `za_invite_key`) and `ExtraParameters` (more authorization parameters, by name). An extra parameter with a name the SDK sets itself is refused with `invalid_config`.

`Request.AuthenticateAsync` takes a lookup function that maps a header name to its value, such as `name => context.Request.Headers[name]` with `HttpListener`, or `name => request.Headers[name].FirstOrDefault()` in ASP.NET Core.

Discovery metadata and signing keys are cached for up to 10 minutes. If ZanAuth is temporarily unreachable, the SDK keeps using the cached copy for up to 24 hours after it last read it. After that it refuses tokens until it can read ZanAuth's keys again. The default cache lives in memory. If you implement `ICache` to store cached data elsewhere, make sure only your application can write to that store, because anyone who can modify cached keys controls which keys your app trusts.

Anything marked as internal may change at any time.

## ZanAuth-initiated sign-in

If your app registers an `initiate_login_uri`, ZanAuth can initiate sign-in by redirecting the user to that URL with `iss` and `login_hint` query parameters. An invite link also leads there and carries `za_invite_key`. Pass it on, or the invited user can't sign up.

```csharp
var clients = new Dictionary<string, Client> { [firstIssuer] = first, [secondIssuer] = second };
var start = await SignInClient.StartFromInitiateLoginAsync(
    request.Query["iss"], request.Query["login_hint"], clients.GetValueOrDefault, redirectUri,
    new SignInOptions { InviteKey = request.Query["za_invite_key"] });
// Seal start.Pending and redirect to start.Url, just like after client.SignIn.StartAsync.
```

`SignInOptions` is optional. If no client matches the issuer, the method throws a `CallbackException` with `Code` set to `unknown_issuer` without sending any network request. Issuer URLs are compared verbatim, except that a single trailing slash is ignored.

## Errors

Rejected calls throw a `ZanAuthException` with `Code` (consistent across every ZanAuth SDK), along with `Status`, `RequestId`, and `OAuthError` when ZanAuth returned a response. `Request.AuthenticateAsync` returns `SignedOut` instead of throwing.

A refused input (HTTP 422) names each field in the error's message. The message contains the API's own explanation, which can repeat a value you sent, such as a redirect URI. A program reads the fields from `Problem`, under `errors`:

```csharp
try
{
    await client.Api.Galaxies.UpdateAsync(galaxyId, new { display_name = "" });
}
catch (HttpException error) when (error.Status == 422)
{
    Console.WriteLine(error.Problem!.Value.GetProperty("errors").GetProperty("body"));
}
```

## Sessions

`Session.Seal` returns the cookies to set along with any leftover cookie names to delete, and `Session.Open(cookies, keys)` decrypts the cookies back into session data. `keys` is a list of 32-byte keys, each made with `SessionClient.GenerateSessionKey()`. A session has `AccessToken`, `AccessTokenExpiresAt`, `RefreshToken`, `Subject`, `Issuer` and `ExpiresAt` (when the session ends); a pending sign-in has its own `ExpiresAt`. Times are Unix seconds. To make a session from your own store, set the fields by name: `new Session { AccessToken = …, AccessTokenExpiresAt = …, ExpiresAt = … }`. Values larger than 3,800 bytes (for example, in an organization using ML-DSA) are split across `za_session` and `za_session.1`. If a session still exceeds two cookies, sealing fails with `invalid_config`, and you should store the session in your own backend instead.

The sealed cookie format is shared across every ZanAuth SDK. Stored sessions keep the tokens along with the user's subject and issuer rather than the raw ID token; `FinishAsync` and `RefreshAsync` return the ID token's claims on `session.Claims`.

`Session.Open` refuses a session cookie whose time has passed with `Code` `token_expired`. `Session.OpenPending` and `SignIn.FinishAsync` refuse a pending sign-in whose time has passed with `pending_expired`; start the sign-in again.

## The client IP

When your organization or app has the IP address check on, or a static key is limited to address ranges, ZanAuth needs the visitor's address, not your server's. Give it to `SignIn.FinishAsync`, `Session.RefreshAsync`, `Tokens.IntrospectAsync` and `Request.AuthenticateAsync` as `clientIp`, in an overload. Pass the address your server saw the request come from. If your app is behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set. Pass it when you finish the sign-in and at every refresh: an app that passes it only at the refresh can still sign out a user who has both IPv4 and IPv6. ZanAuth uses it only when your app has a client secret. Without the check, leave it out. A value that is not an IP address is refused with `invalid_config`. The examples pass the address their server sees.

## Signing out without a confirmation prompt

Web apps sign users out immediately because the browser's `Referer` header identifies the calling app. If your pages omit `Referer` (for example, with `Referrer-Policy: no-referrer`), or if your app runs on mobile or desktop with no `Referer` at all, ZanAuth asks the user to confirm before signing them out unless the request includes `id_token_hint`. For public apps (clients with no client credential), the session keeps the latest ID token and `SignOut.UrlAsync(session, returnTo)` passes it as `id_token_hint` automatically. Store the returned session as-is (for example, in your own session store) and sign-out skips the confirmation prompt. `Session.Seal` never writes the ID token into the cookie, so cookie-backed sessions keep their existing behavior and size. Apps with a client credential do not retain the ID token, and a token from another issuer is never sent.

## Running tests

Run the offline test suite with:

```sh
dotnet run --project tests/Offline   # runs against an in-memory mock issuer; no network required
```

## License and security

This SDK is licensed under the Apache License 2.0; see [LICENSE](LICENSE) for the full text. To report a security vulnerability, follow the instructions in [SECURITY.md](SECURITY.md). To submit changes, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Protecting APIs and machine-to-machine tokens

Set `ZANAUTH_AUDIENCE` to your API's audience value, which is shown on that app's page in ZanAuth. To call the API as a machine, create a **service** and assign it a role in that API. [The Machines guide](https://zanauth.com/docs/guides/machines) explains how to configure both. Note that an access token carrying roles has an empty `scope`.

To see an API accept a machine's token, start the `protect-api` example and run the machine token example with `EXAMPLE_API_URL=http://localhost:8766/`; it sends the token there and prints the answer.

The machine-token example signs with a key instead of the secret when `ZANAUTH_KEY_FILE` names one: an unencrypted PEM private key (the example signs with ES384, as .NET has no EdDSA). This makes the key and prints the public half, which you add to the machine in ZanAuth (adding a secret or a key to a machine takes the Credentials manager role):

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out machine-key.pem && openssl pkey -in machine-key.pem -pubout
```

## Management API (`client.Api`)

The `client.Api` namespace exposes ZanAuth's customer-area management API and is generated from ZanAuth's OpenAPI document. Each method mirrors its HTTP route: fixed path segments become property names, and path IDs become method arguments. For searchable collections, `ListAsync` iterates through all pages automatically.

Requests go to `https://zanauth.com` by default, and you can override that URL with `ApiUrl`. Unless you pass a key, the client authenticates with its own machine token, which works only when the client's issuer is ZanAuth's own organization. For any other client, pass `ApiToken` using **a static key from your own ZanAuth account**, not an app's client secret.

```csharp
var client = new Client("https://auth.zanauth.com", "manage", new ClientOptions
{
    ApiToken = _ => Task.FromResult(Environment.GetEnvironmentVariable("ZANAUTH_KEY")!),
});
await foreach (var app in client.Api.Galaxies.SolarSystems.Planets.ListAsync(galaxyId, solarSystemId))
    Console.WriteLine($"{app.GetProperty("planet_id")} {app.GetProperty("display_name")}");
```

To run the example, create a static key under **Advanced** on your ZanAuth account page (it is shown only once), copy your organization's two IDs from its dashboard URL (`/galaxies/GALAXY_ID/solar_systems/SOLAR_SYSTEM_ID/…`), and run `dotnet run --project examples -- manage` with `ZANAUTH_KEY`, `ZANAUTH_GALAXY_ID`, and `ZANAUTH_SOLAR_SYSTEM_ID` set (plus `ZANAUTH_API_URL` if you aren't targeting `zanauth.com`). The program lists your apps and reads the first one.

## Account API (`client.Account`)

With `client.Account`, a service can manage its own account just as a user does on the account page. Every call requires an account token obtained for the service's own account (don't use an organization API key or a user's sign-in token). Request one from the token endpoint using the service's own credentials, passing the account page URL as the resource:

```csharp
var accountToken = (await client.Machine.TokenAsync([], await client.Account.UrlAsync())).Token;
```

| Call | Description |
|---|---|
| `GetAsync(token)` | Read the program's account details. |
| `Credentials.CreateAsync(token, body)` | Create a new credential. |
| `Credentials.ListAsync(token, body)` | Search credentials, one kind at a time. |
| `Credentials.DeleteAsync(token, id)` | Revoke a credential. |
| `RoleInvites.AcceptAsync(token, id)` | Accept a pending role invite. |
| `RoleInvites.DeclineAsync(token, id)` | Decline a pending role invite. |
| `DeleteSatelliteAsync(token, id)` | Revoke an authorized app and end all of its active sessions. |
| `EndSignInAsync(token, id)` | Sign the account out of one browser and the apps signed in through it. |

`client.Account.UserinfoAsync(accessToken)` returns the claims for the user associated with an app's access token. See `examples/Account.cs` for a full example.
