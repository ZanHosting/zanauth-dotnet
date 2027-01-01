// Offline checks that run without a live ZanAuth server: `dotnet run --project tests/Offline`.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ZanAuth;

#pragma warning disable SYSLIB5006

var failures = 0;
var passed = 0;

void Check(string name, bool ok, string note = "")
{
    if (ok)
    {
        passed++;
        return;
    }
    failures++;
    Console.WriteLine($"FAIL {name} {note}");
}

async Task Refused(string name, string code, Func<Task> call)
{
    try
    {
        await call();
        Check(name, false, "accepted");
    }
    catch (ZanAuthException error)
    {
        Check(name, error.Code == code, $"{error.Code}: {error.Message}");
    }
}

(FakeIssuer Fake, Client Client) Setup(Func<ClientOptions, ClientOptions>? with = null, string clientId = "app-1")
{
    var fake = new FakeIssuer();
    var options = new ClientOptions { ClientSecret = "s3cret", Handler = fake, Clock = () => fake.Now, ApiUrl = FakeIssuer.Url };
    return (fake, new Client(FakeIssuer.Url, clientId, with?.Invoke(options) ?? options));
}

// ML-DSA requires OpenSSL 3.5 (or a recent Windows). On older runtimes, skip those checks and
// verify the SDK's unsupported-algorithm error instead.
var hasMlDsa = MLDsa.IsSupported;
if (!hasMlDsa)
{
    Console.WriteLine("skipped: the ML-DSA checks (this runtime's OpenSSL is older than 3.5)");
}

// Every algorithm .NET can verify, and its refusals.
foreach (var alg in new[] { "ES256", "ES384", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" })
{
    var (fake, client) = Setup();
    var sign = fake.AddKey(alg, "k1");
    var token = fake.Jwt(sign, alg, "k1");
    if (alg.StartsWith("ML-DSA") && !hasMlDsa)
    {
        await Refused($"{alg} refused here", "unsupported_algorithm", () => client.Tokens.VerifyAccessTokenAsync(token, "api"));
        continue;
    }
    Check($"{alg} verifies", (await client.Tokens.VerifyAccessTokenAsync(token, "api")).Subject == "u1");
    var cut = token.LastIndexOf('.') + 1;
    var broken = System.Buffers.Text.Base64Url.DecodeFromChars(token.AsSpan(cut));
    broken[5] ^= 1;
    await Refused($"{alg} bad signature", "invalid_signature",
        () => client.Tokens.VerifyAccessTokenAsync(token[..cut] + FakeIssuer.B64(broken), "api"));
    await Refused($"{alg} short signature", "invalid_signature",
        () => client.Tokens.VerifyAccessTokenAsync(token[..cut] + FakeIssuer.B64(broken.AsSpan(1)), "api"));
}

{
    var (fake, client) = Setup();
    var sign = fake.AddKey("ES384", "k1");
    var eddsa = fake.AddKey("EdDSA", "ed");
    string Token(string? typ = "at+jwt", params (string, object?)[] claims) =>
        fake.Jwt(sign, "ES384", "k1", typ, claims.ToDictionary(one => one.Item1, one => one.Item2));
    Task Verify(string token) => client.Tokens.VerifyAccessTokenAsync(token, "api");

    try
    {
        await Verify(fake.Jwt(eddsa, "EdDSA", "ed"));
        Check("EdDSA refused", false, "accepted");
    }
    catch (UnsupportedAlgorithmException error)
    {
        Check("EdDSA refused, naming the setting", error.Code == "unsupported_algorithm" && error.Message.Contains("token_signing_algo")
            && error.Message.Contains("ES384") && error.Message.Contains("EdDSA"), error.Message);
    }
    await Refused("ID token as access token", "invalid_token_type", () => Verify(Token("JWT")));
    await Refused("no typ", "invalid_token_type", () => Verify(Token(null)));
    await Refused("wrong iss", "invalid_issuer", () => Verify(Token(claims: ("iss", "https://other.test"))));
    await Refused("wrong aud", "invalid_audience", () => Verify(Token(claims: ("aud", "urn:other"))));
    await Verify(Token(claims: ("aud", new[] { "x", "api" })));
    await Refused("ended", "token_expired", () => Verify(Token(claims: ("exp", fake.Now))));
    await Refused("no exp", "invalid_token", () => Verify(Token(claims: ("exp", null))));
    await Refused("fractional exp", "invalid_token", () => Verify(Token(claims: ("exp", fake.Now + 1.5))));
    await Refused("no iat", "invalid_token", () => Verify(Token(claims: ("iat", null))));
    await Verify(Token(claims: ("iat", fake.Now + 30)));
    await Refused("iat ahead", "token_not_yet_valid", () => Verify(Token(claims: ("iat", fake.Now + 31))));
    await Refused("nbf ahead", "token_not_yet_valid", () => Verify(Token(claims: ("nbf", fake.Now + 31))));
    await Refused("nbf text", "invalid_token", () => Verify(Token(claims: ("nbf", "now"))));
    await Refused("no sub", "invalid_token", () => Verify(Token(claims: ("sub", null))));
    await Refused("empty sub", "invalid_token", () => Verify(Token(claims: ("sub", ""))));
    await Refused("alg none", "algorithm_not_allowed", () => Verify(fake.Jwt(_ => [1], "none", "k1")));
    await Refused("alg not listed", "algorithm_not_allowed", () => Verify(fake.Jwt(sign, "HS256", "k1")));
    await Refused("crit", "invalid_token", () => Verify(fake.Jwt(sign, "ES384", "k1", head: new() { ["crit"] = new[] { "x-unknown" } })));
    await Refused("empty crit", "invalid_token", () => Verify(fake.Jwt(sign, "ES384", "k1", head: new() { ["crit"] = Array.Empty<string>() })));
    await Refused("alg against the key's", "invalid_key", () => Verify(fake.Jwt(sign, "RS256", "k1")));
    await Refused("two parts", "token_malformed", () => Verify("a.b"));
    await Refused("not base64url", "token_malformed", () => Verify("!!.??.##"));
    var doubled = FakeIssuer.B64(Encoding.UTF8.GetBytes("{\"alg\":\"ES384\",\"alg\":\"none\",\"kid\":\"k1\"}"));
    await Refused("repeated header member", "token_malformed", () => Verify(doubled + Token()[Token().IndexOf('.')..]));
    await Refused("empty audience", "invalid_config", () => client.Tokens.VerifyAccessTokenAsync(Token(), ""));

    // Only one JWKS fetch so far; an unknown kid triggers a refetch, at most once per minute.
    fake.Now += 61;
    var before = fake.Count("/jwks");
    await Refused("unknown kid", "unknown_key_id", () => Verify(fake.Jwt(sign, "ES384", "k9")));
    await Refused("unknown kid again", "unknown_key_id", () => Verify(fake.Jwt(sign, "ES384", "k9")));
    Check("unknown kid reads once a minute", fake.Count("/jwks") == before + 1, $"{fake.Count("/jwks") - before}");
}

{
    var (fake, client) = Setup();
    var sign = fake.AddKey("ES256", "k1");
    Task Verify() => client.Tokens.VerifyAccessTokenAsync(fake.Jwt(sign, "ES256", "k1"), "api");
    await Verify();
    await Verify();
    Check("discovery and keys cached", fake.Asked.Count == 2, $"{fake.Asked.Count}");
    fake.Down = true;
    fake.Now += 601;
    await Verify();
    Check("a failed read keeps the copy", fake.Asked.Count == 4, $"{fake.Asked.Count}");
    await Verify();
    Check("and waits a minute", fake.Asked.Count == 4);
    fake.Down = false;
    fake.Now += 61;
    fake.Keys.Clear();
    await Refused("a removed key stops being trusted", "unknown_key_id", Verify);

    // The kept keys' end: 24 hours after the last good read, refused until the next good one.
    var (gone, old) = Setup();
    var oldSign = gone.AddKey("ES256", "k1");
    Task Kept() => old.Tokens.VerifyAccessTokenAsync(gone.Jwt(oldSign, "ES256", "k1"), "api");
    await Kept();
    gone.Down = true;
    gone.Now += 86399;
    await Kept();
    gone.Now += 1;
    var refusedOld = "";
    try { await Kept(); }
    catch (ZanAuthException error) { refusedOld = error.Code; }
    Check("a day after the last good read", refusedOld.Length > 0, refusedOld);
    gone.Down = false;
    gone.Now += 61;
    await Kept();

    // Printing leaves the secret, state, nonce and the login hint out.
    var options = new ClientOptions { ClientSecret = "secret-not-to-be-seen" };
    Check("printed options hold no secret", !options.ToString().Contains("not-to-be-seen"), options.ToString());
    var started = await old.SignIn.StartAsync("https://app.example/callback", new SignInOptions { LoginHint = "hint-not-to-be-seen" });
    Check("a printed sign-in start", !$"{started}".Contains("not-to-be-seen") && !$"{started}".Contains(started.Pending.State)
        && !$"{started}".Contains(started.Pending.Nonce), $"{started}");
    var overHttp = "";
    try { _ = new Client(FakeIssuer.Url, "app", options with { ApiUrl = "http://example.com" }); }
    catch (ZanAuthException error) { overHttp = error.Code; }
    Check("api over plain http elsewhere", overHttp == "invalid_config", overHttp);

    var (down, unreached) = Setup();
    down.Down = true;
    await Refused("unreachable", "network_error", () => unreached.Account.UrlAsync());
    await Refused("unreachable, asked once", "network_error", () => unreached.Account.UrlAsync());
    Check("one try", down.Asked.Count == 1);

    var (other, lied) = Setup();
    other.Document["issuer"] = "https://other.test";
    await Refused("another issuer's document", "discovery_failed", () => lied.Account.UrlAsync());
    var (plain, weak) = Setup();
    plain.Document["token_endpoint"] = "http://auth.example.test/token";
    await Refused("plain-http endpoint", "discovery_failed", () => weak.Account.UrlAsync());
}

await Refused("http issuer", "invalid_config", () => Task.FromResult(new Client("http://auth.example.test", "a")));
await Refused("trailing slash", "invalid_config", () => Task.FromResult(new Client(FakeIssuer.Url + "/", "a")));
await Refused("no client id", "invalid_config", () => Task.FromResult(new Client(FakeIssuer.Url, "")));

// Third-party initiated login.
{
    var (fake, client) = Setup();
    var clients = new Dictionary<string, Client> { [FakeIssuer.Url] = client };
    Func<string, Client?> mapped = clients.GetValueOrDefault;
    Func<string, Client?> sloppy = _ => client; // even a lookup that answers anything
    const string Redirect = "https://app.example/cb";
    foreach (var iss in new[] { null, "", "/", FakeIssuer.Url + "//", FakeIssuer.Url + "/x", FakeIssuer.Url.ToUpperInvariant(),
        FakeIssuer.Url[..^1], FakeIssuer.Url + ".evil.test", "__proto__" })
    {
        foreach (var lookup in new[] { mapped, sloppy })
        {
            await Refused($"initiate login from {iss}", "unknown_issuer",
                () => SignInClient.StartFromInitiateLoginAsync(iss, "a", lookup, Redirect));
        }
    }
    Check("an unknown issuer is not asked anything", fake.Asked.Count == 0);
    var options = new SignInOptions { Scopes = ["openid"] };
    foreach (var iss in new[] { FakeIssuer.Url, FakeIssuer.Url + "/" })
    {
        var begun = await SignInClient.StartFromInitiateLoginAsync(iss, "a@b.test", mapped, Redirect, options);
        Check($"initiate login from {iss}", begun.Url.Contains("login_hint=a%40b.test") && begun.Url.Contains("scope=openid&")
            && begun.Url.Contains("state=" + begun.Pending.State) && begun.Url.Contains("nonce=" + begun.Pending.Nonce)
            && begun.Url.Contains("code_challenge_method=S256"), begun.Url);
    }
    var invited = new SignInOptions { InviteKey = "inv-1", ExtraParameters = new Dictionary<string, string> { ["za_invite_key"] = "extra" } };
    foreach (var hint in new[] { "a@b.test", null })
    {
        var sent = await SignInClient.StartFromInitiateLoginAsync(FakeIssuer.Url, hint, mapped, Redirect, invited);
        Check($"initiate login passes the invite on, hint {hint is not null}, before an extra one",
            sent.Url.Contains("za_invite_key=inv-1") && !sent.Url.Contains("za_invite_key=extra"), sent.Url);
    }
    var empty = await SignInClient.StartFromInitiateLoginAsync(FakeIssuer.Url, null, mapped, Redirect, invited with { InviteKey = "" });
    Check("an empty invite key leaves an extra one", empty.Url.Contains("za_invite_key=extra"));
    foreach (var none in new[] { null, "" })
    {
        var without = await SignInClient.StartFromInitiateLoginAsync(FakeIssuer.Url, null, mapped, Redirect, new SignInOptions { InviteKey = none });
        Check("no invite key, none sent", !without.Url.Contains("za_invite_key"));
    }
    var slashed = new Dictionary<string, Client> { [FakeIssuer.Url + "/"] = client };
    var plain = await SignInClient.StartFromInitiateLoginAsync(FakeIssuer.Url, null, slashed.GetValueOrDefault, Redirect, options);
    Check("a map keyed with the slash, and no hint", !plain.Url.Contains("login_hint") && options.LoginHint is null);
}

// Sign-in flow, sealed cookies, and refresh.
{
    var (fake, client) = Setup();
    var sign = fake.AddKey("ES384", "k1");
    var key = SessionClient.GenerateSessionKey();
    var keys = new[] { key };
    var start = await client.SignIn.StartAsync("https://app.example/cb",
        new SignInOptions { Scopes = ["openid", "email"], ExtraParameters = new Dictionary<string, string> { ["x"] = "1" } });
    var pending = start.Pending;
    var plain = await client.SignIn.StartAsync("https://app.example/cb");
    Check("the default scopes", plain.Url.Contains("scope=openid%20profile%20email&"));
    var forApi = await client.SignIn.StartAsync("https://app.example/cb", new SignInOptions { Resource = "urn:api" });
    Check("an API is asked for as its resource", forApi.Url.Contains("resource=urn%3Aapi") && !forApi.Url.Contains("audience="));
    Check("authorize address", start.Url.StartsWith(FakeIssuer.Url + "/authorize?") && start.Url.Contains("code_challenge_method=S256")
        && start.Url.Contains("state=" + pending.State) && start.Url.Contains("x=1")
        && start.Url.Contains("scope=openid%20email") && !start.Url.Contains(pending.CodeVerifier));
    foreach (var name in new[] { "response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "prompt", "login_hint", "ui_locales", "resource" })
    {
        var own = new SignInOptions { ExtraParameters = new Dictionary<string, string> { [name] = "mine" } };
        var paths = new Dictionary<string, Func<Task<SignInStart>>>
        {
            ["start"] = () => client.SignIn.StartAsync("https://app.example/cb", own),
            ["initiate login"] = () => SignInClient.StartFromInitiateLoginAsync(
                FakeIssuer.Url, null, _ => client, "https://app.example/cb", own),
        };
        foreach (var (path, call) in paths)
        {
            string? refusal = null;
            try { await call(); }
            catch (ConfigException error) when (error.Code == "invalid_config") { refusal = error.Message; }
            Check($"{path} refuses an extra {name}", refusal?.Contains($"'{name}'") == true, refusal ?? "accepted");
        }
    }
    Check("pending round trip", client.Session.OpenPending(client.Session.Seal(pending, keys).Cookies, keys) == pending);

    string Id(string? nonce, string subject = "being", string? typ = "JWT") => fake.Jwt(sign, "ES384", "k1", typ,
        new() { ["aud"] = "app-1", ["sub"] = subject, ["nonce"] = nonce });
    Dictionary<string, object?> answer = new()
    {
        ["access_token"] = fake.Jwt(sign, "ES384", "k1"), ["expires_in"] = 300, ["refresh_token"] = "r1",
        ["id_token"] = Id(pending.Nonce), ["scope"] = "openid", ["za_session_exp"] = fake.Now + 3600,
    };
    fake.Token = new(answer);
    var good = $"code=c1&state={pending.State}&iss={Uri.EscapeDataString(FakeIssuer.Url)}";
    Task<Session> Finish(string query) => client.SignIn.FinishAsync("https://app.example/cb?" + query, pending);
    await Refused("wrong state", "invalid_state", () => Finish("code=c1&state=nope"));
    await Refused("no iss", "invalid_issuer", () => Finish($"code=c1&state={pending.State}"));
    await Refused("ZanAuth's error", "invalid_callback", () => Finish(good.Replace("code=c1", "error=access_denied")));
    await Refused("no code", "invalid_callback", () => Finish(good.Replace("code=c1", "x=1")));
    foreach (var (name, claim, value) in new (string, string, object?)[] { ("no sub", "sub", null), ("empty sub", "sub", ""), ("no iat", "iat", null) })
    {
        var claims = new Dictionary<string, object?> { ["aud"] = "app-1", ["sub"] = "being", ["nonce"] = "n", [claim] = value };
        await Refused($"ID token: {name}", "invalid_token",
            () => client.Tokens.VerifyIdTokenAsync(fake.Jwt(sign, "ES384", "k1", "JWT", claims), "n"));
    }
    var session = await Finish(good);
    Check("session", session is { RefreshToken: "r1", Subject: "being", Issuer: FakeIssuer.Url } && session.ExpiresAt == fake.Now + 3600
        && session.AccessTokenExpiresAt == fake.Now + 300 && session.Claims?.Subject == "being");
    var address = "https://app.example/cb?" + good;
    await client.SignIn.FinishAsync(address, pending, "203.0.113.7");
    var exchanged = fake.Asked.Last(one => one.Path == "/token").Body;
    Check("finish sends the client IP", exchanged.Contains("za_client_ip=203.0.113.7") && exchanged.Contains("grant_type=authorization_code"));
    await client.SignIn.FinishAsync(address, pending, default);
    Check("finish without a client IP, no field", !fake.Asked.Last(one => one.Path == "/token").Body.Contains("za_client_ip"));
    var exchanges = fake.Count("/token");
    await Refused("finish, bad client IP", "invalid_config", () => client.SignIn.FinishAsync(address, pending, "example.com"));
    Check("a bad client IP at finish sends nothing", fake.Count("/token") == exchanges);
    var asked = fake.Asked.Last(one => one.Path == "/token");
    Check("code grant", asked.Body.Contains("grant_type=authorization_code") && asked.Body.Contains("code_verifier=" + pending.CodeVerifier)
        && asked.Headers["Authorization"] == "Basic " + Convert.ToBase64String("app-1:s3cret"u8));
    fake.Token = new(answer) { ["id_token"] = Id("other") };
    await Refused("wrong nonce", "invalid_nonce", () => Finish(good));
    fake.Token = new(answer) { ["id_token"] = Id(pending.Nonce, typ: "at+jwt") };
    await Refused("access token as ID token", "invalid_token_type", () => Finish(good));
    fake.Token = new(answer) { ["id_token"] = null };
    await Refused("openid without an ID token", "invalid_token", () => Finish(good));
    fake.Token = new(answer) { ["za_session_exp"] = null };
    await Refused("sign-in without za_session_exp", "invalid_token", () => Finish(good));
    fake.Token = new(answer) { ["access_token"] = null };
    await Refused("no access token", "invalid_token", () => Finish(good));

    fake.Token = new(answer) { ["refresh_token"] = "r2", ["id_token"] = Id(null), ["za_session_exp"] = null };
    var again = await client.Session.RefreshAsync(session);
    Check("refresh keeps the end", again.RefreshToken == "r2" && again.ExpiresAt == session.ExpiresAt && again.Subject == "being");
    fake.Token = new(answer) { ["refresh_token"] = null, ["id_token"] = null, ["za_session_exp"] = fake.Now + 9000 };
    var quiet = await client.Session.RefreshAsync(again);
    Check("refresh without an ID token", quiet.RefreshToken == "r2" && quiet.ExpiresAt == fake.Now + 9000 && quiet.Subject == "being" && quiet.Claims is null);
    fake.Token = new(answer) { ["id_token"] = Id(null, "someone else") };
    await Refused("refresh of another person", "subject_mismatch", () => client.Session.RefreshAsync(session));
    fake.Token = new(answer) { ["id_token"] = Id(null) };
    await Refused("refresh with no subject to compare", "subject_mismatch",
        () => client.Session.RefreshAsync(session with { Subject = null }));
    await Refused("no refresh token", "invalid_session", () => client.Session.RefreshAsync(session with { RefreshToken = null }));
    fake.Routes["/token"] = () => FakeIssuer.Answer(400, "{\"error\":\"invalid_grant\"}");
    try
    {
        await client.Session.RefreshAsync(session);
    }
    catch (HttpException error)
    {
        Check("OAuth error", error is { Code: "oauth_error", OAuthError: "invalid_grant", Status: 400, RequestId: "req-1" });
    }

    var signOut = await client.SignOut.UrlAsync(session, "https://app.example/");
    Check("sign-out address", signOut.Contains("client_id=app-1") && signOut.Contains("post_logout_redirect_uri=https%3A%2F%2Fapp.example%2F")
        && !signOut.Contains("id_token_hint"));
    Check("a confidential app keeps no ID token", session.IdToken is null);

    // A public app keeps the ID token for sign-out, replaces it at refresh, and never seals it.
    var (publicFake, publicApp) = Setup(options => options with { ClientSecret = null });
    var publicSign = publicFake.AddKey("ES384", "k1");
    var publicStart = await publicApp.SignIn.StartAsync("https://app.example/cb");
    string PublicId(string? nonce, string? jti = null) => publicFake.Jwt(publicSign, "ES384", "k1", "JWT",
        new() { ["aud"] = "app-1", ["sub"] = "being", ["nonce"] = nonce, ["jti"] = jti });
    var publicIdToken = PublicId(publicStart.Pending.Nonce);
    publicFake.Token = new(answer) { ["id_token"] = publicIdToken, ["access_token"] = publicFake.Jwt(publicSign, "ES384", "k1") };
    var publicSession = await publicApp.SignIn.FinishAsync("https://app.example/cb?"
        + $"code=c1&state={publicStart.Pending.State}&iss={Uri.EscapeDataString(FakeIssuer.Url)}", publicStart.Pending);
    Check("a public app keeps the ID token", publicSession.IdToken == publicIdToken);
    var hinted = await publicApp.SignOut.UrlAsync(publicSession, "https://app.example/");
    Check("sign-out sends it as id_token_hint", hinted.Contains("id_token_hint=" + Uri.EscapeDataString(publicIdToken))
        && hinted.Contains("client_id=app-1") && hinted.Contains("post_logout_redirect_uri=https%3A%2F%2Fapp.example%2F"));
    var newerIdToken = PublicId(null, "newer");
    publicFake.Token = new(answer) { ["id_token"] = newerIdToken, ["za_session_exp"] = null };
    Check("a refresh replaces it", (await publicApp.Session.RefreshAsync(publicSession)).IdToken == newerIdToken);
    publicFake.Token = new(answer) { ["id_token"] = null, ["refresh_token"] = null, ["za_session_exp"] = null };
    Check("a refresh without one keeps it", (await publicApp.Session.RefreshAsync(publicSession)).IdToken == publicIdToken);
    var sealedPublic = publicApp.Session.Seal(publicSession, keys);
    var reopened = publicApp.Session.Open(sealedPublic.Cookies, keys);
    Check("the seal leaves it out", reopened.IdToken is null && reopened.RefreshToken == "r1");
    Check("and the sign-out then sends none", !(await publicApp.SignOut.UrlAsync(reopened)).Contains("id_token_hint"));
    Check("another issuer's token is not sent", !(await publicApp.SignOut.UrlAsync(publicSession with { Issuer = "https://auth.other.test" })).Contains("id_token_hint"));

    var shown = $"{session} {pending} {client.Session.Seal(session, keys)}";
    Check("nothing secret is printed", !shown.Contains(session.AccessToken) && !shown.Contains("r1") && !shown.Contains(pending.CodeVerifier));

    var set = client.Session.Seal(session, keys);
    var sealedValue = set.Cookies["za_session"];
    var opened = client.Session.Open(set.Cookies, keys);
    Check("seal and open", opened == session with { Claims = null });
    Check("one cookie, the other cleared", set.Cookies.Count == 1 && set.Clear.SequenceEqual(["za_session.1"]));
    Check("rotated key", client.Session.Open(sealedValue, [SessionClient.GenerateSessionKey(), key]) == opened);
    Task Open(Func<object> call) { call(); return Task.CompletedTask; }
    await Refused("wrong key", "invalid_session", () => Open(() => client.Session.Open(sealedValue, [SessionClient.GenerateSessionKey()])));
    await Refused("another cookie name", "invalid_session", () => Open(() => client.Session.Open(sealedValue, keys, "za_pending")));
    await Refused("not base64url", "invalid_session", () => Open(() => client.Session.Open("***", keys)));
    await Refused("bits no byte takes", "invalid_session", () => Open(() => client.Session.Open("def", keys)));
    await Refused("no cookie", "invalid_session", () => Open(() => client.Session.Open(new Dictionary<string, string>(), keys)));
    await Refused("short key", "invalid_config", () => Open(() => client.Session.Open(sealedValue, [new byte[5]])));
    await Refused("no keys", "invalid_config", () => Open(() => client.Session.Seal(session, [])));
    await Refused("ended pending cookie", "pending_expired",
        () => Open(() => client.Session.OpenPending(client.Session.Seal(pending with { ExpiresAt = fake.Now }, keys).Cookies, keys)));
    await Refused("ended cookie", "token_expired",
        () => Open(() => client.Session.Open(client.Session.Seal(session with { ExpiresAt = fake.Now }, keys).Cookies, keys)));

    var large = session with { AccessToken = fake.Jwt(sign, "ES384", "k1", claims: new() { ["pad"] = new string('p', 3000) }), Claims = null };
    var two = client.Session.Seal(large, keys);
    Check("two cookies", two.Cookies.Keys.SequenceEqual(["za_session", "za_session.1"]) && two.Clear.Count == 0
        && two.Cookies["za_session"].Length == 3800 && two.Cookies["za_session.1"].Length <= 3800);
    Check("two cookies open", client.Session.Open(two.Cookies, keys) == large);
    var header = string.Join("; ", two.Cookies.Select(one => $"{one.Key}={one.Value}"));
    var found = await client.Request.AuthenticateAsync(name => name == "Cookie" ? header : null, "api", keys);
    Check("two cookies authenticate", found.IsSignedIn, found.ToString());
    var stale = new Dictionary<string, string>(set.Cookies) { ["za_session.1"] = two.Cookies["za_session.1"] };
    Check("a name.1 left over is ignored", client.Session.Open(stale, keys) == opened);
    await Refused("too large", "invalid_config", () => Open(() => client.Session.Seal(session with { AccessToken = new string('a', 6000) }, keys)));

    // request.authenticate
    Task<AuthResult> Who(string? authorization) =>
        client.Request.AuthenticateAsync(name => name == "Authorization" ? authorization : null, "api");
    Check("bearer JWT", (await Who("Bearer " + fake.Jwt(sign, "ES384", "k1"))).IsSignedIn);
    Check("no credential", await Who(null) is SignedOut { Code: "missing_credential" });
    Check("not Bearer", await Who("Basic abc") is SignedOut { Code: "invalid_token" });
    Check("not a token", await Who("Bearer abc.def.ghi") is SignedOut { Code: "token_malformed" });
    // {"alg":"\ud800"}
    Check("half a surrogate pair", await Who("Bearer eyJhbGciOiJcdWQ4MDAifQ.eyJhIjoxfQ.AAAA") is SignedOut { Code: "token_malformed" });
    fake.Routes["/introspect"] = () => FakeIssuer.Answer(200, "{\"active\":true,\"aud\":[\"api\"],\"sub\":\"machine\"}");
    Check("static key", await Who("Bearer zk_1") is SignedIn { Claims.Subject: "machine" });
    fake.Routes["/introspect"] = () => FakeIssuer.Answer(200, "{\"active\":true,\"aud\":\"urn:other\"}");
    Check("static key for another audience", await Who("Bearer zk_1") is SignedOut { Code: "invalid_audience" });
    fake.Routes["/introspect"] = () => FakeIssuer.Answer(200, "{\"active\":true,\"sub\":\"machine\",\"client_id\":\"c\",\"scope\":\"a b\",\"exp\":42}");
    Check("introspection fields", await client.Tokens.IntrospectAsync("zk_1") is { Active: true, Subject: "machine", ClientId: "c", Scope: "a b", ExpiresAt: 42 });
    string Sent(string path) => fake.Asked.Last(one => one.Path == path).Body;
    var named = new Dictionary<string, string> { ["Authorization"] = "Bearer zk_1" };
    foreach (var ip in new[] { "203.0.113.7", "2001:db8::7", "::ffff:203.0.113.7" })
    {
        var field = "za_client_ip=" + Uri.EscapeDataString(ip);
        await client.Tokens.IntrospectAsync("zk_1", ip);
        Check("introspect sends " + ip, Sent("/introspect").Contains(field) && Sent("/introspect").Contains("token=zk_1"));
        await client.Request.AuthenticateAsync(named.GetValueOrDefault, "api", null, SessionClient.SessionCookie, ip);
        Check("authenticate sends " + ip, Sent("/introspect").Contains(field));
    }
    await client.Tokens.IntrospectAsync("zk_1", default);
    Check("no client IP, no field", !Sent("/introspect").Contains("za_client_ip"));
    var held = new Session { AccessToken = "a", AccessTokenExpiresAt = 1, RefreshToken = "r", ExpiresAt = fake.Now + 900 };
    var before = fake.Asked.Count;
    foreach (var ip in new[] { "", "example.com", "192.0.2.0/24", "1", "010.0.0.1", "256.1.1.1", "[::1]", "fe80::1%eth0", "1.2.3.4, 5.6.7.8", "1.2.3.4\n", "::g", "1:2" })
    {
        await Refused("introspect, client IP " + ip, "invalid_config", () => client.Tokens.IntrospectAsync("zk_1", ip));
        await Refused("refresh, client IP " + ip, "invalid_config", () => client.Session.RefreshAsync(held, ip));
        var refused = await client.Request.AuthenticateAsync(named.GetValueOrDefault, "api", null, SessionClient.SessionCookie, ip);
        Check("authenticate, client IP " + ip, refused is SignedOut { Code: "invalid_config" });
    }
    Check("a bad client IP sends nothing", fake.Asked.Count == before);
    var kept = fake.Token;
    fake.Routes["/token"] = () => FakeIssuer.Answer(200, System.Text.Json.JsonSerializer.Serialize(fake.Token));
    fake.Token = new() { ["access_token"] = "a2", ["expires_in"] = 300, ["za_session_exp"] = fake.Now + 900 };
    await client.Session.RefreshAsync(held, "203.0.113.7");
    Check("refresh sends the client IP", Sent("/token").Contains("za_client_ip=203.0.113.7") && Sent("/token").Contains("refresh_token=r"));
    await client.Session.RefreshAsync(held, default);
    Check("refresh without a client IP, no field", !Sent("/token").Contains("za_client_ip"));
    fake.Token = kept;
    fake.Routes["/introspect"] = () => FakeIssuer.Answer(200, "{\"active\":false}");
    Check("inactive static key", await Who("Bearer zk_1") is SignedOut { Code: "invalid_token" });
}

// broken-tokens.json, the list all seven SDKs refuse with the same codes.
{
    // The same bytes, with a bit set in the last character that no byte takes.
    static string AnotherSpelling(string part)
    {
        const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        return part[..^1] + Alphabet[Alphabet.IndexOf(part[^1]) ^ 1];
    }
    var (fake, client) = Setup();
    var sign = fake.AddKey("ES256", "k1");
    var access = fake.Jwt(sign, "ES256", "k1");
    var identity = fake.Jwt(sign, "ES256", "k1", null, new() { ["aud"] = "app-1", ["nonce"] = "nonce" });
    var cookieKeys = new[] { SessionClient.GenerateSessionKey() };
    using var list = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "broken-tokens.json")));
    foreach (var entry in list.RootElement.EnumerateArray())
    {
        var name = entry.GetProperty("name").GetString()!;
        var codes = entry.GetProperty("code").EnumerateArray().Select(one => one.GetString()).ToList();
        var idCodes = entry.TryGetProperty("id_code", out var own) ? own.EnumerateArray().Select(one => one.GetString()).ToList() : codes;
        string Filled(string source)
        {
            var real = source.Split('.');
            var header = entry.TryGetProperty("header", out var given) ? given.GetString()!.Replace("{alg}", "ES256") : "";
            var template = entry.GetProperty("token").GetString()!.Replace("{header}", FakeIssuer.B64(Encoding.UTF8.GetBytes(header)));
            if (header.Length > 0)
            {
                template = template.Replace("{header!}", AnotherSpelling(FakeIssuer.B64(Encoding.UTF8.GetBytes(header))));
            }
            return System.Text.RegularExpressions.Regex.Replace(template, @"\{A\}|\{([HPS])(-\d+|~\d+|8|!)?\}", found =>
            {
                if (found.Value == "{A}")
                {
                    return new string('a', 20000);
                }
                var value = real["HPS".IndexOf(found.Groups[1].Value, StringComparison.Ordinal)];
                return found.Groups[2].Value switch
                {
                    "" => value,
                    "8" => value[..8],
                    "!" => AnotherSpelling(value),
                    ['~', .. var last] => value[^int.Parse(last)..],
                    var cut => value[..^-int.Parse(cut)],
                };
            });
        }
        var token = Filled(access);
        var found = await client.Request.AuthenticateAsync(header => header == "Authorization" ? "Bearer " + token : null, "api");
        Check($"broken, {name}: bearer", found is SignedOut refused && codes.Contains(refused.Code), found.ToString()!);
        try
        {
            await client.Tokens.VerifyIdTokenAsync(Filled(identity), "nonce");
            Check($"broken, {name}: ID token", false, "accepted");
        }
        catch (ZanAuthException error)
        {
            Check($"broken, {name}: ID token", idCodes.Contains(error.Code), error.Code);
        }
        var half = token.Length / 2;
        foreach (var cookie in new[] { "za_session", "za_pending" })
        {
            foreach (var jar in new[]
            {
                new Dictionary<string, string> { [cookie] = token },
                new Dictionary<string, string> { [cookie] = token[..half], [cookie + ".1"] = token[half..] },
            })
            {
                await Refused($"broken, {name}: {cookie}", "invalid_session", () =>
                {
                    object opened = cookie == "za_session" ? client.Session.Open(jar, cookieKeys) : client.Session.OpenPending(jar, cookieKeys);
                    return Task.FromResult(opened);
                });
            }
        }
    }
}

// Cookies sealed by another SDK.
foreach (var file in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "testdata"), "*-session.json").Order())
{
    using var fixture = JsonDocument.Parse(File.ReadAllText(file));
    var key = Convert.FromBase64String(fixture.RootElement.GetProperty("key").GetString()!);
    var cookies = fixture.RootElement.GetProperty("cookies").EnumerateObject().ToDictionary(one => one.Name, one => one.Value.GetString()!);
    var (fake, client) = Setup();
    var opened = client.Session.Open(cookies, [key]);
    Check($"opens {Path.GetFileName(file)}", cookies.Count == 2 && opened.AccessToken.Length > 2000 && opened.ExpiresAt > fake.Now
        && !string.IsNullOrEmpty(opened.Subject) && opened.Issuer!.StartsWith("https://"), $"{cookies.Count} cookies");
}

// Machine tokens and private_key_jwt assertions.
{
    var (fake, client) = Setup();
    fake.Token = new() { ["access_token"] = "t1", ["expires_in"] = 300, ["token_type"] = "Bearer" };
    var first = await client.Machine.TokenAsync(["b", "a", "a"], "urn:api");
    var second = await client.Machine.TokenAsync(["a", "b"], "urn:api");
    Check("machine token cached", first == second && fake.Count("/token") == 1);
    Check("client_credentials", fake.Asked[^1].Body.Contains("scope=a%20b") && fake.Asked[^1].Body.Contains("resource=urn%3Aapi"));
    fake.Now += 271;
    await client.Machine.TokenAsync(["a", "b"], "urn:api");
    Check("machine token renewed before it ends", fake.Count("/token") == 2);

    var (_, open) = Setup(options => options with { ClientSecret = null });
    await Refused("public app, no machine token", "missing_credential", () => open.Machine.TokenAsync([]));
    await Refused("public app, no introspection", "missing_credential", () => open.Tokens.IntrospectAsync("k"));

    using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    using var rsa = RSA.Create(2048);
    using var lattice = hasMlDsa ? MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65) : null;
    var signers = new List<(string Alg, string Pem, Func<byte[], byte[], bool> Verifies)>
    {
        ("ES384", ec.ExportPkcs8PrivateKeyPem(), (data, signature) => ec.VerifyData(data, signature, HashAlgorithmName.SHA384)),
        ("RS256", rsa.ExportPkcs8PrivateKeyPem(), (data, signature) => rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)),
    };
    if (lattice is not null)
    {
        signers.Add(("ML-DSA-65", lattice.ExportPkcs8PrivateKeyPem(), (data, signature) => lattice.VerifyData(data, signature)));
    }
    foreach (var (alg, pem, verifies) in signers)
    {
        var (signed, machine) = Setup(options => options with { ClientSecret = null, PrivateKey = new PrivateKey(pem, alg, "kid-1") });
        signed.Token = new() { ["access_token"] = "t", ["expires_in"] = 300 };
        await machine.Machine.TokenAsync([]);
        var form = signed.Asked[^1].Body.Split('&').Select(pair => pair.Split('=')).ToDictionary(pair => pair[0], pair => Uri.UnescapeDataString(pair[1]));
        var parts = form["client_assertion"].Split('.');
        var claims = JsonDocument.Parse(System.Buffers.Text.Base64Url.DecodeFromChars(parts[1])).RootElement;
        Check($"{alg} statement", verifies(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), System.Buffers.Text.Base64Url.DecodeFromChars(parts[2]))
            && claims.GetProperty("aud").GetString() == FakeIssuer.Url + "/token" && claims.GetProperty("iss").GetString() == "app-1"
            && !signed.Asked[^1].Headers.ContainsKey("Authorization"));
    }
    Task Read(string pem, string alg) { _ = new PrivateKey(pem, alg); return Task.CompletedTask; }
    await Refused("P-384 key as ES256", "invalid_key", () => Read(ec.ExportPkcs8PrivateKeyPem(), "ES256"));
    await Refused("RSA key as ES384", "invalid_key", () => Read(rsa.ExportPkcs8PrivateKeyPem(), "ES384"));
    if (lattice is not null)
    {
        await Refused("ML-DSA-65 as ML-DSA-44", "invalid_key", () => Read(lattice.ExportPkcs8PrivateKeyPem(), "ML-DSA-44"));
    }
    await Refused("not a PEM", "invalid_key", () => Read("nothing", "RS256"));
    await Refused("EdDSA signing", "unsupported_algorithm", () => Read("nothing", "EdDSA"));
}

// Customer-area API calls.
{
    var (fake, client) = Setup(options => options with { ApiToken = _ => Task.FromResult("api-token") });
    const string Planets = "/galaxies/1/solar_systems/2/planets";
    var pages = 0;
    fake.Routes[Planets + "/search"] = () => FakeIssuer.Answer(200, ++pages == 1
        ? "{\"rows\":[{\"n\":1},{\"n\":2}],\"pagination\":{\"next_page\":2}}"
        : "{\"rows\":[{\"n\":3}],\"pagination\":{\"next_page\":null}}");
    var rows = new List<long>();
    await foreach (var row in client.Api.Galaxies.SolarSystems.Planets.ListAsync("1", "2", new { display_name = "x" }))
    {
        rows.Add(row.GetProperty("n").GetInt64());
    }
    var searched = fake.Asked[^1];
    Check("list pages by itself", rows.SequenceEqual([1L, 2, 3]) && searched.Body.Contains("\"page\":2") && searched.Body.Contains("\"display_name\":\"x\"")
        && !searched.Headers.ContainsKey("Idempotency-Key") && searched.Headers["Authorization"] == "Bearer api-token");
    fake.Routes[Planets] = () => FakeIssuer.Answer(201, "", Planets + "/77");
    var made = await client.Api.Galaxies.SolarSystems.Planets.CreateAsync("1", "2", new { display_name = "p" });
    Check("create answers the new id", made?.GetProperty("id").GetString() == "77" && fake.Asked[^1].Headers["Idempotency-Key"].Length > 10);
    await client.Api.Galaxies.SolarSystems.Planets.CreateAsync("1", "2", new { }, new ZanAuth.Management.CallOptions { IdempotencyKey = "mine" });
    Check("the caller's idempotency key", fake.Asked[^1].Headers["Idempotency-Key"] == "mine");
    fake.Routes[Planets + "/7"] = () => FakeIssuer.Answer(204, "");
    Check("delete", await client.Api.Galaxies.SolarSystems.Planets.DeleteAsync("1", "2", "7") is null && fake.Asked[^1].Method == "DELETE");
    fake.Routes[Planets + "/8"] = () => FakeIssuer.Answer(422, "{\"detail\":\"Too long.\",\"errors\":[]}");
    try
    {
        await client.Api.Galaxies.SolarSystems.Planets.GetAsync("1", "2", "8");
        Check("a refusal", false, "accepted");
    }
    catch (HttpException error)
    {
        Check("a refusal carries the problem", error is { Code: "http_error", Status: 422, Message: "Too long." } && error.Problem is not null);
    }
    using var refusedInput = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "refused-input.json")));
    var refusedAnswer = refusedInput.RootElement.GetProperty("answer").GetRawText();
    fake.Routes[Planets + "/10"] = () => FakeIssuer.Answer(422, refusedAnswer);
    try
    {
        await client.Api.Galaxies.SolarSystems.Planets.UpdateAsync("1", "2", "10", new { client_secret = "a-secret-nobody-repeats" });
        Check("a refused input", false, "accepted");
    }
    catch (HttpException error)
    {
        Check("a refused input names each field", error.Message == refusedInput.RootElement.GetProperty("message").GetString()
            && !error.Message.Contains("a-secret-nobody-repeats"), error.Message);
    }
    fake.Routes[Planets + "/9"] = () => FakeIssuer.Answer(307, "", "https://elsewhere.test/x");
    var count = fake.Asked.Count;
    await Refused("a redirect elsewhere", "http_error", () => client.Api.Galaxies.SolarSystems.Planets.GetAsync("1", "2", "9"));
    Check("the token stays at ZanAuth", fake.Asked.Count == count + 1);
    fake.Routes[Planets + "/10"] = () => FakeIssuer.Answer(307, "", FakeIssuer.Url + Planets + "/11");
    fake.Routes[Planets + "/11"] = () => FakeIssuer.Answer(200, "{\"ok\":true}");
    Check("a redirect at ZanAuth", (await client.Api.Galaxies.SolarSystems.Planets.GetAsync("1", "2", "10"))?.GetProperty("ok").GetBoolean() == true);
    await Refused("an id that would name another route", "invalid_config", () => client.Api.Galaxies.GetAsync(".."));
    fake.Routes["/galaxies/a%2Fb"] = () => FakeIssuer.Answer(200, "{}");
    await client.Api.Galaxies.GetAsync("a/b");
    Check("ids are escaped", fake.Asked[^1].Path == "/galaxies/a%2Fb", fake.Asked[^1].Path);
}

{
    // Account endpoints use the account token, never the organization API key.
    var (fake, client) = Setup();
    fake.Document["userinfo_endpoint"] = FakeIssuer.Url + "/userinfo";
    foreach (var path in new[] { "/account", "/account/credentials", "/account/credentials/c%2F1", "/account/role_invites/r/accept", "/account/role_invites/r/decline", "/account/satellites/s", "/userinfo" })
    {
        fake.Routes[path] = () => FakeIssuer.Answer(200, """{"sub":"7"}""");
    }
    fake.Routes["/account/credentials/search"] = () => FakeIssuer.Answer(200, """{"rows":[],"pagination":{"next_page":null}}""");
    var account = client.Account;
    await account.GetAsync("person");
    await account.Credentials.CreateAsync("person", new { kind = "client_secret", name = "x" });
    await account.Credentials.ListPageAsync("person");
    await foreach (var row in account.Credentials.ListAsync("person"))
    {
        Check("an account list with no rows", false);
    }
    await account.Credentials.DeleteAsync("person", "c/1");
    await account.RoleInvites.AcceptAsync("person", "r");
    await account.RoleInvites.DeclineAsync("person", "r");
    await account.DeleteSatelliteAsync("person", "s");
    string[] Sent() => [.. fake.Asked.Where(one => !one.Path.StartsWith("/.well-known/"))
        .Select(one => $"{one.Method} {one.Path} {one.Headers["Authorization"]} {one.Headers.ContainsKey("Idempotency-Key")}")];
    Check("each account call", Sent().SequenceEqual([
        "GET /account Bearer person False",
        "POST /account/credentials Bearer person True",
        "POST /account/credentials/search Bearer person False",
        "POST /account/credentials/search Bearer person False",
        "DELETE /account/credentials/c%2F1 Bearer person True",
        "POST /account/role_invites/r/accept Bearer person True",
        "POST /account/role_invites/r/decline Bearer person True",
        "DELETE /account/satellites/s Bearer person True",
    ]), string.Join(" | ", Sent()));
    var before = Sent().Length;
    Check("userinfo answers the claims", (await account.UserinfoAsync("access")).GetProperty("sub").GetString() == "7");
    Check("userinfo sends the access token", Sent()[^1] == "GET /userinfo Bearer access False", Sent()[^1]);
    await Refused("an account call without a token", "missing_credential", () => account.GetAsync(""));
    await Refused("userinfo without a token", "missing_credential", () => account.UserinfoAsync(""));
    Check("nothing sent without a token", Sent().Length == before + 1);
}

Console.WriteLine($"{passed} passed, {failures} failed");
return failures == 0 ? 0 : 1;
