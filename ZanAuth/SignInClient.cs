using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ZanAuth;

/// <summary>Authorization Code flow with PKCE S256, state, nonce, and RFC 9207 <c>iss</c> validation.</summary>
public sealed class SignInClient
{
    // A sign-in at ZanAuth can take up to two hours, so the pending sign-in has to outlast that.
    private const long PendingLifetime = 7500;

    // What the SDK itself puts on the authorize address; ExtraParameters may name none of them.
    private static readonly string[] OwnParameters =
    [
        "response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
        "code_challenge", "code_challenge_method", "prompt", "login_hint", "ui_locales", "resource",
    ];

    private readonly string issuer;
    private readonly ClientAuth auth;
    private readonly Discovery discovery;
    private readonly Grant grant;
    private readonly TokensClient tokens;
    private readonly Func<long> clock;

    internal SignInClient(string issuer, ClientAuth auth, Discovery discovery, Grant grant, TokensClient tokens, Func<long> clock) =>
        (this.issuer, this.auth, this.discovery, this.grant, this.tokens, this.clock) = (issuer, auth, discovery, grant, tokens, clock);

    public async Task<SignInStart> StartAsync(string redirectUri, SignInOptions? options = null, CancellationToken cancel = default)
    {
        options ??= new SignInOptions();
        if (OwnParameters.FirstOrDefault(options.ExtraParameters.ContainsKey) is { } own)
        {
            throw new ConfigException("invalid_config", $"ExtraParameters may not name '{own}': the SDK sets it itself.");
        }
        var endpoint = await discovery.EndpointAsync("authorization_endpoint", cancel).ConfigureAwait(false);
        var pending = new PendingSignIn
        {
            State = Secret(32), Nonce = Secret(32), CodeVerifier = Secret(48), RedirectUri = redirectUri,
            ExpiresAt = clock() + PendingLifetime,
        };
        var fields = new Dictionary<string, string>(options.ExtraParameters)
        {
            ["response_type"] = "code",
            ["client_id"] = auth.ClientId,
            ["redirect_uri"] = redirectUri,
            ["scope"] = string.Join(' ', options.Scopes),
            ["state"] = pending.State,
            ["nonce"] = pending.Nonce,
            ["code_challenge"] = Json.ToBase64Url(SHA256.HashData(Encoding.ASCII.GetBytes(pending.CodeVerifier))),
            ["code_challenge_method"] = "S256",
        };
        foreach (var (name, value) in new[]
        {
            ("prompt", options.Prompt), ("login_hint", options.LoginHint), ("ui_locales", options.UiLocales), ("resource", options.Resource),
        })
        {
            if (value is not null)
            {
                fields[name] = value;
            }
        }
        if (!string.IsNullOrEmpty(options.InviteKey))
        {
            fields["za_invite_key"] = options.InviteKey;
        }
        return new SignInStart { Url = Http.WithQuery(endpoint, fields), Pending = pending };
    }

    /// <summary>
    /// Starts a sign-in triggered by a request to the app's <c>initiate_login_uri</c> (OpenID Connect Core section 4).
    /// <paramref name="iss"/> and <paramref name="loginHint"/> come from the request;
    /// <paramref name="clientFor"/> returns the <see cref="Client"/> for an issuer (or null). The client's issuer must
    /// match <paramref name="iss"/> exactly (ignoring one trailing slash), or this throws without making any requests.
    /// </summary>
    /// <exception cref="CallbackException"><c>unknown_issuer</c></exception>
    public static Task<SignInStart> StartFromInitiateLoginAsync(
        string? iss, string? loginHint, Func<string, Client?> clientFor, string redirectUri,
        SignInOptions? options = null, CancellationToken cancel = default)
    {
        if (!string.IsNullOrEmpty(iss))
        {
            var slashed = iss.EndsWith('/');
            var bare = slashed ? iss[..^1] : iss;
            foreach (var candidate in new[] { iss, slashed ? bare : iss + "/" })
            {
                var client = clientFor(candidate);
                if (client is null || !string.Equals(client.SignIn.issuer, bare, StringComparison.Ordinal))
                {
                    continue;
                }
                options ??= new SignInOptions();
                if (!string.IsNullOrEmpty(loginHint))
                {
                    options = options with { LoginHint = loginHint };
                }
                return client.SignIn.StartAsync(redirectUri, options, cancel);
            }
        }
        return Task.FromException<SignInStart>(
            new CallbackException("unknown_issuer", "No sign-in client is configured for this issuer."));
    }

    /// <param name="callbackUrl">Full URL ZanAuth redirected the user back to.</param>
    public Task<Session> FinishAsync(string callbackUrl, PendingSignIn pending, CancellationToken cancel = default) =>
        FinishAsync(callbackUrl, pending, null, cancel);

    /// <summary>
    /// The same, telling ZanAuth the visitor's address. Send it when the IP address check is on. A null
    /// <paramref name="clientIp"/> sends none.
    /// </summary>
    [OverloadResolutionPriority(-1)]
    public async Task<Session> FinishAsync(
        string callbackUrl, PendingSignIn pending, string? clientIp, CancellationToken cancel = default)
    {
        var form = new Dictionary<string, string>();
        TokensClient.AddClientIp(form, clientIp);
        if (clock() >= pending.ExpiresAt)
        {
            throw new CallbackException("pending_expired", "The sign-in took too long. Start it again.");
        }
        var query = Query(callbackUrl);
        if (!CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(pending.State), Encoding.UTF8.GetBytes(query.GetValueOrDefault("state", ""))))
        {
            throw new CallbackException("invalid_state", "Callback 'state' does not match the pending sign-in.");
        }
        var document = await discovery.DocumentAsync(cancel).ConfigureAwait(false);
        var required = document.TryGetProperty("authorization_response_iss_parameter_supported", out var says)
            && says.ValueKind == JsonValueKind.True;
        if (query.TryGetValue("iss", out var iss) ? iss != issuer : required)
        {
            throw new CallbackException("invalid_issuer", "Callback 'iss' does not match the configured issuer.");
        }
        if (query.TryGetValue("error", out var error))
        {
            var description = query.GetValueOrDefault("error_description", $"Authorization failed with '{error}'.");
            throw new CallbackException("invalid_callback", $"{error}: {description}", error);
        }
        var code = query.GetValueOrDefault("code", "");
        if (code.Length == 0)
        {
            throw new CallbackException("invalid_callback", "Callback URL is missing 'code'.");
        }
        form["grant_type"] = "authorization_code";
        form["code"] = code;
        form["redirect_uri"] = pending.RedirectUri;
        form["code_verifier"] = pending.CodeVerifier;
        var data = await grant.RequestAsync(form, cancel).ConfigureAwait(false);
        Claims? claims = null;
        if (data.Text("id_token") is { Length: > 0 } idToken)
        {
            claims = await tokens.VerifyIdTokenAsync(idToken, pending.Nonce, cancel).ConfigureAwait(false);
        }
        else if (data.Text("scope")?.Split(' ').Contains("openid") == true)
        {
            throw new TokenException("invalid_token", "The token answer is missing id_token.");
        }
        return SessionClient.FromAnswer(data, clock(), claims, null, !auth.Confidential);
    }

    private static string Secret(int bytes) => Json.ToBase64Url(RandomNumberGenerator.GetBytes(bytes));

    /// <summary>Returns the first value for each query parameter name.</summary>
    private static Dictionary<string, string> Query(string url)
    {
        var bare = url.Split('#', 2)[0];
        var found = new Dictionary<string, string>(StringComparer.Ordinal);
        var at = bare.IndexOf('?');
        if (at < 0)
        {
            return found;
        }
        foreach (var pair in bare[(at + 1)..].Split('&'))
        {
            var parts = pair.Split('=', 2);
            found.TryAdd(Decode(parts[0]), parts.Length == 2 ? Decode(parts[1]) : "");
        }
        return found;

        static string Decode(string text) => Uri.UnescapeDataString(text.Replace('+', ' '));
    }
}
