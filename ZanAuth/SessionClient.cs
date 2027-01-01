using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ZanAuth;

/// <summary>
/// Sealed session cookies (compatible across all ZanAuth SDKs) and token refresh. Each cookie value is
/// unpadded base64url encoding of: version byte 0x01, a 12-byte random nonce, and the AES-256-GCM
/// ciphertext with its 16-byte tag, using the cookie name as additional authenticated data. Values
/// longer than 3,800 characters are split across <c>name</c> and <c>name.1</c>.
/// </summary>
public sealed class SessionClient
{
    public const string SessionCookie = "za_session";
    public const string PendingCookie = "za_pending";
    private const int CookieChars = 3800;

    private readonly Grant grant;
    private readonly TokensClient tokens;
    private readonly Func<long> clock;
    private readonly bool keepIdToken;

    internal SessionClient(Grant grant, TokensClient tokens, Func<long> clock, bool keepIdToken) =>
        (this.grant, this.tokens, this.clock, this.keepIdToken) = (grant, tokens, clock, keepIdToken);

    /// <summary>Generates a new random session key.</summary>
    public static byte[] GenerateSessionKey() => RandomNumberGenerator.GetBytes(32);

    /// <summary>Returns every cookie name a session or pending sign-in may use, for clearing them.</summary>
    public static IReadOnlyList<string> CookieNames(string cookieName) => [cookieName, cookieName + ".1"];

    /// <summary>Seals the session using the first key in <c>keys</c>.</summary>
    public SealedCookies Seal(Session session, IReadOnlyList<byte[]> keys, string cookieName = SessionCookie)
    {
        var body = new JsonObject
        {
            ["access_token"] = session.AccessToken,
            ["access_token_ends"] = session.AccessTokenExpiresAt,
            ["refresh_token"] = session.RefreshToken ?? "",
        };
        if (!string.IsNullOrEmpty(session.Subject))
        {
            body["sub"] = session.Subject;
        }
        if (!string.IsNullOrEmpty(session.Issuer))
        {
            body["iss"] = session.Issuer;
        }
        body["ends"] = session.ExpiresAt;
        return Sealed(body, keys, cookieName);
    }

    public SealedCookies Seal(PendingSignIn pending, IReadOnlyList<byte[]> keys, string cookieName = PendingCookie) => Sealed(
        new JsonObject
        {
            ["state"] = pending.State,
            ["nonce"] = pending.Nonce,
            ["code_verifier"] = pending.CodeVerifier,
            ["redirect_uri"] = pending.RedirectUri,
            ["ends"] = pending.ExpiresAt,
        }, keys, cookieName);

    /// <summary>Opens the session from the request's cookies by name, trying each key in order for rotation.</summary>
    public Session Open(IReadOnlyDictionary<string, string> cookies, IReadOnlyList<byte[]> keys, string cookieName = SessionCookie) =>
        ReadSession(Unseal(Values(cookies, cookieName), keys, cookieName));

    /// <summary>Opens a single, already-reassembled sealed value.</summary>
    public Session Open(string value, IReadOnlyList<byte[]> keys, string cookieName = SessionCookie) =>
        ReadSession(Unseal([value], keys, cookieName));

    public PendingSignIn OpenPending(
        IReadOnlyDictionary<string, string> cookies, IReadOnlyList<byte[]> keys, string cookieName = PendingCookie)
    {
        var body = Unseal(Values(cookies, cookieName), keys, cookieName, "pending_expired");
        if (body.Text("state") is { } state && body.Text("nonce") is { } nonce
            && body.Text("code_verifier") is { } verifier && body.Text("redirect_uri") is { } redirectUri)
        {
            return new PendingSignIn
            {
                State = state, Nonce = nonce, CodeVerifier = verifier, RedirectUri = redirectUri,
                ExpiresAt = body.Whole("ends")!.Value,
            };
        }
        throw new SessionException("invalid_session", "This cookie does not hold a pending sign-in.");
    }

    /// <summary>Exchanges the session's refresh token for fresh tokens (refresh tokens rotate on use).</summary>
    public Task<Session> RefreshAsync(Session session, CancellationToken cancel = default) =>
        RefreshAsync(session, null, cancel);

    /// <summary>
    /// Refreshes, telling ZanAuth the visitor's address, which it needs when the IP address check is on.
    /// A null <paramref name="clientIp"/> sends none.
    /// </summary>
    [OverloadResolutionPriority(-1)]
    public async Task<Session> RefreshAsync(Session session, string? clientIp, CancellationToken cancel = default)
    {
        var form = new Dictionary<string, string>();
        TokensClient.AddClientIp(form, clientIp);
        if (string.IsNullOrEmpty(session.RefreshToken))
        {
            throw new SessionException("invalid_session", "The session has no refresh token.");
        }
        form["grant_type"] = "refresh_token";
        form["refresh_token"] = session.RefreshToken;
        var data = await grant.RequestAsync(form, cancel).ConfigureAwait(false);
        Claims? claims = null;
        if (data.Text("id_token") is { Length: > 0 } idToken)
        {
            claims = await tokens.VerifyRefreshedIdTokenAsync(idToken, cancel).ConfigureAwait(false);
            // OpenID Connect Core §12.2: must match the same subject and issuer as the session.
            // A session without a subject cannot prove the refreshed token is for the same user.
            if (string.IsNullOrEmpty(session.Subject) || claims.Subject != session.Subject || claims.Issuer != session.Issuer)
            {
                throw new SessionException("subject_mismatch", "The refreshed ID token names another subject or issuer.");
            }
        }
        return FromAnswer(data, clock(), claims, session, keepIdToken);
    }

    internal static Session FromAnswer(JsonElement data, long now, Claims? claims, Session? previous, bool keepIdToken)
    {
        // Preserve the previous expiration if the refresh response omits za_session_exp.
        var ends = data.Whole("za_session_exp") ?? previous?.ExpiresAt ?? 0;
        if (ends <= 0)
        {
            throw new SessionException("invalid_token", "The token answer is missing za_session_exp.");
        }
        return new Session
        {
            AccessToken = data.Text("access_token")!,
            AccessTokenExpiresAt = now + data.Whole("expires_in")!.Value,
            RefreshToken = data.Text("refresh_token") is { Length: > 0 } refresh ? refresh : previous?.RefreshToken,
            Subject = claims?.Subject ?? previous?.Subject,
            Issuer = claims?.Issuer ?? previous?.Issuer,
            ExpiresAt = ends,
            Claims = claims,
            IdToken = !keepIdToken ? null : data.Text("id_token") is { Length: > 0 } idToken ? idToken : previous?.IdToken,
        };
    }

    private static Session ReadSession(JsonElement body)
    {
        if (body.Text("access_token") is not { } token || body.Whole("access_token_ends") is not { } tokenEnds)
        {
            throw new SessionException("invalid_session", "This cookie does not hold a session.");
        }
        return new Session
        {
            AccessToken = token, AccessTokenExpiresAt = tokenEnds, RefreshToken = Kept("refresh_token"),
            Subject = Kept("sub"), Issuer = Kept("iss"), ExpiresAt = body.Whole("ends")!.Value,
        };

        string? Kept(string name) => body.Text(name) is { Length: > 0 } text ? text : null;
    }

    private static SealedCookies Sealed(JsonObject body, IReadOnlyList<byte[]> keys, string cookieName)
    {
        var plain = Encoding.UTF8.GetBytes(body.ToJsonString());
        var whole = new byte[13 + plain.Length + 16];
        whole[0] = 1;
        RandomNumberGenerator.Fill(whole.AsSpan(1, 12));
        using (var gcm = new AesGcm(Checked(keys)[0], 16))
        {
            gcm.Encrypt(whole.AsSpan(1, 12), plain, whole.AsSpan(13, plain.Length), whole.AsSpan(13 + plain.Length),
                Encoding.UTF8.GetBytes(cookieName));
        }
        var value = Json.ToBase64Url(whole);
        var names = CookieNames(cookieName);
        if (value.Length > names.Count * CookieChars)
        {
            throw new ConfigException("invalid_config",
                "The organization's signing algorithm makes this session too large for cookies; keep it in the app's own store.");
        }
        var cookies = new Dictionary<string, string>();
        var clear = new List<string>();
        for (var i = 0; i < names.Count; i++)
        {
            var from = i * CookieChars;
            if (from < value.Length)
            {
                cookies[names[i]] = value.Substring(from, Math.Min(CookieChars, value.Length - from));
            }
            else
            {
                clear.Add(names[i]);
            }
        }
        return new SealedCookies { Cookies = cookies, Clear = clear };
    }

    private static IReadOnlyList<byte[]> Checked(IReadOnlyList<byte[]> keys) =>
        keys is { Count: > 0 } && keys.All(key => key is { Length: 32 })
            ? keys
            : throw new SessionException("invalid_config", "A session key is 32 random bytes; give one or a list of them.");

    /// <summary>
    /// Returns candidate sealed values from the request: first the two cookies concatenated, then the
    /// first cookie alone (in case a leftover <c>name.1</c> remains from a previously larger session).
    /// </summary>
    private static string[] Values(IReadOnlyDictionary<string, string> cookies, string cookieName) =>
        !cookies.TryGetValue(cookieName, out var first) ? []
        : cookies.TryGetValue(cookieName + ".1", out var rest) ? [first + rest, first]
        : [first];

    private JsonElement Unseal(
        string[] values, IReadOnlyList<byte[]> keys, string cookieName, string ended = "token_expired")
    {
        var usable = Checked(keys);
        var name = Encoding.UTF8.GetBytes(cookieName);
        foreach (var value in values)
        {
            if (value is null || value.Length > 2 * CookieChars || Json.FromBase64Url(value) is not { Length: >= 29 } raw || raw[0] != 1)
            {
                continue;
            }
            var plain = new byte[raw.Length - 29];
            foreach (var key in usable)
            {
                try
                {
                    using var gcm = new AesGcm(key, 16);
                    gcm.Decrypt(raw.AsSpan(1, 12), raw.AsSpan(13, plain.Length), raw.AsSpan(raw.Length - 16), plain, name);
                }
                catch (AuthenticationTagMismatchException)
                {
                    continue;
                }
                if (Json.Object(plain) is not { } body || body.Whole("ends") is not { } ends)
                {
                    throw new SessionException("invalid_session", "The cookie does not say when it ends.");
                }
                return clock() < ends ? body : throw new SessionException(ended, "The cookie has ended.");
            }
        }
        throw new SessionException("invalid_session", "The cookie could not be opened.");
    }
}
