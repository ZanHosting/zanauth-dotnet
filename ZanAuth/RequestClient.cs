using System.Runtime.CompilerServices;

namespace ZanAuth;

/// <summary>
/// Authenticates an incoming HTTP request and returns who is signed in. Headers are passed as a lookup
/// function so any server framework works: <c>name => request.Headers[name]</c> in ASP.NET Core or with
/// HttpListener.
/// </summary>
public sealed class RequestClient
{
    private readonly TokensClient tokens;
    private readonly SessionClient session;
    private readonly ClientAuth auth;

    internal RequestClient(TokensClient tokens, SessionClient session, ClientAuth auth) =>
        (this.tokens, this.session, this.auth) = (tokens, session, auth);

    /// <summary>
    /// Checks the Bearer token first, or falls back to the session cookie when <paramref name="sessionKeys"/>
    /// are configured. JWTs are verified locally; any other Bearer value is treated as a static API key and
    /// introspected with ZanAuth when this client has a credential.
    /// </summary>
    public Task<AuthResult> AuthenticateAsync(
        Func<string, string?> header, string audience, IReadOnlyList<byte[]>? sessionKeys = null,
        string cookieName = SessionClient.SessionCookie, CancellationToken cancel = default) =>
        AuthenticateAsync(header, audience, sessionKeys, cookieName, null, cancel);

    /// <summary>
    /// The same, telling ZanAuth the visitor's address, for a static key limited to address ranges.
    /// <paramref name="sessionKeys"/> and <paramref name="clientIp"/> may be null.
    /// </summary>
    [OverloadResolutionPriority(-1)]
    public async Task<AuthResult> AuthenticateAsync(
        Func<string, string?> header, string audience, IReadOnlyList<byte[]>? sessionKeys,
        string cookieName, string? clientIp, CancellationToken cancel = default)
    {
        if (string.IsNullOrEmpty(audience))
        {
            return new SignedOut { Code = "invalid_config", Reason = "The expected audience is empty." };
        }
        try
        {
            TokensClient.AddClientIp([], clientIp);
            if (header("Authorization") is { Length: > 0 } authorization)
            {
                var parts = authorization.Trim().Split(' ', 2);
                var token = parts.Length == 2 ? parts[1].Trim() : "";
                if (!parts[0].Equals("bearer", StringComparison.OrdinalIgnoreCase) || token.Length == 0)
                {
                    return new SignedOut { Code = "invalid_token", Reason = "The Authorization header holds no Bearer token." };
                }
                if (token.Count(c => c == '.') == 2 || !auth.Confidential)
                {
                    return new SignedIn
                    {
                        Claims = await tokens.VerifyAccessTokenAsync(token, audience, cancel).ConfigureAwait(false),
                        Token = token,
                    };
                }
                var found = await tokens.IntrospectAsync(token, clientIp, cancel).ConfigureAwait(false);
                if (!found.Active)
                {
                    return new SignedOut { Code = "invalid_token", Reason = "The key is not active." };
                }
                var claims = Claims.Of(found.Raw);
                return claims.Audience.Contains(audience)
                    ? new SignedIn { Claims = claims, Token = token }
                    : new SignedOut { Code = "invalid_audience", Reason = "The key is not meant for this audience." };
            }
            if (sessionKeys is not null)
            {
                var cookies = Cookies(header("Cookie"));
                if (cookies.GetValueOrDefault(cookieName, "").Length > 0)
                {
                    var opened = session.Open(cookies, sessionKeys, cookieName);
                    var claims = await tokens.VerifyAccessTokenAsync(opened.AccessToken, audience, cancel).ConfigureAwait(false);
                    return new SignedIn { Claims = claims, Token = opened.AccessToken };
                }
            }
        }
        catch (ZanAuthException error)
        {
            return new SignedOut { Code = error.Code, Reason = error.Message, RequestId = error.RequestId };
        }
        return new SignedOut { Code = "missing_credential", Reason = "The request carries no credential." };
    }

    /// <summary>Parses a <c>Cookie</c> header, keeping the first value for any repeated name.</summary>
    public static IReadOnlyDictionary<string, string> Cookies(string? header)
    {
        var found = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in header?.Split(';') ?? [])
        {
            var parts = pair.Trim().Split('=', 2);
            found.TryAdd(parts[0], parts.Length == 2 ? parts[1] : "");
        }
        return found;
    }
}
