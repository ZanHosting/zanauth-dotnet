using System.Text.Json;

namespace ZanAuth;

/// <summary>Claims from a verified token. <see cref="Raw"/> contains every claim.</summary>
public sealed record Claims
{
    public required string Subject { get; init; }
    public required string Issuer { get; init; }
    public required IReadOnlyList<string> Audience { get; init; }
    public required long IssuedAt { get; init; }
    public required long ExpiresAt { get; init; }
    public long? NotBefore { get; init; }
    public string? Scope { get; init; }
    public string? ClientId { get; init; }
    public string? TokenId { get; init; }
    public required JsonElement Raw { get; init; }

    public bool HasScope(string name) => Scope?.Split(' ').Contains(name) ?? false;

    internal static Claims Of(JsonElement payload) => new()
    {
        Subject = payload.Text("sub") ?? "",
        Issuer = payload.Text("iss") ?? "",
        Audience = payload.Strings("aud"),
        IssuedAt = payload.Whole("iat") ?? 0,
        ExpiresAt = payload.Whole("exp") ?? 0,
        NotBefore = payload.Whole("nbf"),
        Scope = payload.Text("scope"),
        ClientId = payload.Text("client_id"),
        TokenId = payload.Text("jti"),
        Raw = payload,
    };
}

/// <summary>
/// A signed-in user's tokens as plain data, suitable for storing in your own session store. Times are
/// Unix seconds; <c>ExpiresAt</c> is ZanAuth's <c>za_session_exp</c>. <c>Subject</c> and <c>Issuer</c>
/// come from the verified ID token and are checked on refresh. <c>Claims</c> holds the claims verified
/// by FinishAsync or RefreshAsync (or null) and is not stored in the cookie. <c>IdToken</c> is the latest ID
/// token, retained only for public apps (clients with no client credential) so sign-out can pass <c>id_token_hint</c>
/// and skip the confirmation prompt. Omitted from sealed session cookies.
/// </summary>
public sealed record Session
{
    public required string AccessToken { get; init; }
    public required long AccessTokenExpiresAt { get; init; }
    public string? RefreshToken { get; init; }
    public string? Subject { get; init; }
    public string? Issuer { get; init; }
    public required long ExpiresAt { get; init; }
    public Claims? Claims { get; init; }
    public string? IdToken { get; init; }

    public override string ToString() => $"Session {{ AccessTokenExpiresAt = {AccessTokenExpiresAt}, ExpiresAt = {ExpiresAt} }}";
}

/// <summary>Temporary state passed from StartAsync to FinishAsync. Store it in a short-lived sealed cookie.</summary>
public sealed record PendingSignIn
{
    public required string State { get; init; }
    public required string Nonce { get; init; }
    public required string CodeVerifier { get; init; }
    public required string RedirectUri { get; init; }
    public required long ExpiresAt { get; init; }

    public override string ToString() => $"PendingSignIn {{ ExpiresAt = {ExpiresAt} }}";
}

public sealed record SignInStart
{
    public required string Url { get; init; }
    public required PendingSignIn Pending { get; init; }

    // The address's query holds state, nonce and any login hint.
    public override string ToString() => $"SignInStart {{ Url = {Url.Split('?')[0]}, Pending = {Pending} }}";
}

/// <summary>Set every cookie in <c>Cookies</c> and clear every name in <c>Clear</c>.</summary>
public sealed record SealedCookies
{
    public required IReadOnlyDictionary<string, string> Cookies { get; init; }
    public required IReadOnlyList<string> Clear { get; init; }

    public override string ToString() => $"SealedCookies {{ {string.Join(", ", Cookies.Keys)} }}";
}

public sealed record SignInOptions
{
    public IReadOnlyList<string> Scopes { get; init; } = ["openid", "profile", "email"];
    public string? Prompt { get; init; }
    public string? LoginHint { get; init; }
    public string? UiLocales { get; init; }
    public string? Resource { get; init; }

    /// <summary>The invite's key, from the <c>za_invite_key</c> in the address of the app's start page.</summary>
    public string? InviteKey { get; init; }

    /// <summary>Additional authorization parameters. A name the SDK sets itself is refused.</summary>
    public IReadOnlyDictionary<string, string> ExtraParameters { get; init; } = new Dictionary<string, string>();
}

public sealed record AccessToken
{
    public required string Token { get; init; }
    public required long ExpiresAt { get; init; }
    public required string TokenType { get; init; }
    public string? Scope { get; init; }

    public override string ToString() => $"AccessToken {{ ExpiresAt = {ExpiresAt} }}";
}

/// <summary>The answer for a static API key. <see cref="Raw"/> is the whole answer; <c>ExpiresAt</c> is Unix seconds.</summary>
public sealed record Introspection
{
    public required bool Active { get; init; }
    public string? Subject { get; init; }
    public string? ClientId { get; init; }
    public string? Scope { get; init; }
    public long? ExpiresAt { get; init; }
    public required JsonElement Raw { get; init; }
}

/// <summary>The result of <c>Request.AuthenticateAsync</c>: <see cref="SignedIn"/> or <see cref="SignedOut"/>.</summary>
public abstract record AuthResult
{
    public bool IsSignedIn => this is SignedIn;
}

public sealed record SignedIn : AuthResult
{
    public required Claims Claims { get; init; }
    public required string Token { get; init; }

    public override string ToString() => $"SignedIn {{ Subject = {Claims.Subject} }}";
}

public sealed record SignedOut : AuthResult
{
    public required string Code { get; init; }
    public required string Reason { get; init; }
    public string? RequestId { get; init; }
}
