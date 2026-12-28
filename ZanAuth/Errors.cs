using System.Text.Json;

namespace ZanAuth;

/// <summary>Base exception for all SDK errors. Messages never include tokens, secrets, codes, or keys.</summary>
public class ZanAuthException(
    string code, string message, int? status = null, string? requestId = null, string? oauthError = null, JsonElement? problem = null)
    : Exception(message)
{
    /// <summary>Stable error code shared across all ZanAuth SDKs.</summary>
    public string Code { get; } = code;

    /// <summary>HTTP status code, or null if no response was received from ZanAuth.</summary>
    public int? Status { get; } = status;

    public string? RequestId { get; } = requestId;

    /// <summary>OAuth <c>error</c> code returned by ZanAuth (for example, <c>invalid_grant</c>), or null.</summary>
    public string? OAuthError { get; } = oauthError;

    /// <summary>Raw problem-details JSON returned for a rejected <c>Api</c> call, including any rejected fields, or null.</summary>
    public JsonElement? Problem { get; } = problem;
}

/// <summary>Thrown when the client or a call is misconfigured.</summary>
public sealed class ConfigException(string code, string message) : ZanAuthException(code, message);

/// <summary>Thrown when ZanAuth is unreachable or returns an error response.</summary>
public sealed class HttpException(
    string code, string message, int? status = null, string? requestId = null, string? oauthError = null, JsonElement? problem = null)
    : ZanAuthException(code, message, status, requestId, oauthError, problem);

/// <summary>Thrown when a token, discovery document, or JWKS is rejected.</summary>
public class TokenException(string code, string message, int? status = null, string? requestId = null)
    : ZanAuthException(code, message, status, requestId);

/// <summary>Thrown when .NET cannot verify or sign with the requested algorithm.</summary>
public sealed class UnsupportedAlgorithmException(string message) : TokenException("unsupported_algorithm", message);

/// <summary>Thrown when a session cookie or refresh is rejected.</summary>
public sealed class SessionException(string code, string message) : ZanAuthException(code, message);

/// <summary>Thrown when a sign-in callback is rejected.</summary>
public sealed class CallbackException(string code, string message, string? oauthError = null)
    : ZanAuthException(code, message, oauthError: oauthError);
