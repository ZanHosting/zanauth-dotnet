using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ZanAuth;

/// <summary>Local verification for <c>at+jwt</c> access tokens and ID tokens, plus introspection for static API keys.</summary>
public sealed class TokensClient
{
    private const long ClockLeewaySeconds = 30;

    private static readonly Regex Ipv4 = new(@"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\z");
    private static readonly Regex Ipv6Characters = new(@"^[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*\z");

    private readonly string issuer;
    private readonly ClientAuth auth;
    private readonly Discovery discovery;
    private readonly Http http;
    private readonly Func<long> clock;

    internal TokensClient(string issuer, ClientAuth auth, Discovery discovery, Http http, Func<long> clock) =>
        (this.issuer, this.auth, this.discovery, this.http, this.clock) = (issuer, auth, discovery, http, clock);

    /// <summary>Verifies an RFC 9068 <c>at+jwt</c> access token locally once discovery and JWKS are cached.</summary>
    public async Task<Claims> VerifyAccessTokenAsync(string token, string audience, CancellationToken cancel = default)
    {
        if (string.IsNullOrEmpty(audience))
        {
            throw new ConfigException("invalid_config", "The expected audience is empty.");
        }
        return Claims.Of(await VerifyAsync(token, audience, false, cancel).ConfigureAwait(false));
    }

    /// <summary>Verifies an OpenID Connect ID token from a sign-in.</summary>
    public async Task<Claims> VerifyIdTokenAsync(string token, string nonce, CancellationToken cancel = default)
    {
        if (string.IsNullOrEmpty(nonce))
        {
            throw new ConfigException("invalid_config", "The expected nonce is empty.");
        }
        var claims = await VerifyRefreshedIdTokenAsync(token, cancel).ConfigureAwait(false);
        var got = claims.Raw.Text("nonce");
        if (got is null || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(nonce), Encoding.UTF8.GetBytes(got)))
        {
            throw new TokenException("invalid_nonce", "The ID token's nonce does not match.");
        }
        return claims;
    }

    /// <summary>Verifies a refreshed ID token, which is not required to include a nonce (OpenID Connect Core §12.2).</summary>
    internal async Task<Claims> VerifyRefreshedIdTokenAsync(string token, CancellationToken cancel)
    {
        var claims = Claims.Of(await VerifyAsync(token, auth.ClientId, true, cancel).ConfigureAwait(false));
        if (claims.Audience.Count > 1 && claims.Raw.Text("azp") != auth.ClientId)
        {
            throw new TokenException("invalid_audience", "An ID token for several audiences must name this client as 'azp'.");
        }
        return claims;
    }

    /// <summary>Introspects a static API key with ZanAuth (RFC 7662). Makes a network request.</summary>
    public Task<Introspection> IntrospectAsync(string staticKey, CancellationToken cancel = default) =>
        IntrospectAsync(staticKey, null, cancel);

    /// <summary>
    /// Introspects a static API key, telling ZanAuth the address it was presented from, for a key limited
    /// to address ranges. A null <paramref name="clientIp"/> sends none.
    /// </summary>
    [OverloadResolutionPriority(-1)]
    public async Task<Introspection> IntrospectAsync(string staticKey, string? clientIp, CancellationToken cancel = default)
    {
        var form = new Dictionary<string, string> { ["token"] = staticKey };
        AddClientIp(form, clientIp);
        if (!auth.Confidential)
        {
            throw new ConfigException("missing_credential", "Introspection needs the app's credential.");
        }
        // A client assertion always targets the token endpoint, even when calling introspection.
        var headers = auth.Apply(await discovery.EndpointAsync("token_endpoint", cancel).ConfigureAwait(false), form);
        var endpoint = await discovery.EndpointAsync("introspection_endpoint", cancel).ConfigureAwait(false);
        var data = await http.JsonAsync("POST", endpoint, headers, form, cancel).ConfigureAwait(false);
        return new Introspection
        {
            Active = data.TryGetProperty("active", out var active) && active.ValueKind == JsonValueKind.True,
            Subject = data.Text("sub"),
            ClientId = data.Text("client_id"),
            Scope = data.Text("scope"),
            ExpiresAt = data.Whole("exp"),
            Raw = data,
        };
    }

    /// <summary>Adds the form field that carries the visitor's address to ZanAuth, if there is one.</summary>
    internal static void AddClientIp(Dictionary<string, string> form, string? clientIp)
    {
        if (clientIp is null)
        {
            return;
        }
        // IPAddress also reads short forms such as "1", so an IPv4 address must be four numbers.
        if (!Ipv4.IsMatch(clientIp)
            && !(Ipv6Characters.IsMatch(clientIp) && IPAddress.TryParse(clientIp, out var address)
                && address.AddressFamily == AddressFamily.InterNetworkV6))
        {
            throw new ConfigException("invalid_config", "The client IP is not an IP address.");
        }
        form["za_client_ip"] = clientIp;
    }

    private static JsonElement? Object(string part) => Json.FromBase64Url(part) is { } bytes ? Json.Object(bytes) : null;

    private async Task<JsonElement> VerifyAsync(string token, string audience, bool idToken, CancellationToken cancel)
    {
        var parts = token?.Split('.') ?? [];
        if (parts.Length != 3 || parts.Any(part => part.Length == 0))
        {
            throw new TokenException("token_malformed", "A JWT has three dot-separated parts.");
        }
        var header = Object(parts[0]);
        var payload = Object(parts[1]);
        var signature = Json.FromBase64Url(parts[2]);
        if (header is not { } head || payload is not { } body || signature is null)
        {
            throw new TokenException("token_malformed", "The JWT could not be decoded.");
        }
        var alg = head.Text("alg");
        if (string.IsNullOrEmpty(alg))
        {
            throw new TokenException("token_malformed", "The JWT header is missing 'alg'.");
        }
        var document = await discovery.DocumentAsync(cancel).ConfigureAwait(false);
        if (alg.Equals("none", StringComparison.OrdinalIgnoreCase)
            || !document.Strings("id_token_signing_alg_values_supported").Contains(alg))
        {
            throw new TokenException("algorithm_not_allowed", "The issuer does not sign with this algorithm.");
        }
        if (head.TryGetProperty("crit", out _))
        {
            throw new TokenException("invalid_token", "JWT header has critical extensions (crit), and this SDK supports none.");
        }
        var typed = head.TryGetProperty("typ", out var typ) && typ.ValueKind != JsonValueKind.Null;
        var type = head.Text("typ")?.ToLowerInvariant();
        if (idToken)
        {
            // Reject access tokens offered where an ID token is expected.
            if (typed && type != "jwt")
            {
                throw new TokenException("invalid_token_type", "This is not an ID token.");
            }
        }
        else if (type is not ("at+jwt" or "application/at+jwt"))
        {
            throw new TokenException("invalid_token_type", "This is not an access token.");
        }
        // Validate claims before checking the signature so clearly invalid tokens do not trigger a JWKS fetch.
        if (body.Text("iss") != issuer)
        {
            throw new TokenException("invalid_issuer", "The token's issuer is not the configured issuer.");
        }
        if (!body.Strings("aud").Contains(audience))
        {
            throw new TokenException("invalid_audience", "The token is not meant for this audience.");
        }
        var now = clock();
        if (body.Whole("exp") is not { } exp)
        {
            throw new TokenException("invalid_token", "The token has no 'exp'.");
        }
        if (now >= exp)
        {
            throw new TokenException("token_expired", "The token has expired.");
        }
        if (body.Whole("iat") is not { } iat)
        {
            throw new TokenException("invalid_token", "The token has no 'iat'.");
        }
        var nbf = body.Whole("nbf");
        if (nbf is null && body.TryGetProperty("nbf", out var odd) && odd.ValueKind != JsonValueKind.Null)
        {
            throw new TokenException("invalid_token", "The token's 'nbf' is not a number.");
        }
        if (iat > now + ClockLeewaySeconds || nbf > now + ClockLeewaySeconds)
        {
            throw new TokenException("token_not_yet_valid", "The token is not valid yet.");
        }
        if (string.IsNullOrEmpty(body.Text("sub")))
        {
            throw new TokenException("invalid_token", "The token has no 'sub'.");
        }
        var kid = head.Text("kid");
        if (string.IsNullOrEmpty(kid))
        {
            throw new TokenException("token_malformed", "The JWT header is missing 'kid'.");
        }
        var jwk = await discovery.KeyAsync(kid, cancel).ConfigureAwait(false);
        if (jwk.Text("alg") is { } keyAlg && keyAlg != alg || jwk.Text("use") is { } use && use != "sig")
        {
            throw new TokenException("invalid_key", "The signing key does not fit the token's algorithm.");
        }
        if (!Verify.Signature(alg, jwk, Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature))
        {
            throw new TokenException("invalid_signature", "The signature is not valid.");
        }
        return body;
    }
}
