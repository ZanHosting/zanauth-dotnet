using System.Text.Json.Nodes;

namespace ZanAuth;

/// <summary>Obtains and caches machine-to-machine <c>client_credentials</c> tokens until shortly before expiry.</summary>
public sealed class MachineClient
{
    private const long RefreshBuffer = 30;

    private readonly string issuer;
    private readonly ClientAuth auth;
    private readonly Grant grant;
    private readonly ICache cache;
    private readonly Func<long> clock;
    private readonly SemaphoreSlim turn = new(1, 1);

    internal MachineClient(string issuer, ClientAuth auth, Grant grant, ICache cache, Func<long> clock) =>
        (this.issuer, this.auth, this.grant, this.cache, this.clock) = (issuer, auth, grant, cache, clock);

    /// <param name="scopes">Requested scopes; leave empty for all scopes assigned to the machine client.</param>
    /// <param name="resource">RFC 8707: the API's audience URN or resource URL, or null.</param>
    public async Task<AccessToken> TokenAsync(
        IEnumerable<string> scopes, string? resource = null, CancellationToken cancel = default)
    {
        if (!auth.Confidential)
        {
            throw new ConfigException("missing_credential", "A machine token needs a client secret or a private key.");
        }
        var scope = string.Join(' ', scopes.Where(name => name.Length > 0).Distinct().Order(StringComparer.Ordinal));
        var key = string.Join('\n', "machine", issuer, auth.ClientId, scope, resource ?? "");
        await turn.WaitAsync(cancel).ConfigureAwait(false);
        try
        {
            if (cache.Get(key) is { } kept && Json.Object(kept) is { } entry
                && entry.Text("token") is { } held && entry.Whole("expires_at") is { } ends && ends - RefreshBuffer > clock())
            {
                return new AccessToken
                {
                    Token = held, ExpiresAt = ends, TokenType = entry.Text("token_type") ?? "Bearer", Scope = entry.Text("scope"),
                };
            }
            var form = new Dictionary<string, string> { ["grant_type"] = "client_credentials" };
            if (scope.Length > 0)
            {
                form["scope"] = scope;
            }
            if (!string.IsNullOrEmpty(resource))
            {
                form["resource"] = resource;
            }
            var data = await grant.RequestAsync(form, cancel).ConfigureAwait(false);
            var token = new AccessToken
            {
                Token = data.Text("access_token")!,
                ExpiresAt = clock() + data.Whole("expires_in")!.Value,
                TokenType = data.Text("token_type") ?? "Bearer",
                Scope = data.Text("scope"),
            };
            cache.Set(key, new JsonObject
            {
                ["token"] = token.Token,
                ["expires_at"] = token.ExpiresAt,
                ["token_type"] = token.TokenType,
                ["scope"] = token.Scope,
            }.ToJsonString());
            return token;
        }
        finally
        {
            turn.Release();
        }
    }
}
