using System.Text.Json;
using ZanAuth.Management;

namespace ZanAuth;

/// <summary>Configuration options for a <see cref="Client"/>. Public apps omit both secret and key.</summary>
public sealed record ClientOptions
{
    public string? ClientSecret { get; init; }
    public PrivateKey? PrivateKey { get; init; }
    public ICache? Cache { get; init; }
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(15);
    public string ApiUrl { get; init; } = "https://zanauth.com";

    /// <summary>Bearer token provider for <c>Api</c> calls. If omitted, the client uses its own machine token.</summary>
    public Func<CancellationToken, Task<string>>? ApiToken { get; init; }

    /// <summary>Clock returning the current time in Unix seconds.</summary>
    public Func<long>? Clock { get; init; }

    /// <summary>
    /// Custom HTTP transport, such as an application proxy. It must not follow redirects, or a bearer
    /// token could be forwarded to another host.
    /// </summary>
    public HttpMessageHandler? Handler { get; init; }

    public override string ToString() => $"ClientOptions {{ ApiUrl = {ApiUrl}, Timeout = {Timeout} }}";
}

/// <summary>Thread-safe client for a single ZanAuth issuer.</summary>
public sealed class Client
{
    public const string Version = "2026.12.2";

    public SignInClient SignIn { get; }
    public SessionClient Session { get; }
    public SignOutClient SignOut { get; }
    public TokensClient Tokens { get; }
    public RequestClient Request { get; }
    public MachineClient Machine { get; }
    public AccountClient Account { get; }

    /// <summary>Customer-area API client.</summary>
    public ApiClient Api { get; }

    public Client(string issuer, string clientId, ClientOptions? options = null)
    {
        options ??= new ClientOptions();
        // Compared strictly against `iss`, so keep it exactly as configured.
        if (issuer is null || !Http.Secure(issuer, true) || issuer.EndsWith('/') || issuer.Contains('?') || issuer.Contains('#'))
        {
            throw new ConfigException("invalid_config", "The issuer is an https URL without a trailing slash (http only on this machine).");
        }
        if (string.IsNullOrEmpty(clientId))
        {
            throw new ConfigException("invalid_config", "clientId is empty.");
        }
        var clock = options.Clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var cache = options.Cache ?? new MemoryCache();
        var http = new Http(new HttpMessageInvoker(options.Handler ?? Http.Handler()), options.Timeout);
        var auth = new ClientAuth(clientId, options.ClientSecret, options.PrivateKey, clock);
        var discovery = new Discovery(issuer, http, cache, clock);
        var grant = new Grant(discovery, auth, http);
        Tokens = new TokensClient(issuer, auth, discovery, http, clock);
        SignIn = new SignInClient(issuer, auth, discovery, grant, Tokens, clock);
        Session = new SessionClient(grant, Tokens, clock, !auth.Confidential);
        SignOut = new SignOutClient(issuer, clientId, discovery);
        Request = new RequestClient(Tokens, Session, auth);
        Machine = new MachineClient(issuer, auth, grant, cache, clock);
        Account = new AccountClient(discovery, http);
        var apiUrl = options.ApiUrl;
        var token = options.ApiToken ?? (async cancel => (await Machine.TokenAsync([], apiUrl, cancel).ConfigureAwait(false)).Token);
        Api = new ApiClient(new ApiTransport(apiUrl, token, http));
    }
}

/// <summary>Builds the end-session URL to redirect a user to for sign-out.</summary>
public sealed class SignOutClient
{
    private readonly string issuer;
    private readonly string clientId;
    private readonly Discovery discovery;

    internal SignOutClient(string issuer, string clientId, Discovery discovery) =>
        (this.issuer, this.clientId, this.discovery) = (issuer, clientId, discovery);

    /// <summary>Builds ZanAuth's end-session URL with <c>client_id</c>, plus <c>id_token_hint</c> when the session includes an ID token (public apps) to skip the confirmation prompt.</summary>
    public async Task<string> UrlAsync(Session? session = null, string? returnTo = null, CancellationToken cancel = default)
    {
        var endpoint = await discovery.EndpointAsync("end_session_endpoint", cancel).ConfigureAwait(false);
        var fields = new Dictionary<string, string> { ["client_id"] = clientId };
        if (!string.IsNullOrEmpty(returnTo))
        {
            fields["post_logout_redirect_uri"] = returnTo;
        }
        if (!string.IsNullOrEmpty(session?.IdToken) && session.Issuer == issuer)
        {
            fields["id_token_hint"] = session.IdToken;
        }
        return Http.WithQuery(endpoint, fields);
    }
}

/// <summary>Hosted account page, userinfo, and account API calls.</summary>
/// <remarks>Account API calls require an account token—a token issued to a program for its own account
/// using its own credentials, never an organization API key or a user's sign-in token. Obtain one with <c>client.Machine.TokenAsync([], await client.Account.UrlAsync())</c>.</remarks>
public sealed class AccountClient : AccountApi
{
    private readonly Discovery discovery;
    private readonly Http http;

    internal AccountClient(Discovery discovery, Http http)
        : base(accountToken =>
        {
            var token = Given(accountToken);
            return new ApiTransport(
                cancel => discovery.EndpointAsync("za_account_endpoint", cancel), _ => Task.FromResult(token), http);
        })
    {
        this.discovery = discovery;
        this.http = http;
    }

    public Task<string> UrlAsync(CancellationToken cancel = default) => discovery.EndpointAsync("za_account_endpoint", cancel);

    /// <summary>Returns the claims about the user represented by the given access token.</summary>
    public async Task<JsonElement> UserinfoAsync(string accessToken, CancellationToken cancel = default)
    {
        var headers = new Dictionary<string, string> { ["Authorization"] = "Bearer " + Given(accessToken) };
        var endpoint = await discovery.EndpointAsync("userinfo_endpoint", cancel).ConfigureAwait(false);
        return await http.JsonAsync("GET", endpoint, headers, null, cancel).ConfigureAwait(false);
    }

    private static string Given(string token) =>
        string.IsNullOrEmpty(token)
            ? throw new ConfigException("missing_credential", "This call needs a token.")
            : token;
}
