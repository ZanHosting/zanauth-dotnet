using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ZanAuth;

/// <summary>
/// Caches discovery metadata and JWKS keys for at most 10 minutes so keys removed from ZanAuth stop
/// being accepted promptly. A failed fetch keeps serving the cached copy until 24 hours after its last good
/// read, and retries after a one-minute cooldown. An unknown <c>kid</c> triggers an early JWKS refetch,
/// also rate-limited to once per minute.
/// Only one caller fetches at a time; concurrent callers use the cached copy and wait only when no usable
/// value is cached.
/// </summary>
internal sealed class Discovery(string issuer, Http http, ICache cache, Func<long> clock)
{
    private const long MaxAge = 600;
    private const long Retry = 60;
    // A copy this long after its last good read counts as missing.
    private const long Kept = 86400;
    private readonly ConcurrentDictionary<string, SemaphoreSlim> locks = new();

    public Task<JsonElement> DocumentAsync(CancellationToken cancel) => CachedAsync("discovery", ReadDocumentAsync, false, cancel);

    public async Task<string> EndpointAsync(string name, CancellationToken cancel) =>
        (await DocumentAsync(cancel).ConfigureAwait(false)).Text(name)
        ?? throw new TokenException("discovery_failed", $"The discovery document is missing {name}.");

    public async Task<JsonElement> KeyAsync(string kid, CancellationToken cancel)
    {
        foreach (var early in new[] { false, true })
        {
            var keys = await CachedAsync("jwks", ReadKeysAsync, early, cancel).ConfigureAwait(false);
            foreach (var key in keys.GetProperty("keys").EnumerateArray())
            {
                if (key.ValueKind == JsonValueKind.Object && key.Text("kid") == kid)
                {
                    return key;
                }
            }
        }
        throw new TokenException("unknown_key_id", "No signing key has this kid.");
    }

    private JsonObject Entry(string key)
    {
        var text = cache.Get(key);
        return text is not null && Json.Object(text) is { } found ? JsonObject.Create(found)! : [];
    }

    private static JsonElement? Value(JsonObject entry) =>
        entry["value"] is JsonObject value ? Json.Object(value.ToJsonString()) : null;

    private bool Usable(JsonObject entry) => clock() - Number(entry, "read_at") < Kept;

    private bool Fresh(JsonObject entry)
    {
        var age = clock() - Number(entry, "read_at");
        return age is >= 0 and < MaxAge;
    }

    private static long Number(JsonObject entry, string name) =>
        entry[name] is JsonValue value && value.TryGetValue(out long number) ? number : 0;

    private async Task<JsonElement> CachedAsync(
        string name, Func<CancellationToken, Task<JsonElement>> read, bool early, CancellationToken cancel)
    {
        var key = name + "\n" + issuer;
        var entry = Entry(key);
        var value = Value(entry);
        if (!early && value is not null && Fresh(entry))
        {
            return value.Value;
        }
        var turn = locks.GetOrAdd(key, _ => new SemaphoreSlim(1, 1));
        if (value is null || !Usable(entry) || early)
        {
            await turn.WaitAsync(cancel).ConfigureAwait(false);
        }
        else if (!await turn.WaitAsync(0, cancel).ConfigureAwait(false))
        {
            return value.Value;
        }
        try
        {
            entry = Entry(key);
            var now = clock();
            if ((early || Value(entry) is null || !Fresh(entry)) && now - Number(entry, "tried_at") >= Retry)
            {
                entry["tried_at"] = now;
                // Record the attempt before fetching so a slow or failing issuer is only queried once.
                cache.Set(key, entry.ToJsonString());
                try
                {
                    var fetched = await read(cancel).ConfigureAwait(false);
                    entry = new JsonObject { ["value"] = JsonObject.Create(fetched), ["read_at"] = now, ["tried_at"] = now };
                }
                catch (ZanAuthException error)
                {
                    entry["error"] = new JsonObject
                    {
                        ["http"] = error is HttpException,
                        ["code"] = error.Code,
                        ["message"] = error.Message,
                        ["status"] = error.Status,
                        ["request_id"] = error.RequestId,
                    };
                }
                cache.Set(key, entry.ToJsonString());
            }
            return (Usable(entry) ? Value(entry) : null) ?? throw Failure(entry);
        }
        finally
        {
            turn.Release();
        }
    }

    private static ZanAuthException Failure(JsonObject entry)
    {
        if (entry["error"] is not JsonObject kept || Json.Object(kept.ToJsonString()) is not { } error)
        {
            return new HttpException("network_error", "Could not reach ZanAuth.");
        }
        var code = error.Text("code")!;
        var message = error.Text("message")!;
        var status = (int?)error.Whole("status");
        return error.GetProperty("http").ValueKind == JsonValueKind.True
            ? new HttpException(code, message, status, error.Text("request_id"))
            : new TokenException(code, message, status, error.Text("request_id"));
    }

    private async Task<JsonElement> ReadDocumentAsync(CancellationToken cancel)
    {
        var document = await http.JsonAsync("GET", issuer + "/.well-known/openid-configuration", [], null, cancel).ConfigureAwait(false);
        if (document.Text("issuer") != issuer)
        {
            throw new TokenException("discovery_failed", "The discovery document names another issuer.");
        }
        // Allow plain HTTP only when the configured issuer itself uses local HTTP.
        var local = issuer.StartsWith("http://", StringComparison.Ordinal);
        foreach (var member in document.EnumerateObject())
        {
            if ((member.Name.EndsWith("_endpoint", StringComparison.Ordinal) || member.Name == "jwks_uri")
                && !(member.Value.ValueKind == JsonValueKind.String && Http.Secure(member.Value.GetString()!, local)))
            {
                throw new TokenException("discovery_failed", $"The discovery document's {member.Name} is not an https address.");
            }
        }
        return document;
    }

    private async Task<JsonElement> ReadKeysAsync(CancellationToken cancel)
    {
        var endpoint = await EndpointAsync("jwks_uri", cancel).ConfigureAwait(false);
        var keys = await http.JsonAsync("GET", endpoint, [], null, cancel).ConfigureAwait(false);
        return keys.TryGetProperty("keys", out var list) && list.ValueKind == JsonValueKind.Array
            ? keys
            : throw new TokenException("jwks_failed", "The JWKS has no list of keys.");
    }
}
