using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ZanAuth.Management;

/// <summary>Generated API request options for a single <c>Api</c> call.</summary>
public sealed record CallOptions
{
    /// <summary>Sent with a write; the SDK makes one when null.</summary>
    public string? IdempotencyKey { get; init; }

    /// <summary>Optional query parameters by name.</summary>
    public IReadOnlyDictionary<string, string?>? Query { get; init; }
}

/// <summary>Hand-written helpers for <c>client.Api</c> that send generated requests to ZanAuth.</summary>
internal sealed class ApiTransport
{
    private const int MaxBytes = 8 << 20;

    private readonly Func<CancellationToken, Task<string>> home;
    private readonly Func<CancellationToken, Task<string>> token;
    private readonly Http http;

    public ApiTransport(string apiUrl, Func<CancellationToken, Task<string>> token, Http http)
    {
        var origin = apiUrl.TrimEnd('/');
        home = _ => Task.FromResult(origin);
        this.token = token;
        this.http = http;
        if (!Http.Secure(origin, true))
        {
            throw new ConfigException("invalid_config", "The API address is an https URL (http only on this machine).");
        }
    }

    /// <summary>Creates a route helper for an endpoint discovered via OIDC discovery (already verified as HTTPS).</summary>
    public ApiTransport(Func<CancellationToken, Task<string>> home, Func<CancellationToken, Task<string>> token, Http http)
    {
        this.home = home;
        this.token = token;
        this.http = http;
    }

    /// <summary>Escapes a path segment and rejects values that could traverse to another route.</summary>
    public static string Segment(string value) =>
        value is null or "" or "." or ".."
            ? throw new ConfigException("invalid_config", "An id in the path is empty or not an id.")
            : Uri.EscapeDataString(value);

    public async Task<JsonElement?> RequestAsync(
        string method, string path, object? body, CallOptions? options, bool read, CancellationToken cancel,
        (string Name, string Value)[]? needed = null)
    {
        var url = (await home(cancel).ConfigureAwait(false)).TrimEnd('/') + path;
        var asked = (options?.Query?.Where(one => one.Value is not null).Select(one => KeyValuePair.Create(one.Key, one.Value!)) ?? [])
            .Concat(needed?.Select(one => KeyValuePair.Create(one.Name, one.Value)) ?? []).ToList();
        if (asked is { Count: > 0 })
        {
            url = Http.WithQuery(url, asked);
        }
        var json = body is null ? null : JsonSerializer.SerializeToUtf8Bytes(body);
        var idempotency = method == "GET" || read ? null : options?.IdempotencyKey ?? Guid.NewGuid().ToString();
        return await SendAsync(method, url, json, idempotency, true, cancel).ConfigureAwait(false);
    }

    /// <summary>Lazily yields every row from a paginated search, one page at a time.</summary>
    public async IAsyncEnumerable<JsonElement> PagesAsync(
        string path, object? body, CallOptions? options = null, [EnumeratorCancellation] CancellationToken cancel = default)
    {
        var asked = body is null ? [] : JsonSerializer.SerializeToNode(body) as JsonObject
            ?? throw new ConfigException("invalid_config", "A search's body is an object.");
        long? page = asked["page"] is JsonValue given && given.TryGetValue(out long first) ? first : 1;
        while (page is { } current)
        {
            var one = (JsonObject)asked.DeepClone();
            one["page"] = current;
            var answer = await RequestAsync("POST", path, one, options, true, cancel).ConfigureAwait(false);
            if (answer is not { ValueKind: JsonValueKind.Object } found
                || !found.TryGetProperty("rows", out var rows) || rows.ValueKind != JsonValueKind.Array)
            {
                throw new HttpException("http_error", "ZanAuth's search answered no rows.");
            }
            foreach (var row in rows.EnumerateArray())
            {
                yield return row;
            }
            var next = found.TryGetProperty("pagination", out var pagination) && pagination.ValueKind == JsonValueKind.Object
                ? pagination.Whole("next_page")
                : null;
            page = next > current ? next : null;
        }
    }

    private async Task<JsonElement?> SendAsync(
        string method, string url, byte[]? body, string? idempotency, bool follow, CancellationToken cancel)
    {
        var headers = new Dictionary<string, string> { ["Authorization"] = "Bearer " + await token(cancel).ConfigureAwait(false) };
        if (idempotency is not null)
        {
            headers["Idempotency-Key"] = idempotency;
        }
        var answer = await http.SendAsync(method, url, headers, body, "application/json", MaxBytes, cancel).ConfigureAwait(false);
        var status = answer.Status;
        var location = answer.Location is { } moved && Uri.TryCreate(new Uri(url), moved, out var full) ? full : null;
        if (status is >= 200 and <= 299)
        {
            if (status == 204)
            {
                return null;
            }
            if (answer.Body.Length == 0)
            {
                // Create responses have no body, only the Location header of the new resource.
                if (location is null)
                {
                    return null;
                }
                var id = location.AbsolutePath.TrimEnd('/').Split('/')[^1];
                return JsonSerializer.SerializeToElement(new { id, location = location.AbsoluteUri });
            }
            return Json.Value(answer.Body)
                ?? throw new HttpException("http_error", "ZanAuth returned a non-JSON response.", status, answer.RequestId);
        }
        if (status == 303 && location is not null)
        {
            return JsonSerializer.SerializeToElement(new { location = location.AbsoluteUri });
        }
        // Follow the redirect manually so the bearer token never leaves ZanAuth's host.
        if (status == 307 && location is not null && follow
            && location.GetLeftPart(UriPartial.Authority) == new Uri(url).GetLeftPart(UriPartial.Authority))
        {
            return await SendAsync(method, location.AbsoluteUri, body, idempotency, false, cancel).ConfigureAwait(false);
        }
        var problem = Json.Object(answer.Body);
        var message = problem?.Text("detail") ?? problem?.Text("error_description") ?? problem?.Text("title")
            ?? $"HTTP {status} from ZanAuth.";
        if (status == 422 && problem is { } refused && refused.TryGetProperty("errors", out var errors))
        {
            message = WithFields(message, errors);
        }
        throw new HttpException("http_error", message, status, answer.RequestId, null, problem);
    }

    // A refused input's message goes on to name each field and say what is wrong with it, the first ten of them.
    private static string WithFields(string message, JsonElement errors)
    {
        var fields = new List<string>();
        if (errors.ValueKind == JsonValueKind.Object)
        {
            foreach (var part in errors.EnumerateObject())
            {
                if (part.Name == "body")
                {
                    BodyFields(part.Value, "", fields);
                }
                else if (part.Name == "parameters" && part.Value.ValueKind == JsonValueKind.Array)
                {
                    foreach (var one in part.Value.EnumerateArray())
                    {
                        AddField(fields, one.TryGetProperty("name", out var name) ? name.ToString() : "", one);
                    }
                }
            }
        }
        if (fields.Count == 0)
        {
            return message;
        }
        var more = fields.Count > 10 ? $"; and {fields.Count - 10} more." : "";
        return $"{message} {string.Join("; ", fields.Take(10))}{more}";
    }

    private static void BodyFields(JsonElement node, string path, List<string> fields)
    {
        if (node.ValueKind != JsonValueKind.Object)
        {
            return;
        }
        AddField(fields, path, node);
        if (node.TryGetProperty("children", out var children) && children.ValueKind == JsonValueKind.Object)
        {
            foreach (var child in children.EnumerateObject())
            {
                BodyFields(child.Value, path.Length == 0 ? child.Name : $"{path}.{child.Name}", fields);
            }
        }
    }

    private static void AddField(List<string> fields, string name, JsonElement node)
    {
        if (node.TryGetProperty("messages", out var messages) && messages.ValueKind == JsonValueKind.Array && messages.GetArrayLength() > 0)
        {
            var text = string.Join(" ", messages.EnumerateArray().Select(one => one.ToString()));
            fields.Add(name.Length == 0 ? text : $"{name}: {text}");
        }
    }
}
