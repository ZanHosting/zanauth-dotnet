using System.Text;
using System.Text.Json;

namespace ZanAuth;

internal sealed record Answer(int Status, byte[] Body, string? Location, string? RequestId);

/// <summary>Outbound HTTP helpers. Neither requests nor responses are logged.</summary>
internal sealed class Http(HttpMessageInvoker invoker, TimeSpan timeout)
{
    /// <summary>The handler does not follow redirects so tokens never leave the original host.</summary>
    public static HttpMessageHandler Handler() => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    };

    /// <summary>Returns true for HTTPS URLs, or local HTTP URLs when allowed.</summary>
    public static bool Secure(string url, bool allowLocal) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Host.Length > 0
        && (uri.Scheme == Uri.UriSchemeHttps
            || allowLocal && uri.Scheme == Uri.UriSchemeHttp && uri.Host is "localhost" or "127.0.0.1" or "[::1]");

    public async Task<Answer> SendAsync(
        string method, string url, IEnumerable<KeyValuePair<string, string>> headers, byte[]? body, string? contentType,
        int limit, CancellationToken cancel)
    {
        if (!Secure(url, true))
        {
            throw new ConfigException("invalid_config", "ZanAuth is only asked over https (http only on this machine).");
        }
        using var request = new HttpRequestMessage(new HttpMethod(method), url);
        request.Headers.TryAddWithoutValidation("User-Agent", "zanauth-dotnet/" + Client.Version);
        request.Headers.TryAddWithoutValidation("Accept", "application/json");
        if (body is not null)
        {
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        }
        foreach (var (name, value) in headers)
        {
            if (!request.Headers.TryAddWithoutValidation(name, value))
            {
                throw new ConfigException("invalid_config", $"The header {name} cannot be sent.");
            }
        }
        // Single deadline covering the entire response, not individual reads.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        deadline.CancelAfter(timeout);
        try
        {
            using var response = await invoker.SendAsync(request, deadline.Token).ConfigureAwait(false);
            var status = (int)response.StatusCode;
            var requestId = Header(response, "x-request-id") ?? Header(response, "x-zan-request-id") ?? Header(response, "request-id");
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
            var read = new MemoryStream();
            var chunk = new byte[8192];
            int got;
            while ((got = await stream.ReadAsync(chunk, deadline.Token).ConfigureAwait(false)) > 0)
            {
                if (read.Length + got > limit)
                {
                    throw new HttpException("http_error", "ZanAuth's answer is too large.", status, requestId);
                }
                read.Write(chunk, 0, got);
            }
            return new Answer(status, read.ToArray(), response.Headers.Location?.OriginalString, requestId);
        }
        catch (Exception error) when (error is HttpRequestException or IOException or OperationCanceledException)
        {
            cancel.ThrowIfCancellationRequested();
            // Omit the underlying cause because it may contain header values.
            throw new HttpException("network_error", $"Could not reach ZanAuth ({error.GetType().Name}).");
        }
    }

    private static string? Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) ? values.FirstOrDefault() : null;

    public static string Form(IEnumerable<KeyValuePair<string, string>> fields) =>
        string.Join("&", fields.Select(field => Uri.EscapeDataString(field.Key) + "=" + Uri.EscapeDataString(field.Value)));

    public static string WithQuery(string url, IEnumerable<KeyValuePair<string, string>> fields) =>
        url + (url.Contains('?') ? "&" : "?") + Form(fields);

    /// <summary>Fetches a JSON object from discovery, JWKS, token, or introspection endpoints.</summary>
    public async Task<JsonElement> JsonAsync(
        string method, string url, IEnumerable<KeyValuePair<string, string>> headers, IDictionary<string, string>? form,
        CancellationToken cancel)
    {
        var body = form is null ? null : Encoding.ASCII.GetBytes(Form(form));
        var answer = await SendAsync(method, url, headers, body, "application/x-www-form-urlencoded", 1 << 20, cancel).ConfigureAwait(false);
        var data = Json.Object(answer.Body);
        if (answer.Status is < 200 or > 299)
        {
            var error = data?.Text("error");
            var message = data?.Text("error_description") ?? $"HTTP {answer.Status} from ZanAuth.";
            throw new HttpException(error is null ? "http_error" : "oauth_error", message, answer.Status, answer.RequestId, error);
        }
        return data ?? throw new HttpException("http_error", "ZanAuth returned no JSON object.", answer.Status, answer.RequestId);
    }
}
