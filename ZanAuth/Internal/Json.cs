using System.Buffers.Text;
using System.Text.Json;

namespace ZanAuth;

internal static class Json
{
    private static readonly JsonDocumentOptions Strict = new() { AllowDuplicateProperties = false };

    /// <summary>Returns the parsed JSON object, or null if the input is not a JSON object.</summary>
    public static JsonElement? Object(ReadOnlyMemory<byte> utf8)
    {
        var value = Value(utf8);
        return value is { ValueKind: JsonValueKind.Object } ? value : null;
    }

    public static JsonElement? Object(string text) => Object(System.Text.Encoding.UTF8.GetBytes(text));

    public static JsonElement? Value(ReadOnlyMemory<byte> utf8)
    {
        try
        {
            using var document = JsonDocument.Parse(utf8, Strict);
            // The parser accepts half a surrogate pair, such as "\ud800", and only reading it throws.
            Read(document.RootElement);
            return document.RootElement.Clone();
        }
        catch (Exception error) when (error is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>Reads every name and string once, so that none can throw later.</summary>
    private static void Read(JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                _ = value.GetString();
                break;
            case JsonValueKind.Array:
                foreach (var one in value.EnumerateArray())
                {
                    Read(one);
                }
                break;
            case JsonValueKind.Object:
                foreach (var member in value.EnumerateObject())
                {
                    _ = member.Name;
                    Read(member.Value);
                }
                break;
        }
    }

    public static string? Text(this JsonElement from, string name) =>
        from.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    /// <summary>Reads an integer value, or returns null.</summary>
    public static long? Whole(this JsonElement from, string name) =>
        from.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number)
            ? number
            : null;

    /// <summary>Reads a string or string array claim, such as <c>aud</c>.</summary>
    public static IReadOnlyList<string> Strings(this JsonElement from, string name)
    {
        if (!from.TryGetProperty(name, out var value))
        {
            return [];
        }
        return value.ValueKind switch
        {
            JsonValueKind.String => [value.GetString()!],
            JsonValueKind.Array => [.. value.EnumerateArray().Where(one => one.ValueKind == JsonValueKind.String).Select(one => one.GetString()!)],
            _ => [],
        };
    }

    public static string ToBase64Url(ReadOnlySpan<byte> bytes) => Base64Url.EncodeToString(bytes);

    /// <summary>Decodes unpadded base64url, or returns null if invalid.</summary>
    public static byte[]? FromBase64Url(string text)
    {
        if (text.Length % 4 == 1 || text.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_'))
        {
            return null;
        }
        try
        {
            return Base64Url.DecodeFromChars(text);
        }
        catch (FormatException)
        {
            // The last character may carry bits no byte takes, as in "def": the decoder throws for that too.
            return null;
        }
    }
}
