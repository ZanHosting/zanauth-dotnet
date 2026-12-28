using System.Collections.Concurrent;

namespace ZanAuth;

/// <summary>
/// Stores discovery metadata, signing keys, and machine tokens as strings. Because anything that can
/// write here controls which keys tokens are verified against, keep this store private to your app.
/// </summary>
public interface ICache
{
    /// <summary>Returns the cached entry, or null if absent.</summary>
    string? Get(string key);

    void Set(string key, string value);
}

/// <summary>In-process cache used by default when no custom <see cref="ICache"/> is supplied.</summary>
public sealed class MemoryCache : ICache
{
    private readonly ConcurrentDictionary<string, string> entries = new();

    public string? Get(string key) => entries.GetValueOrDefault(key);

    public void Set(string key, string value) => entries[key] = value;
}
