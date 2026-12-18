using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PhoneBox.Agent;

/// <summary>
/// Protects credentials embedded in config.json. The JSON shape and in-memory AgentConfig stay unchanged; only persisted
/// secret string values become authenticated ciphertext. Associated data binds each value to its field type without depending on collection order.
/// </summary>
internal sealed class SecretVault
{
    internal const string Prefix = "phonebox:secret:v1:";
    private readonly Func<bool, byte[]> _keyProvider;
    private readonly object _keyGate = new();
    private byte[]? _cachedKey;

    internal SecretVault(Func<bool, byte[]> keyProvider) => _keyProvider = keyProvider ?? throw new ArgumentNullException(nameof(keyProvider));

    // Load the OS-protected master key once per agent lifetime. Keychain services can lock after login; once the
    // agent has unlocked the key, in-memory use avoids repeated prompts while the process remains alive.
    private byte[] Key(bool create)
    {
        lock (_keyGate)
        {
            if (_cachedKey is { Length: 32 }) return _cachedKey;
            var key = _keyProvider(create);
            if (key.Length != 32) throw new SecretVaultException("The PhoneBox secret-vault key is invalid.");
            _cachedKey = key.ToArray();
            return _cachedKey;
        }
    }
    internal static SecretVault CreateDefault() => new(PlatformSecretKeyStore.GetKey);

    private static readonly (string Section, string Field)[] ObjectFields =
    [
        ("lan", "token"), ("lan", "webhookToken"),
        ("homeAssistant", "token"), ("obs", "password"), ("discord", "clientSecret"), ("steam", "apiKey"),
        ("controls", "spotifyToken"), ("controls", "spotifyRefreshToken"), ("controls", "plexToken"),
        ("photos", "immichKey"),
        ("mqtt", "password"), ("slack", "token"), ("ollama", "apiKey"), ("zai", "apiKey"),
        ("miniMax", "apiKey"), ("opencodeGo", "apiKey"), ("kimi", "apiKey"), ("jellyfin", "apiKey"),
        ("trello", "key"), ("trello", "token"),
    ];

    private static readonly (string Section, string Collection, string Field)[] NestedFields =
    [
        ("claude", "remoteMachines", "key"),
        ("cameras", "sources", "url"),
        ("klipper", "printers", "apiKey"),
        ("bambu", "printers", "accessCode"),
        ("octoPrint", "printers", "apiKey"),
        ("trueNas", "servers", "apiKey"),
        ("mail", "accounts", "password"),
        ("gitea", "servers", "token"),
    ];

    private static readonly (string Collection, string Field)[] RootArrayFields =
    [
        ("quotaAccounts", "apiKey"),
    ];

    /// <summary>Turns persisted ciphertext into the original JSON; NeedsMigration is true when non-empty plaintext secrets were found.</summary>
    internal (string Json, bool NeedsMigration) UnprotectConfig(string json)
    {
        var root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true })
            as JsonObject ?? throw new JsonException("The settings root must be an object.");
        var encrypted = false;
        var plaintext = false;
        var pending = new List<(JsonObject Owner, string Property, string Path, string Value)>();

        void Visit(JsonObject? owner, string property, string path)
        {
            if (owner is null) return;
            // Protect every case-insensitive duplicate too; System.Text.Json accepts case variants and a
            // plaintext duplicate must never survive beside an encrypted value.
            foreach (var pair in owner.ToList())
            {
                if (!pair.Key.Equals(property, StringComparison.OrdinalIgnoreCase)
                    || pair.Value is not JsonValue value || !value.TryGetValue<string>(out var text)
                    || string.IsNullOrEmpty(text)) continue;
                if (text.StartsWith(Prefix, StringComparison.Ordinal))
                {
                    encrypted = true;
                    pending.Add((owner, pair.Key, path, text));
                }
                else plaintext = true;
            }
        }

        foreach (var (section, field) in ObjectFields)
            foreach (var sectionObject in GetObjects(root, section))
                Visit(sectionObject, field, section + "." + field);

        foreach (var (section, collection, field) in NestedFields)
            foreach (var sectionObject in GetObjects(root, section))
                foreach (var items in GetArrays(sectionObject, collection))
                    for (var i = 0; i < items.Count; i++)
                        Visit(items[i] as JsonObject, field, $"{section}.{collection}[].{field}");

        foreach (var (collection, field) in RootArrayFields)
            foreach (var items in GetArrays(root, collection))
                for (var i = 0; i < items.Count; i++)
                    Visit(items[i] as JsonObject, field, $"{collection}[].{field}");

        if (encrypted)
        {
            byte[] key;
            try { key = Key(false); }
            catch (Exception ex) { throw new SecretVaultException("The PhoneBox secret-vault key is unavailable; stored settings were not changed.", ex); }
            if (key.Length != 32) throw new SecretVaultException("The PhoneBox secret-vault key is invalid.");
            foreach (var item in pending)
            {
                try { item.Owner[item.Property] = Decrypt(item.Value, item.Path, key); }
                catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
                { throw new SecretVaultException($"A stored secret could not be decrypted ({item.Path}); no settings were changed.", ex); }
            }
        }

        return (root.ToJsonString(ConfigStore.WriteOpts), plaintext);
    }

    /// <summary>Encrypts every non-empty secret string before config.json or its backup is written.</summary>
    internal string ProtectConfig(string json)
    {
        var root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true })
            as JsonObject ?? throw new JsonException("The settings root must be an object.");
        var pending = new List<(JsonObject Owner, string Property, string Path, string Value)>();

        void Visit(JsonObject? owner, string property, string path)
        {
            if (owner is null) return;
            foreach (var pair in owner.ToList())
            {
                if (!pair.Key.Equals(property, StringComparison.OrdinalIgnoreCase)
                    || pair.Value is not JsonValue value || !value.TryGetValue<string>(out var text)
                    || string.IsNullOrEmpty(text)) continue;
                if (text.StartsWith(Prefix, StringComparison.Ordinal))
                {
                    // Never persist an unvalidated value that merely resembles our ciphertext marker.
                    try { pending.Add((owner, pair.Key, path, Decrypt(text, path, Key(false)))); }
                    catch (Exception ex) when (ex is not SecretVaultException)
                    { throw new SecretVaultException($"A secret value could not be validated ({path}); no settings were written.", ex); }
                }
                else pending.Add((owner, pair.Key, path, text));
            }
        }

        foreach (var (section, field) in ObjectFields)
            foreach (var sectionObject in GetObjects(root, section))
                Visit(sectionObject, field, section + "." + field);
        foreach (var (section, collection, field) in NestedFields)
            foreach (var sectionObject in GetObjects(root, section))
                foreach (var items in GetArrays(sectionObject, collection))
                    for (var i = 0; i < items.Count; i++)
                        Visit(items[i] as JsonObject, field, $"{section}.{collection}[].{field}");
        foreach (var (collection, field) in RootArrayFields)
            foreach (var items in GetArrays(root, collection))
                for (var i = 0; i < items.Count; i++)
                    Visit(items[i] as JsonObject, field, $"{collection}[].{field}");

        if (pending.Count == 0) return root.ToJsonString(ConfigStore.WriteOpts);
        byte[] key;
        try { key = Key(true); }
        catch (Exception ex) { throw new SecretVaultException("PhoneBox could not access secure storage; secrets were not written.", ex); }
        if (key.Length != 32) throw new SecretVaultException("The PhoneBox secret-vault key is invalid.");

        foreach (var item in pending)
        {
            // An already encrypted value was decrypted above and is re-encrypted at its current path.
            item.Owner[item.Property] = Encrypt(item.Value, item.Path, key);
        }
        return root.ToJsonString(ConfigStore.WriteOpts);
    }

    private static string Encrypt(string value, string path, byte[] key)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plain = Encoding.UTF8.GetBytes(value);
        var cipher = new byte[plain.Length];
        var tag = new byte[16];
        using (var aes = new AesGcm(key, tag.Length))
            aes.Encrypt(nonce, plain, cipher, tag, Encoding.UTF8.GetBytes(path));
        var payload = new byte[nonce.Length + tag.Length + cipher.Length];
        Buffer.BlockCopy(nonce, 0, payload, 0, nonce.Length);
        Buffer.BlockCopy(tag, 0, payload, nonce.Length, tag.Length);
        Buffer.BlockCopy(cipher, 0, payload, nonce.Length + tag.Length, cipher.Length);
        CryptographicOperations.ZeroMemory(plain);
        return Prefix + Convert.ToBase64String(payload);
    }

    private static string Decrypt(string value, string path, byte[] key)
    {
        if (!value.StartsWith(Prefix, StringComparison.Ordinal)) throw new FormatException("Unknown secret format.");
        var payload = Convert.FromBase64String(value[Prefix.Length..]);
        if (payload.Length < 28) throw new FormatException("Secret payload is too short.");
        var nonce = payload.AsSpan(0, 12);
        var tag = payload.AsSpan(12, 16);
        var cipher = payload.AsSpan(28);
        var plain = new byte[cipher.Length];
        using (var aes = new AesGcm(key, 16))
            aes.Decrypt(nonce, cipher, tag, plain, Encoding.UTF8.GetBytes(path));
        try { return new UTF8Encoding(false, true).GetString(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static IEnumerable<JsonObject> GetObjects(JsonObject parent, string name)
    {
        foreach (var pair in parent)
            if (pair.Key.Equals(name, StringComparison.OrdinalIgnoreCase) && pair.Value is JsonObject value)
                yield return value;
    }

    private static IEnumerable<JsonArray> GetArrays(JsonObject parent, string name)
    {
        foreach (var pair in parent)
            if (pair.Key.Equals(name, StringComparison.OrdinalIgnoreCase) && pair.Value is JsonArray value)
                yield return value;
    }
}

internal sealed class SecretVaultException(string message, Exception? inner = null) : Exception(message, inner);
