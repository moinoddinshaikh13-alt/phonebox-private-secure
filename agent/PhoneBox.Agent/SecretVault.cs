using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;

namespace PhoneBox.Agent;

/// <summary>
/// PB-03: Encrypts secret configuration fields at rest using Windows DPAPI (CurrentUser scope).
/// Values written to config.json and config.json.bak are prefixed with "dpapi:".
/// Legacy plaintext values continue to load and are migrated transparently on the next save.
/// On non-Windows platforms, values remain behind owner-only file permissions (0600) until OS keychain integration is wired.
/// </summary>
public static class SecretVault
{
    public const string DpapiPrefix = "dpapi:";

    private static readonly HashSet<string> SecretPropertyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "token",
        "webhookToken",
        "password",
        "clientSecret",
        "apiKey",
        "accessCode",
        "secret",
        "accessToken",
        "refreshToken",
    };

    public static bool IsProtected(string? value) =>
        !string.IsNullOrEmpty(value) && value.StartsWith(DpapiPrefix, StringComparison.Ordinal);

    /// <summary>Protects a secret string for storage on disk (Windows DPAPI CurrentUser).</summary>
    public static string Protect(string value)
    {
        if (string.IsNullOrEmpty(value) || IsProtected(value)) return value;
#if WINDOWS
        var raw = Encoding.UTF8.GetBytes(value);
        var protectedBytes = DpapiProtect(raw);
        return DpapiPrefix + Convert.ToBase64String(protectedBytes);
#else
        return value;
#endif
    }

    /// <summary>Unprotects a stored secret string; returns legacy plaintext values unchanged.</summary>
    public static string Unprotect(string value)
    {
        if (!IsProtected(value)) return value;
#if WINDOWS
        var b64 = value[DpapiPrefix.Length..];
        var protectedBytes = Convert.FromBase64String(b64);
        var raw = DpapiUnprotect(protectedBytes);
        return Encoding.UTF8.GetString(raw);
#else
        return value;
#endif
    }

    /// <summary>Returns a copy of serialized AgentConfig JSON with known secret fields encrypted at rest.</summary>
    public static string ProtectConfigJson(string json)
    {
#if WINDOWS
        var root = JsonNode.Parse(json);
        if (root is null) return json;
        TransformNode(root, parentKey: null, protect: true);
        return root.ToJsonString(new System.Text.Json.JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        });
#else
        return json;
#endif
    }

    /// <summary>Returns a copy of on-disk AgentConfig JSON with any "dpapi:" secret fields decrypted in memory.</summary>
    public static string UnprotectConfigJson(string json)
    {
#if WINDOWS
        if (!json.Contains(DpapiPrefix, StringComparison.Ordinal)) return json;
        var root = JsonNode.Parse(json);
        if (root is null) return json;
        TransformNode(root, parentKey: null, protect: false);
        return root.ToJsonString();
#else
        return json;
#endif
    }

    private static void TransformNode(JsonNode node, string? parentKey, bool protect)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var key in obj.Select(kv => kv.Key).ToList())
                {
                    var child = obj[key];
                    if (child is null) continue;
                    if (child is JsonValue jv && jv.TryGetValue<string>(out var str) && !string.IsNullOrEmpty(str))
                    {
                        var isSecretField = SecretPropertyNames.Contains(key)
                            || (string.Equals(parentKey, "cameras", StringComparison.OrdinalIgnoreCase)
                                && string.Equals(key, "url", StringComparison.OrdinalIgnoreCase)
                                && (str.StartsWith("rtsp://", StringComparison.OrdinalIgnoreCase)
                                    || str.StartsWith("rtsps://", StringComparison.OrdinalIgnoreCase)
                                    || IsProtected(str)))
                            || (string.Equals(parentKey, "calendars", StringComparison.OrdinalIgnoreCase)
                                && string.Equals(key, "url", StringComparison.OrdinalIgnoreCase));
                        if (isSecretField)
                            obj[key] = protect ? Protect(str) : Unprotect(str);
                    }
                    else
                    {
                        TransformNode(child, key, protect);
                    }
                }
                break;
            case JsonArray arr:
                foreach (var item in arr)
                    if (item is not null) TransformNode(item, parentKey, protect);
                break;
        }
    }

#if WINDOWS
    private const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public nint pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        nint pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        nint ppszDataDescr,
        nint pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll")]
    private static extern nint LocalFree(nint hMem);

    private static byte[] DpapiProtect(byte[] data)
    {
        var input = AllocBlob(data);
        try
        {
            if (!CryptProtectData(ref input, "PhoneBox Secret", 0, 0, 0, CRYPTPROTECT_UI_FORBIDDEN, out var output))
                throw new InvalidOperationException($"DPAPI CryptProtectData failed (error {Marshal.GetLastWin32Error()})");
            return ReadAndFreeBlob(output);
        }
        finally
        {
            if (input.pbData != 0) Marshal.FreeHGlobal(input.pbData);
        }
    }

    private static byte[] DpapiUnprotect(byte[] data)
    {
        var input = AllocBlob(data);
        try
        {
            if (!CryptUnprotectData(ref input, 0, 0, 0, 0, CRYPTPROTECT_UI_FORBIDDEN, out var output))
                throw new InvalidOperationException($"DPAPI CryptUnprotectData failed (error {Marshal.GetLastWin32Error()})");
            return ReadAndFreeBlob(output);
        }
        finally
        {
            if (input.pbData != 0) Marshal.FreeHGlobal(input.pbData);
        }
    }

    private static DATA_BLOB AllocBlob(byte[] data)
    {
        var ptr = Marshal.AllocHGlobal(data.Length);
        Marshal.Copy(data, 0, ptr, data.Length);
        return new DATA_BLOB { cbData = data.Length, pbData = ptr };
    }

    private static byte[] ReadAndFreeBlob(DATA_BLOB blob)
    {
        try
        {
            var result = new byte[blob.cbData];
            Marshal.Copy(blob.pbData, result, 0, blob.cbData);
            return result;
        }
        finally
        {
            if (blob.pbData != 0) LocalFree(blob.pbData);
        }
    }
#endif
}
