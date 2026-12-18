using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace PhoneBox.Agent;

/// <summary>
/// Stores the AES vault key outside config.json: DPAPI CurrentUser on Windows, the login Keychain on macOS, and
/// Secret Service on Linux. Linux without secret-tool falls back to an owner-only key file so headless installations
/// continue to work; that fallback protects copied config files, not against another process running as the same user.
/// </summary>
internal static class PlatformSecretKeyStore
{
    private static readonly object Gate = new();
    private const string MacService = "PhoneBox Secret Vault";
    private const string MacAccount = "v1";

    internal static byte[] GetKey(bool create)
    {
        lock (Gate)
        {
            if (OperatingSystem.IsWindows()) return WindowsKey(create);
            if (OperatingSystem.IsMacOS()) return MacKey(create);
            return LinuxKey(create);
        }
    }

    private static byte[] WindowsKey(bool create)
    {
        var path = Path.Combine(AppPaths.ConfigDir, "secret-vault.dpapi");
        if (File.Exists(path))
        {
            var text = File.ReadAllText(path).Trim();
            if (!text.StartsWith("PBX-DPAPI-v1:", StringComparison.Ordinal))
                throw new CryptographicException("Unknown DPAPI key-file format.");
            var protectedBytes = Convert.FromBase64String(text["PBX-DPAPI-v1:".Length..]);
            var key = DpapiUnprotect(protectedBytes);
            if (key.Length != 32) throw new CryptographicException("Invalid DPAPI vault key length.");
            return key;
        }
        if (!create) throw new FileNotFoundException("The PhoneBox DPAPI vault key is missing.", path);
        var made = RandomNumberGenerator.GetBytes(32);
        Directory.CreateDirectory(AppPaths.ConfigDir);
        var temporary = path + ".tmp";
        try
        {
            AppPaths.WriteAllTextPrivate(temporary, "PBX-DPAPI-v1:" + Convert.ToBase64String(DpapiProtect(made)));
            File.Move(temporary, path, overwrite: false);
            return made;
        }
        catch (IOException) when (File.Exists(path))
        {
            // Another PhoneBox process created the per-user key first; use that stable value.
            return WindowsKey(create: false);
        }
        finally { try { File.Delete(temporary); } catch { } }
    }

    private static byte[] MacKey(bool create)
    {
        var fallback = Path.Combine(AppPaths.ConfigDir, "secret-vault.key");
        if (File.Exists(fallback)) return ReadFileKey(fallback);
        try
        {
            var found = FindMacKey();
            if (found is not null) return found;
            if (!create) throw new FileNotFoundException("The PhoneBox Keychain vault item is missing.");
            var made = RandomNumberGenerator.GetBytes(32);
            var status = AddMacKey(made);
            if (status == -25299) return FindMacKey() ?? throw new CryptographicException("The Keychain item appeared but could not be read.");
            if (status != 0) throw new CryptographicException($"Could not store the PhoneBox vault key in Keychain (OSStatus {status}).");
            return made;
        }
        catch (DllNotFoundException) when (create)
        {
            return WriteFileKey(fallback);
        }
        catch (EntryPointNotFoundException) when (create)
        {
            return WriteFileKey(fallback);
        }
    }

    private static byte[]? FindMacKey()
    {
        var service = Encoding.UTF8.GetBytes(MacService);
        var account = Encoding.UTF8.GetBytes(MacAccount);
        var status = SecKeychainFindGenericPassword(IntPtr.Zero, (uint)service.Length, service,
            (uint)account.Length, account, out var length, out var data, out var item);
        if (status == -25300) return null; // errSecItemNotFound
        if (status != 0) throw new CryptographicException($"Could not read the PhoneBox Keychain item (OSStatus {status}).");
        try
        {
            var key = new byte[length];
            Marshal.Copy(data, key, 0, checked((int)length));
            if (key.Length != 32) throw new CryptographicException("Invalid Keychain vault key length.");
            return key;
        }
        finally
        {
            if (data != IntPtr.Zero) SecKeychainItemFreeContent(IntPtr.Zero, data);
            if (item != IntPtr.Zero) CFRelease(item);
        }
    }

    private static int AddMacKey(byte[] key)
    {
        var service = Encoding.UTF8.GetBytes(MacService);
        var account = Encoding.UTF8.GetBytes(MacAccount);
        var status = SecKeychainAddGenericPassword(IntPtr.Zero, (uint)service.Length, service,
            (uint)account.Length, account, (uint)key.Length, key, out var item);
        if (item != IntPtr.Zero) CFRelease(item);
        return status;
    }

    private static byte[] LinuxKey(bool create)
    {
        var fallback = Path.Combine(AppPaths.ConfigDir, "secret-vault.key");
        if (File.Exists(fallback)) return ReadFileKey(fallback);

        if (!HasSecretTool())
        {
            if (!create) throw new FileNotFoundException("The PhoneBox Secret Service item is unavailable and no fallback key exists.");
            return WriteFileKey(fallback);
        }

        var lookup = RunSecretTool(["lookup", "application", "phonebox", "account", "master-key"]);
        if (lookup.ExitCode == 0 && TryDecodeKey(lookup.Stdout, out var existing)) return existing;
        if (!create) throw new CryptographicException("The PhoneBox Secret Service key could not be read.");

        var made = RandomNumberGenerator.GetBytes(32);
        var store = RunSecretTool(["store", "--label=PhoneBox Secret Vault", "application", "phonebox", "account", "master-key"],
            Convert.ToBase64String(made));
        if (store.ExitCode == 0)
        {
            var verify = RunSecretTool(["lookup", "application", "phonebox", "account", "master-key"]);
            if (verify.ExitCode == 0 && TryDecodeKey(verify.Stdout, out var saved)) return saved;
        }

        // First-time setup only: if Secret Service is not running or cannot be reached, use a private fallback key file.
        // Existing encrypted configs never take this path because GetKey(false) above fails closed.
        return WriteFileKey(fallback, made);
    }

    private static bool HasSecretTool()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo("secret-tool", "--version")
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
            });
            if (process is null) return false;
            if (!process.WaitForExit(1000)) { try { process.Kill(entireProcessTree: true); } catch { } }
            return true;
        }
        catch (Win32Exception) { return false; }
    }

    private static (int ExitCode, string Stdout) RunSecretTool(string[] args, string? stdin = null)
    {
        var psi = new ProcessStartInfo("secret-tool")
        {
            UseShellExecute = false, RedirectStandardInput = stdin is not null,
            RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true,
        };
        foreach (var arg in args) psi.ArgumentList.Add(arg);
        using var process = Process.Start(psi) ?? throw new InvalidOperationException("secret-tool did not start");
        if (stdin is not null)
        {
            process.StandardInput.Write(stdin);
            process.StandardInput.Close();
        }
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync(); // diagnostics may name the desktop keyring; never log them
        if (!process.WaitForExit(5000))
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException("Secret Service did not respond.");
        }
        _ = errors.GetAwaiter().GetResult();
        return (process.ExitCode, output.GetAwaiter().GetResult().Trim());
    }

    private static bool TryDecodeKey(string text, out byte[] key)
    {
        try
        {
            key = Convert.FromBase64String(text.Trim());
            if (key.Length == 32) return true;
        }
        catch (FormatException) { }
        key = [];
        return false;
    }

    private static bool _fallbackWarningWritten;

    private static byte[] ReadFileKey(string path)
    {
        if (!_fallbackWarningWritten)
        {
            _fallbackWarningWritten = true;
            Console.Error.WriteLine("PhoneBox: OS secret storage is unavailable; using an owner-only fallback key file. This does not protect against another process running as the same user or backups containing the entire config directory.");
        }
        var key = Convert.FromBase64String(File.ReadAllText(path).Trim());
        if (key.Length != 32) throw new CryptographicException("Invalid fallback vault key length.");
        AppPaths.RestrictToOwner(path);
        return key;
    }

    private static byte[] WriteFileKey(string path, byte[]? value = null)
    {
        Directory.CreateDirectory(AppPaths.ConfigDir);
        if (File.Exists(path)) return ReadFileKey(path);
        var key = value ?? RandomNumberGenerator.GetBytes(32);
        try
        {
            using var stream = AppPaths.CreateNewPrivate(path);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false));
            writer.Write(Convert.ToBase64String(key));
            writer.Flush();
            stream.Flush(true);
            return ReadFileKey(path);
        }
        catch (IOException) when (File.Exists(path)) { return ReadFileKey(path); }
    }

    private static byte[] DpapiProtect(byte[] input) => Dpapi(input, protect: true);
    private static byte[] DpapiUnprotect(byte[] input) => Dpapi(input, protect: false);

    private static byte[] Dpapi(byte[] input, bool protect)
    {
        var memory = Marshal.AllocHGlobal(input.Length);
        try
        {
            Marshal.Copy(input, 0, memory, input.Length);
            var source = new DataBlob { Length = input.Length, Data = memory };
            DataBlob output;
            IntPtr description = IntPtr.Zero;
            var ok = protect
                ? CryptProtectData(ref source, "PhoneBox secret vault", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output)
                : CryptUnprotectData(ref source, out description, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output);
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), "Windows could not access the current user's DPAPI vault.");
            try
            {
                var result = new byte[output.Length];
                Marshal.Copy(output.Data, result, 0, output.Length);
                return result;
            }
            finally
            {
                if (output.Data != IntPtr.Zero) LocalFree(output.Data);
                if (description != IntPtr.Zero) LocalFree(description);
            }
        }
        finally { Marshal.FreeHGlobal(memory); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob { public int Length; public IntPtr Data; }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref DataBlob input, string description, IntPtr entropy, IntPtr reserved,
        IntPtr prompt, uint flags, out DataBlob output);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref DataBlob input, out IntPtr description, IntPtr entropy, IntPtr reserved,
        IntPtr prompt, uint flags, out DataBlob output);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("/System/Library/Frameworks/Security.framework/Security", EntryPoint = "SecKeychainFindGenericPassword")]
    private static extern int SecKeychainFindGenericPassword(IntPtr keychain, uint serviceLength, byte[] service,
        uint accountLength, byte[] account, out uint passwordLength, out IntPtr passwordData, out IntPtr itemRef);

    [DllImport("/System/Library/Frameworks/Security.framework/Security", EntryPoint = "SecKeychainAddGenericPassword")]
    private static extern int SecKeychainAddGenericPassword(IntPtr keychain, uint serviceLength, byte[] service,
        uint accountLength, byte[] account, uint passwordLength, byte[] passwordData, out IntPtr itemRef);

    [DllImport("/System/Library/Frameworks/Security.framework/Security", EntryPoint = "SecKeychainItemFreeContent")]
    private static extern int SecKeychainItemFreeContent(IntPtr attributes, IntPtr data);

    [DllImport("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", EntryPoint = "CFRelease")]
    private static extern void CFRelease(IntPtr value);
}
