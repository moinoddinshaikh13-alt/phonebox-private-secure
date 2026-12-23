using System.Net;
using Microsoft.AspNetCore.Http;
using PhoneBox.Agent;
using Xunit;

public sealed class PrivateSecureTests
{
    [Fact]
    public void RequestGateDetectsProxyForwardingHeaders()
    {
        var clean = new HeaderDictionary { ["Host"] = "127.0.0.1:8765" };
        Assert.False(RequestGate.IsProxied(clean));

        foreach (var header in new[] { "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP" })
        {
            var proxied = new HeaderDictionary { [header] = "203.0.113.10" };
            Assert.True(RequestGate.IsProxied(proxied), $"Expected {header} to be detected as proxied");
        }
    }

    [Fact]
    public void RequestGateLoopbackCheckAllowsOnlyLoopbackOrNull()
    {
        Assert.True(RequestGate.IsLoopback(null));
        Assert.True(RequestGate.IsLoopback(IPAddress.Loopback));
        Assert.True(RequestGate.IsLoopback(IPAddress.IPv6Loopback));
        Assert.True(RequestGate.IsLoopback(IPAddress.Loopback.MapToIPv6()));

        Assert.False(RequestGate.IsLoopback(IPAddress.Parse("192.168.1.50")));
        Assert.False(RequestGate.IsLoopback(IPAddress.Parse("203.0.113.10")));
    }

    [Fact]
    public void SecretVaultUnprotectPassesLegacyPlaintextThrough()
    {
        Assert.False(SecretVault.IsProtected("legacy-token-123"));
        Assert.Equal("legacy-token-123", SecretVault.Unprotect("legacy-token-123"));
        Assert.Equal("", SecretVault.Protect(""));
    }

    [Fact]
    public void SecretVaultConfigJsonRoundTripsWithoutTouchingNonSecrets()
    {
        const string input = """
            {
              "port": 8765,
              "lan": { "enabled": true, "token": "super-secret-wifi-token", "webhookToken": "hook-secret" },
              "cameras": [{ "name": "Front", "url": "rtsp://admin:pass@192.168.1.20:554/stream" }],
              "shortcuts": [{ "id": "term", "label": "Terminal", "cmd": "wt.exe" }]
            }
            """;

        var onDisk = SecretVault.ProtectConfigJson(input);
        var restored = SecretVault.UnprotectConfigJson(onDisk);

        Assert.Contains("\"port\": 8765", restored);
        Assert.Contains("super-secret-wifi-token", restored);
        Assert.Contains("hook-secret", restored);
        Assert.Contains("rtsp://admin:pass@192.168.1.20:554/stream", restored);
        Assert.Contains("Terminal", restored);

#if WINDOWS
        Assert.DoesNotContain("super-secret-wifi-token", onDisk);
        Assert.DoesNotContain("hook-secret", onDisk);
        Assert.DoesNotContain("rtsp://admin:pass@192.168.1.20:554/stream", onDisk);
        Assert.Contains(SecretVault.DpapiPrefix, onDisk);
#endif
    }
}
