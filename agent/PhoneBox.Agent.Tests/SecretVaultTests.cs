using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using PhoneBox.Agent;
using Xunit;

public sealed class SecretVaultTests
{
    private static SecretVault Vault(byte marker = 7)
    {
        var key = Enumerable.Range(0, 32).Select(i => (byte)(i + marker)).ToArray();
        return new SecretVault(_ => key);
    }

    [Fact]
    public void EveryKnownSecretFieldIsEncryptedAndRoundTripsWithoutChangingTheJsonShape()
    {
        const string json = """
        {
          // top-level secrets
          "lan": { "token": "wifi-secret", "webhookToken": "webhook-secret" },
          "homeAssistant": { "token": "ha-secret" },
          "obs": { "password": "obs-secret" },
          "discord": { "clientSecret": "discord-secret" },
          "steam": { "apiKey": "steam-secret" },
          "controls": { "spotifyToken": "spotify-secret", "spotifyRefreshToken": "spotify-refresh-secret", "plexToken": "plex-secret" },
          "photos": { "immichKey": "immich-secret" },
          "mqtt": { "password": "mqtt-secret" },
          "slack": { "token": "slack-secret" },
          "ollama": { "apiKey": "ollama-secret" },
          "zai": { "apiKey": "zai-secret" },
          "miniMax": { "apiKey": "minimax-secret" },
          "opencodeGo": { "apiKey": "opencode-secret" },
          "kimi": { "apiKey": "kimi-secret" },
          "jellyfin": { "apiKey": "jellyfin-secret" },
          "trello": { "key": "trello-key-secret", "token": "trello-token-secret" },
          "gitea": { "servers": [{ "token": "gitea-secret" }] },
          "claude": { "remoteMachines": [{ "key": "claude-machine-secret" }] },
          "cameras": { "sources": [{ "url": "rtsp://admin:camera-secret@192.168.1.5/live" }] },
          "klipper": { "printers": [{ "apiKey": "klipper-secret" }] },
          "bambu": { "printers": [{ "accessCode": "bambu-secret" }] },
          "octoPrint": { "printers": [{ "apiKey": "octoprint-secret" }] },
          "trueNas": { "servers": [{ "apiKey": "truenas-secret" }] },
          "mail": { "accounts": [{ "password": "mail-secret" }] },
          "quotaAccounts": [{ "apiKey": "quota-secret" }]
        }
        """;
        var vault = Vault();
        var encrypted = vault.ProtectConfig(json);

        Assert.Contains(SecretVault.Prefix, encrypted);
        foreach (var secret in new[]
        {
            "wifi-secret", "webhook-secret", "ha-secret", "obs-secret", "discord-secret", "steam-secret",
            "spotify-secret", "spotify-refresh-secret", "plex-secret", "immich-secret", "mqtt-secret", "slack-secret",
            "ollama-secret", "zai-secret", "minimax-secret", "opencode-secret", "kimi-secret", "jellyfin-secret",
            "trello-key-secret", "trello-token-secret", "gitea-secret", "claude-machine-secret", "camera-secret",
            "klipper-secret", "bambu-secret", "octoprint-secret", "truenas-secret", "mail-secret", "quota-secret",
        }) Assert.DoesNotContain(secret, encrypted);

        var (plain, needsMigration) = vault.UnprotectConfig(encrypted);
        Assert.False(needsMigration);
        using var original = JsonDocument.Parse(json);
        using var restored = JsonDocument.Parse(plain);
        Assert.Equal(original.RootElement.GetProperty("lan").GetProperty("token").GetString(),
            restored.RootElement.GetProperty("lan").GetProperty("token").GetString());
        Assert.Equal(original.RootElement.GetProperty("cameras").GetProperty("sources")[0].GetProperty("url").GetString(),
            restored.RootElement.GetProperty("cameras").GetProperty("sources")[0].GetProperty("url").GetString());
        Assert.Equal(original.RootElement.GetProperty("mail").GetProperty("accounts")[0].GetProperty("password").GetString(),
            restored.RootElement.GetProperty("mail").GetProperty("accounts")[0].GetProperty("password").GetString());
        Assert.Equal(original.RootElement.GetProperty("quotaAccounts")[0].GetProperty("apiKey").GetString(),
            restored.RootElement.GetProperty("quotaAccounts")[0].GetProperty("apiKey").GetString());
    }

    [Fact]
    public void ReorderingCredentialRowsDoesNotBreakDecryption()
    {
        var vault = Vault();
        var encrypted = JsonNode.Parse(vault.ProtectConfig(
            """{"claude":{"remoteMachines":[{"key":"first-secret"},{"key":"second-secret"}]}}"""))!.AsObject();
        var rows = encrypted["claude"]!["remoteMachines"]!.AsArray();
        var first = rows[0]!.DeepClone();
        rows[0] = rows[1]!.DeepClone();
        rows[1] = first;

        var (plain, needsMigration) = vault.UnprotectConfig(encrypted.ToJsonString());
        Assert.False(needsMigration);
        using var document = JsonDocument.Parse(plain);
        var restored = document.RootElement.GetProperty("claude").GetProperty("remoteMachines");
        Assert.Equal("second-secret", restored[0].GetProperty("key").GetString());
        Assert.Equal("first-secret", restored[1].GetProperty("key").GetString());
    }

    [Fact]
    public void CaseVariantDuplicateSecretPropertiesAreAllEncrypted()
    {
        const string json = """{"lan":{"token":"first-secret","Token":"second-secret"}}""";
        var vault = Vault();
        var encrypted = vault.ProtectConfig(json);

        Assert.DoesNotContain("first-secret", encrypted);
        Assert.DoesNotContain("second-secret", encrypted);
        var (plain, _) = vault.UnprotectConfig(encrypted);
        var lan = JsonNode.Parse(plain)!["lan"]!.AsObject();
        Assert.Equal("first-secret", lan["token"]!.GetValue<string>());
        Assert.Equal("second-secret", lan["Token"]!.GetValue<string>());
    }

    [Fact]
    public void LegacyJsonCommentsAndTrailingCommasAreAcceptedAndMarkedForMigration()
    {
        const string json = """
        {
          // supported by ConfigStore.ReadOpts
          "lan": { "token": "legacy-token", },
        }
        """;
        var (plain, migrate) = Vault().UnprotectConfig(json);
        Assert.True(migrate);
        using var doc = JsonDocument.Parse(plain);
        Assert.Equal("legacy-token", doc.RootElement.GetProperty("lan").GetProperty("token").GetString());
    }

    [Fact]
    public void CiphertextCannotBeMovedToAnotherSecretField()
    {
        var vault = Vault();
        var encrypted = JsonNode.Parse(vault.ProtectConfig("""{"lan":{"token":"first-secret","webhookToken":"second-secret"}}"""))!.AsObject();
        var lan = encrypted["lan"]!.AsObject();
        var token = lan["token"]!.DeepClone();
        lan["token"] = lan["webhookToken"]!.DeepClone();
        lan["webhookToken"] = token;

        Assert.Throws<SecretVaultException>(() => vault.UnprotectConfig(encrypted.ToJsonString()));
    }

    [Fact]
    public void LegacyPlaintextConfigIsMigratedAndItsBackupIsAlsoEncrypted()
    {
        var path = Path.Combine(Path.GetTempPath(), $"phonebox-vault-{Guid.NewGuid():N}.json");
        const string secret = "legacy-wifi-token-do-not-leave-plaintext";
        File.WriteAllText(path, JsonSerializer.Serialize(new { lan = new { token = secret, webhookToken = "legacy-hook-token" } }));
        File.WriteAllText(path + ".bak", "stale plaintext backup: " + secret);
        try
        {
            var store = new ConfigStore(path, Vault());
            Assert.Equal(secret, store.Get().Lan.Token);

            var saved = File.ReadAllText(path);
            var backup = File.ReadAllText(path + ".bak");
            Assert.DoesNotContain(secret, saved);
            Assert.DoesNotContain("legacy-hook-token", saved);
            Assert.DoesNotContain(secret, backup);
            Assert.DoesNotContain("legacy-hook-token", backup);
            Assert.Contains(SecretVault.Prefix, saved);
            Assert.Contains(SecretVault.Prefix, backup);
        }
        finally
        {
            File.Delete(path);
            File.Delete(path + ".bak");
            File.Delete(path + ".tmp");
        }
    }

    [Fact]
    public void SaveEncryptsPreviousFileBeforeBackupEvenWhenItsTimestampDidNotChange()
    {
        var path = Path.Combine(Path.GetTempPath(), $"phonebox-vault-backup-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(path, Vault().ProtectConfig("""{"lan":{"token":"initial-secret"}}"""));
            var store = new ConfigStore(path, Vault());
            var originalStamp = File.GetLastWriteTimeUtc(path);

            // Simulate an external edit on a filesystem whose timestamp granularity did not advance.
            File.WriteAllText(path, """{"lan":{"token":"external-plaintext-secret"}}""");
            File.SetLastWriteTimeUtc(path, originalStamp);

            var error = store.Save("""{"lan":{"token":"replacement-secret"}}""");
            var secondError = store.Save("""{"lan":{"token":"second-replacement-secret"}}""");

            Assert.Null(error);
            Assert.Null(secondError);
            var current = File.ReadAllText(path);
            var backup = File.ReadAllText(path + ".bak");
            Assert.DoesNotContain("external-plaintext-secret", current);
            Assert.DoesNotContain("replacement-secret", current);
            Assert.DoesNotContain("second-replacement-secret", current);
            Assert.DoesNotContain("external-plaintext-secret", backup);
            Assert.DoesNotContain("replacement-secret", backup);
            Assert.DoesNotContain("second-replacement-secret", backup);
            Assert.Contains(SecretVault.Prefix, backup);
        }
        finally
        {
            File.Delete(path);
            File.Delete(path + ".bak");
            File.Delete(path + ".tmp");
        }
    }

    [Fact]
    public void MissingVaultKeyRefusesSettingsWritesWithoutOverwritingCiphertext()
    {
        var path = Path.Combine(Path.GetTempPath(), $"phonebox-vault-locked-{Guid.NewGuid():N}.json");
        var encrypted = Vault().ProtectConfig("""{"lan":{"token":"existing-secret"}}""");
        File.WriteAllText(path, encrypted);
        try
        {
            var store = new ConfigStore(path, Vault(91));
            Assert.False(store.SecretStorageAvailable);
            var before = File.ReadAllText(path);

            var error = store.Save("""{"lan":{"token":"replacement-secret"}}""");

            Assert.Contains("could not be unlocked", error, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(before, File.ReadAllText(path));
        }
        finally
        {
            File.Delete(path);
            File.Delete(path + ".bak");
            File.Delete(path + ".tmp");
        }
    }
}
