# Security policy

Please report vulnerabilities through [GitHub private vulnerability reporting](https://github.com/ersinkoc/phonebox/security/advisories/new).
Include the affected version, operating system, connection mode (USB or paired Wi-Fi), reproduction steps and impact.
Do not include access tokens, pairing keys, calendar URLs or personal session transcripts.

Security fixes target the latest release. Install the latest agent and Android app together when a fix changes both sides.

PhoneBox can run shortcuts and control local applications. Keep the agent on loopback, its key-checked USB tunnel or its
authenticated, pinned-TLS Wi-Fi connection.

Known integration credentials in `config.json` and `config.json.bak` are encrypted at rest with AES-256-GCM. The
master key is protected by Windows DPAPI (current user), macOS Keychain or Linux Secret Service. If the Linux Secret
Service or macOS Keychain API is unavailable, an owner-only key-file fallback may be used; it does not protect against
another process running as the same user or a backup that includes the key file. Do not delete or copy the vault key
independently of its configuration. If encrypted settings cannot be unlocked, settings writes and pairing fail closed;
unlock or restore the original OS key store before retrying. Other settings, pushed data, logs and plugin files are not
encrypted by this credential vault.

`GET /api/settings` returns only whether write-only credentials are set, not their values. The settings page can submit
new values but cannot read existing ones. This is not protection against a program running as the same user, which can
read local files or send its own authenticated requests.

Custom HTML widgets run in a sandbox and receive only the data categories granted to that widget. External subresource
requests are blocked unless exact origins are allowed. Script-driven self-navigation cannot be completely prevented by
all supported browser engines, so only use trusted custom HTML and grant it the minimum data scopes. A widget can request
only shortcuts explicitly allowed for it, and a discrete shortcut request requires a real user gesture inside that frame.

Do not put a proxy in front of the local port (`127.0.0.1:8765`) to reach it from another device. It has no password
because only programs on this computer can reach it. A proxy that serves it on the network gives every device there the
settings page, so anyone on that network can add a command widget that runs any command; a proxy that also marks itself
as the phone (`X-PhoneBox-App`) lets them answer Claude Code permission prompts. It weakens the checks that keep web
pages away, too: a rewritten `Host` lets DNS rebinding through, and the `Sec-Fetch-Site` check no longer helps for
browsers that do not send it or for a proxy that drops it, as a hand-written WebSocket relay often does. To use
PhoneBox from another device, pair it over Wi-Fi or Tailscale instead, or turn on the browser panel and pair the
browser with a code. For the browser panel, point `tailscale serve` only at the Wi-Fi listener
(`https+insecure://127.0.0.1:8766`), never at the local port: there the agent still checks the browser's key, its
origin and the name it was opened at.
