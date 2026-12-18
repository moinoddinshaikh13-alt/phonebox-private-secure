# PhoneBox Private & Secure — Source Audit Baseline

**Audit date:** 19 December 2026  
**Upstream:** https://github.com/ersinkoc/phonebox  
**Branch inspected:** `security/hardening-baseline` (active remediation branch; `main` remains the imported baseline)  
**Initial reviewed baseline:** 273596e3d8a4f168dff7a618822775b8beed12b2  
**Import baseline after delta review:** bf7e4315c311a621b52e367b7691720a1c2bfbc4  
**Latest release checked:** v0.11.7 (7f3e7fb68594b8f4ac3b909d4b0c16508f14b5a2)  
**Delta:** main is 59 commits ahead of v0.11.7, 0 behind.  
**License:** MIT. Preserve upstream LICENSE and copyright notices.

 > Initial source audit baseline. Upstream source import is complete. PR #2 contains the first PB-01/PB-02 remediations; they remain under CI validation and are not merged.

## Repository setup gate
- [x] Keep repository public during development for Actions runners, as explicitly decided; do not commit secrets or private device data.
- [x] Import upstream application source, tests, docs and MIT license from the reviewed commit.
- [x] Verify the imported source tree against the reviewed upstream main commit, excluding `.github/workflows` from historical commits.
- [x] Restore all seven current upstream workflow files at the imported branch tip.
- [x] Create the dedicated hardening branch from the imported baseline.
- [ ] Reassess visibility and make the repository private before production use.

## Import verification and history caveat

- Reviewed upstream commit: `bf7e4315c311a621b52e367b7691720a1c2bfbc4`.
- GitHub Actions import run #4 succeeded: https://github.com/moinoddinshaikh13-alt/phonebox-private-secure/actions/runs/50394012909.
- `upstream/main-filtered` contains the upstream history after `git-filter-repo` removed `.github/workflows` from all historical commits. This was required because the Actions `GITHUB_TOKEN` was refused when pushing historical commits that modify workflow files.
- The seven workflow files present at the reviewed upstream commit were restored individually at the branch tip through the connected GitHub integration; their blob IDs match upstream exactly.
- A recursive Git tree comparison verified all 1,994 non-`.github` entries (paths, modes, types and blob IDs) match the reviewed upstream commit exactly. The `.github` tree differs as expected because its historical workflow directory was filtered.
- Application source, tests, docs, LICENSE and rewritten release tags were retained. Historical changes to workflow files are not retained; this repository is not a pristine history mirror.
- `main` remains at the imported baseline plus audit documentation. `security/hardening-baseline` has since advanced with in-progress remediation commits and is proposed to `main` in PR #2. The import helper workflow/trigger are not part of the application source tree.

## Confirmed findings

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| PB-01 | High (partially mitigated in PR #2; residual risk remains) | Custom HTML previously received broad state/push/weather/work/session/quota data and had no equivalent CSP. PR #2 adds per-widget category scopes, per-key push grants, default-deny subresource CSP and exact-origin allow-lists; legacy data grants remain visible and unchanged until narrowed. Direct script-driven self-navigation remains a residual exfiltration path because browsers do not implement a general CSP navigation directive. | pc.js HTML_PRELUDE/htmlDataKinds/htmlPushData/customHtmlCsp; settings.html optVal; widgets.json; html-run-value.spec.js |
| PB-02 | High (implemented in PR #2; CI validation pending) | Custom HTML could invoke configured shortcut IDs without a user gesture or widget-specific grant. PR #2 now requires a trusted pointer/key event inside the exact frame: the private prelude sends a frame-token-authenticated gesture lease, removes its token-bearing script from the DOM before custom HTML runs, and consumes a gesture after one discrete run. The parent also checks transient activation where supported; the agent enforces a per-page/per-widget/Smart Stack child allow-list. | pc.js HTML_PRELUDE/message handler; Program.cs /api/widget/{pageId}/{widgetId}/run/{id}; WidgetShortcutPolicy.cs; WidgetShortcutPolicyTests.cs; html-run-value.spec.js |
| PB-03 | High (implemented in draft PR #5; CI/platform validation pending) | Config secrets now use AES-256-GCM with field-bound authentication and OS-backed master-key storage (Windows DPAPI CurrentUser, macOS Keychain, Linux Secret Service; documented owner-only file fallback if Secret Service is unavailable). Legacy plaintext config migrates on load; backups are re-protected, including timestamp-preserving external edits. Fail-closed behavior blocks settings writes and pairing when ciphertext cannot be unlocked. | SecretVault.cs; PlatformSecretKeyStore.cs; Config.cs; Program.cs; SecretVaultTests.cs |
| PB-04 | High (implemented in draft PR #3; CI still running) | RTSP input is delivered to FFmpeg through redirected standard input/concat manifest rather than command-line arguments; credential-bearing URLs are masked in diagnostics. Windows ARM64 currently has one unrelated WorkBuddyHistory pagination test failure; all other completed platform jobs observed so far passed. | CameraFeeds.cs; CameraFeedsTests.cs; PRIVACY.md |
| PB-05 | High (implemented on branch security/update-provenance; CI pending) | Updater now requires a Sigstore bundle, verifies GitHub Actions identity for the configured repository's exact .github/workflows/release.yml on refs/heads/main, validates the SLSA provenance statement and matches the downloaded artifact's SHA-256 to its signed subject. Missing or invalid provenance fails closed; SHA256SUMS remains supplementary. | UpdateService.cs; Sigstore 1.1.1; release.yml; UpdateChecksumTests.cs |
| PB-06 | Medium by default; High if exposed | Local control port is unauthenticated by design; upstream warns against reverse-proxy exposure because it can expose settings/command control and undermine browser checks | SECURITY.md; RequestGate.cs; Lan.cs |
| PB-07 | Medium (implemented in draft PR #4; CI pending) | Pairing tokens, USB key and certificate pin use Android Keystore-backed AES-GCM encryption with preference-name AAD; legacy plaintext and draft v1 ciphertext migrate to v2. An unreadable existing key/pairing fails closed and is never silently rotated or overwritten. Physical Android device/upgrade tests remain outstanding. | SecretPrefs.kt; AgentLink.kt; UsbKey.kt; SecretPrefsTest.kt; AgentLinkRouteTest.kt |
| PB-08 | Medium | Android broadly permits cleartext HTTP for user-configured local web pages | network_security_config.xml; pc.js webFrame() |
| PB-09 | Medium | Privacy policy says 0.9.30 / 26 Nov 2026 while release 0.11.7 is 17 Dec and main has 59 later commits | PRIVACY.md; release tag/main comparison |
| PB-10 | Medium (open; external signing identity required) | Windows Authenticode signing remains conditional on SIGNPATH_SIGNING_POLICY and the updater has no pinned release-publisher certificate identity. PB-05 now enforces signed GitHub Actions provenance, but this does not prove an Authenticode signature exists; publisher pinning remains pending an official stable certificate/fingerprint. | .github/workflows/release.yml; SECURITY.md; UpdateService.cs |
| PB-11 | Informational | Antivirus/Play Protect reports exist; available evidence establishes neither malware nor independent cleanliness | Upstream issue #1186 and maintainer comment |

Severity means potential impact and exposure, not evidence of exploitation.

## Existing controls to preserve
- Pairing code for phones uses 128 random bits, five-minute lifetime, one use, fixed-time comparison, and max ten failures (Pairing.cs).
- TLS fingerprint pinning and separate phone token for Wi-Fi/USB (Lan.cs, Android AgentLink.kt).
- Separate webhook and remote Claude keys.
- Android allowBackup=false and exclusion rules.
- Plugin package path/file/size validation and approval hash checking.
- Release workflow actions pinned by SHA and GitHub provenance generation.
- Command runner timeout, process-tree kill and bounded output.
- Settings API write-only secret redaction; draft PR #5 encrypts stored config secrets with OS-backed key storage, pending CI/platform validation.

## Remediation order

### Phase A — Control plane and execution safety
1. Custom HTML data scoping: PR #2 implements per-widget category permissions for state, push, weather, work/session and quotas, a per-key push allow-list, and retains the existing separate audio-spectrum opt-in. New widgets default to no categories; legacy widgets retain their existing data grants and the editor shows them selected for deliberate narrowing. CI validation pending.
2. Custom HTML outbound network policy: PR #2 adds default-deny CSP for fetch/XHR/WebSocket, external scripts/styles/images/media/frames, exact trusted-origin allow-lists and click-time blocking of untrusted links. Direct script-driven self-navigation cannot be generally blocked by browser CSP and remains a documented residual risk; do not call this complete isolation. CI validation pending.
3. Shortcut invocation: PR #2 implements a server-side allow-list bound to the exact page/widget/Smart Stack child and requires transient user activation in the parent panel; forged widget IDs and untrusted page-load calls are denied. CI validation pending.
4. High-risk approval: retain confirmations for destructive/high-impact activity; do not add approvals to routine minimize/maximize/restore/focus/media actions.
5. Local listener boundary: keep loopback-only and warn/reject unsafe reverse-proxy exposure; retain paired Wi-Fi/Tailscale and separately paired browser panel.

### Phase B — Secrets and credentials
6. Windows DPAPI CurrentUser secret vault and safe migration from existing config.
7. Android Keystore encryption for paired Wi-Fi tokens and USB key; safe migration.
8. macOS Keychain and Linux Secret Service (or explicit secure fallback warning).
9. Remove RTSP credentials from FFmpeg arguments using credential-safe relay/in-process transport; redact logs/diagnostics.

### Phase C — Update trust and transparency
10. Verify GitHub build attestations against the exact configured repository/workflow and the downloaded artifact digest before installation (implemented on security/update-provenance; CI pending).
11. Require trusted Windows Authenticode signing for official releases and pin the publisher in the updater (still open pending an official stable certificate/fingerprint).
12. Explain/offer per-widget insecure HTTP consent; retain necessary local dashboard compatibility.
13. Regenerate privacy/data-flow inventory from current source; add CI consistency checks.

## Acceptance tests

### Custom HTML
- A new widget with empty dataScopes gets no state/push/weather/work/quota data; legacy widgets retain their former scopes until narrowed.
- Selected categories and only selected push keys are delivered.
- Network subresources are blocked unless their exact origin is allow-listed; untrusted anchor clicks are blocked. Direct script-driven self-navigation remains a residual limitation.
- Forged widget IDs and page-load/synthetic shortcut messages without transient user activation do not execute shortcuts.
- An explicitly permitted shortcut works after user activation.
- High-risk actions still require approval.
- Existing HA/trusted external widget use cases continue when explicitly allowed.

### Secrets
- Secret values absent from config.json, backups and logs.
- Existing secrets migrate without losing integrations.
- UI read/write/clear flows still work.
- Backup/restore and recovery tested.

### Camera
- Process list has no RTSP credentials.
- No credentials in logs/errors/diagnostics.
- RTSP/RTSPS playback and reconnect continue.

### Updates
- Corrupt asset rejected.
- Changed asset plus changed checksum without provenance rejected.
- Missing, malformed, wrong-repository, wrong-workflow or wrong-ref provenance rejected.
- A valid SLSA statement whose subject digest does not match the downloaded bytes is rejected.
- Valid expected release accepted only after Sigstore signature, transparency log, identity and subject-digest checks.
- Windows Authenticode publisher rejection remains pending until the trusted release certificate identity is published.

### Network and regression
- Local port stays loopback-only.
- Wi-Fi requires paired token and pinned TLS.
- Browser panel remains separately paired and route-restricted.
- Android pairing secrets migrate to Keystore-backed protection.
- HTTP warning/consent retains local dashboard functionality.
- Full Windows 11 + Android integration tests pass on final commit.

## Data-flow inventory
Preserve and disclose all integrations: AI coding sessions/approval hooks; Home Assistant, Discord, Slack, Spotify, Plex, Jellyfin, Immich, Trello, Gitea, GitHub; MQTT, Klipper, OctoPrint, TrueNAS, Bambu; calendars, feeds, weather and rates; RTSP/screen/tab capture, clipboard, notifications, audio spectrum; setup scripts and updates.

For each integration record destination, data categories, trigger/interval, local retention, opt-out and consent. Do not blanket-disable useful features.

## Audit limits
- Source-based audit of selected security-critical paths and policy sections; not a formal penetration test.
- AV reports examined but no binaries independently detonated or reverse engineered.
- No Windows 11 or handset runtime tests performed here.
- PR #2 contains the PB-01/PB-02 source remediations and regression tests; it remains open pending full CI. PR #3 contains PB-04 RTSP credential transport, PR #4 contains PB-07 Android Keystore storage, and PR #5 contains PB-03 config-vault encryption. Branch security/update-provenance contains the PB-05 updater attestation enforcement. All are draft/open or branch-only; none is considered complete or merged until CI and source review pass. Physical Android and desktop runtime checks are still outstanding.
- No Windows 11 or Android handset runtime test has been run; physical-device validation remains outstanding.


## Upstream delta review — 19 December 2026

The first import attempt correctly failed closed because upstream `main` advanced after the initial audit. The three intervening commits are:
- `98cbc36584c51aee2f9855c1dfa36e9085e1ec07` — Games widget image stability.
- `fb7a639a7105875c4ed824fa3822904834eb821c` — temperature-unit display and Stocks guide updates.
- `bf7e4315c311a621b52e367b7691720a1c2bfbc4` — USB reconnect-on-computer-start feature.

### Security review of the delta
- The new USB reconnect feature is opt-in and defaults off (`usb.reconnect: false`).
- It deploys a fixed, embedded PhoneBox shell script to `/data/local/tmp` over an already-connected ADB transport; no user-supplied shell script or credential is passed to the phone.
- The Android wake-lock broadcast receiver is exported only with `android.permission.DUMP`, restricting ordinary third-party apps; the permission is explicitly documented in the manifest.
- The script's actions are limited to USB port role re-detection and wake-lock management. It attempts to restore the phone's prior USB role, bounds retries, bounds its log, and stops when the setting is disabled or its script file is removed.
- The agent tracks affected USB serials in a private local state file, uses an owner-private atomic-write helper, and does not send this state to a remote service.
- The feature does change USB port roles and can keep the processor awake temporarily; it therefore remains explicitly opt-in and needs device-level regression testing.
- The delta adds tests for the fake-ADB lifecycle, wake-lock receiver and UI setting. No evidence in these three commits changes the PB-01 through PB-10 findings or removes the need for their remediations.
- The privacy policy was extended to describe this feature, although the broader policy inventory remains stale relative to the complete current source.

**Delta disposition:** reviewed for the changes in these three commits; no new blocker identified for importing this exact commit. This is a source review, not a runtime test on a physical Android handset.

**Correct import target:** `bf7e4315c311a621b52e367b7691720a1c2bfbc4` (verified upstream `main` commit, not the similarly named tree object).
