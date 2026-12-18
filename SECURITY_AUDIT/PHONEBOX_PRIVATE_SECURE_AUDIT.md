# PhoneBox Private & Secure — Source Audit Baseline

**Audit date:** 19 December 2026  
**Upstream:** https://github.com/ersinkoc/phonebox  
**Branch inspected:** `security/hardening-baseline` (same head as `main`)  
**Initial reviewed baseline:** 273596e3d8a4f168dff7a618822775b8beed12b2  
**Import baseline after delta review:** bf7e4315c311a621b52e367b7691720a1c2bfbc4  
**Latest release checked:** v0.11.7 (7f3e7fb68594b8f4ac3b909d4b0c16508f14b5a2)  
**Delta:** main is 59 commits ahead of v0.11.7, 0 behind.  
**License:** MIT. Preserve upstream LICENSE and copyright notices.

 > Initial source audit baseline. Upstream source import is complete; no security remediation has been merged yet.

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
- The seven workflow files present at the reviewed upstream commit were then restored individually at the branch tip through the connected GitHub integration.
- Application source, tests, docs, LICENSE and rewritten release tags were retained. Historical changes to workflow files are not retained; this repository is not a pristine history mirror.
- `main` and `security/hardening-baseline` are synchronized at the current imported baseline plus audit documentation. The import helper workflow/trigger are not part of the application source tree.

## Confirmed findings

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| PB-01 | High | Custom HTML receives broad state, push, weather, work/session and quota data; no equivalent CSP/network isolation for ordinary Custom HTML | android/app/src/main/assets/www/widgets/pc.js (HTML_PRELUDE, HTML_KINDS, send(), iframe srcdoc); docs/PLUGINS-DESIGN.md |
| PB-02 | High | Custom HTML can call phonebox.run() and invoke configured shortcut IDs; no user-gesture check exists for frame-originated run requests | pc.js message handler; Program.cs /api/run/{id}; Shortcuts.cs |
| PB-03 | High | Agent tokens/passwords stored in config.json and copied to config.json.bak in plaintext; write-only UI fields are not encryption at rest | Config.cs ConfigStore.WriteLocked/KeepWriteOnly; AppPaths.cs |
| PB-04 | High (remediation in PR #3; CI validation pending) | RTSP camera URLs, including credentials, were passed in FFmpeg argv. PR #3 sends an ffconcat manifest through redirected stdin; argv contains only `pipe:0`, and nested RTSP protocol/transport options are constrained. URL-at-rest exposure remains part of PB-03. | CameraFeeds.cs Arguments()/InputManifest()/FfmpegRun.Start(); CameraFeedsTests.cs |
| PB-05 | High | Updater verifies asset against SHA256SUMS from same release but inspected updater does not verify GitHub provenance or expected Authenticode publisher | UpdateService.cs VerifiedDownloadAsync; release.yml publishes provenance |
| PB-06 | Medium by default; High if exposed | Local control port is unauthenticated by design; upstream warns against reverse-proxy exposure because it can expose settings/command control and undermine browser checks | SECURITY.md; RequestGate.cs; Lan.cs |
| PB-07 | Medium | Android paired token and USB key/pin are stored in ordinary private SharedPreferences, not Android Keystore encryption | AgentLink.kt; UsbKey.kt |
| PB-08 | Medium | Android broadly permits cleartext HTTP for user-configured local web pages | network_security_config.xml; pc.js webFrame() |
| PB-09 | Medium | Privacy policy says 0.9.30 / 26 Nov 2026 while release 0.11.7 is 17 Dec and main has 59 later commits | PRIVACY.md; release tag/main comparison |
| PB-10 | Medium | Windows Authenticode signing is conditional on SIGNPATH_SIGNING_POLICY; updater does not enforce publisher verification | .github/workflows/release.yml |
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
- Settings API write-only secret redaction, while recognizing stored secrets remain plaintext.

## Remediation order

### Phase A — Control plane and execution safety
1. Custom HTML data scoping: granular per-widget permissions for state, push keys, weather, work/session, quotas and audio spectrum.
2. Custom HTML outbound network policy: default-deny for new widgets, CSP, wrapper-frame navigation protection, explicit destination allow-list. Migrate existing widgets with a visible compatibility prompt.
3. Shortcut invocation: per-widget server-side allow-list and widget identity; reject forged/unapproved IDs. Require real user gesture for ordinary frame-originated shortcuts.
4. High-risk approval: retain confirmations for destructive/high-impact activity; do not add approvals to routine minimize/maximize/restore/focus/media actions.
5. Local listener boundary: keep loopback-only and warn/reject unsafe reverse-proxy exposure; retain paired Wi-Fi/Tailscale and separately paired browser panel.

### Phase B — Secrets and credentials
6. Windows DPAPI CurrentUser secret vault and safe migration from existing config.
7. Android Keystore encryption for paired Wi-Fi tokens and USB key; safe migration.
8. macOS Keychain and Linux Secret Service (or explicit secure fallback warning).
9. PR #3 removes RTSP credentials from FFmpeg arguments by passing the URL in a private stdin ffconcat manifest; existing log masking is retained. CI validation and a real-camera regression test remain.

### Phase C — Update trust and transparency
10. Verify GitHub build attestations against expected repository/workflow before installation.
11. Require trusted Windows Authenticode signing for official releases and verify publisher in updater.
12. Explain/offer per-widget insecure HTTP consent; retain necessary local dashboard compatibility.
13. Regenerate privacy/data-flow inventory from current source; add CI consistency checks.

## Acceptance tests

### Custom HTML
- Default-deny widget gets no state/push/work/quota data.
- Selected data categories/keys only are delivered.
- Outbound network calls blocked unless explicitly allowed.
- Forged messages and page-load phonebox.run() do not execute shortcuts.
- Explicitly permitted shortcut works after user gesture.
- High-risk actions still require approval.
- Existing HA/trusted external widget use cases continue when explicitly allowed.

### Secrets
- Secret values absent from config.json, backups and logs.
- Existing secrets migrate without losing integrations.
- UI read/write/clear flows still work.
- Backup/restore and recovery tested.

### Camera
- FFmpeg process arguments contain no RTSP URL or credentials; only `pipe:0` identifies the input.
- The manifest is sent through redirected stdin; RTSP and RTSPS protocol/transport options remain supported.
- No credentials in logs/errors/diagnostics.
- RTSP/RTSPS playback and reconnect continue on Windows/macOS/Linux.

### Updates
- Corrupt asset rejected.
- Changed asset plus changed checksum without provenance rejected.
- Wrong repository/workflow attestation rejected.
- Valid expected release accepted.
- Missing/untrusted Windows publisher rejected.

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
- PR #2 contains in-progress PB-01/PB-02 changes; PR #3 contains the PB-04 stdin-manifest change. Both are unmerged and their latest CI validation is pending.
- The FFmpeg stdin/concat transport was smoke-tested locally with FFmpeg using a finite HTTP input and an RTSP connection attempt; no physical RTSP camera or Windows/macOS device test has been run.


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
