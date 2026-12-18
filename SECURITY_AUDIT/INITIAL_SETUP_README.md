# PhoneBox — Private & Secure Edition

This repository is the working derivative of [PhoneBox](https://github.com/ersinkoc/phonebox), intended to preserve the original feature set while improving privacy, security and user control.

## Status

- [x] Initial source-level security audit recorded in [SECURITY_AUDIT/PHONEBOX_PRIVATE_SECURE_AUDIT.md](SECURITY_AUDIT/PHONEBOX_PRIVATE_SECURE_AUDIT.md).
- [x] Dedicated hardening branch created: `security/hardening-baseline`.
- [x] Import application source, tests, documentation and MIT license from reviewed upstream commit `bf7e4315c311a621b52e367b7691720a1c2bfbc4`.
- [x] Verify imported source tree and restore all seven current upstream GitHub Actions workflows.
- [ ] Complete all remediations with regression tests (PR #2: PB-01/PB-02; PR #3: PB-04; PR #4: PB-07 are in progress and awaiting CI).
- [ ] Validate Windows and Android behavior before release.

**Current state:** This is now a runnable source baseline, not an audit-only repository. The import used a deliberate history filter to work around GitHub Actions' restricted `GITHUB_TOKEN`: `.github/workflows` was removed from the imported upstream commit history, then all seven workflow files present at the reviewed upstream commit were restored at the new branch tip through the GitHub integration. Application source, tests, docs, LICENSE and rewritten release tags were retained. Therefore this is not a byte-for-byte/pristine Git history mirror: historical workflow-file changes are not preserved, and `upstream/main-filtered` is explicitly a filtered-history reference. `main` remains the imported baseline. `security/hardening-baseline` carries PB-01/PB-02 work (PR #2), `security/rtsp-credentials` carries PB-04 (PR #3), and `security/android-keystore` carries PB-07 (PR #4).

## Development principles

1. Preserve existing PhoneBox features; do not blanket-disable integrations.
2. Read complete source files and their callers/tests before modifying them.
3. Make narrowly scoped changes with regression tests.
4. Keep ordinary window, focus and media controls convenient; reserve approval for genuinely high-risk actions.
5. Protect credentials, private data and local control surfaces.
6. Verify updater provenance/signatures, not just a checksum downloaded from the same release.
7. Do not claim a fix is complete until the exact commit passes its tests.

## Upstream and licensing

- Upstream project: https://github.com/ersinkoc/phonebox
- Upstream audited branch: `main`
- Audited upstream commit: `bf7e4315c311a621b52e367b7691720a1c2bfbc4`
- Latest release checked: `v0.11.7`
- License: MIT. Retain the upstream `LICENSE`, copyright and required notices in the derivative.

## Visibility

This repository is currently public to support the intended GitHub Actions runner arrangement. Do not commit personal tokens, credentials, private device identifiers, real configuration files, pairing keys, or logs containing sensitive data. Reassess visibility before publishing a production-ready distribution.
