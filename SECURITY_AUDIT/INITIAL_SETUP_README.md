# PhoneBox — Private & Secure Edition

This repository is the working derivative of [PhoneBox](https://github.com/ersinkoc/phonebox), intended to preserve the original feature set while improving privacy, security and user control.

## Status

- [x] Initial source-level security audit recorded in [SECURITY_AUDIT/PHONEBOX_PRIVATE_SECURE_AUDIT.md](SECURITY_AUDIT/PHONEBOX_PRIVATE_SECURE_AUDIT.md).
- [x] Dedicated hardening branch created: `security/hardening-baseline`.
- [ ] Import the complete upstream source and history.
- [ ] Verify imported source against the reviewed upstream baseline (`bf7e4315c311a621b52e367b7691720a1c2bfbc4`).
- [ ] Implement remediations with regression tests.
- [ ] Validate Windows and Android behavior before release.

**Important:** This branch currently contains the audit documentation only. The upstream source has not yet been imported, so this is not a runnable PhoneBox build. The first import attempt failed closed because upstream advanced; the three-commit delta has now been reviewed and the import is being retried against the exact reviewed commit.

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
