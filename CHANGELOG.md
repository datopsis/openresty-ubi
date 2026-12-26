# Changelog

## [Unreleased]

### Changed

- Re-resolve and verify both UBI RPM locks on 2026-12-26; package versions and
  hashes are unchanged, including the installed glibc and shadow-utils fixes.

- Retry transient publisher-key, seed and artifact-bundle downloads up to three
  total attempts with backoff, verifying size and pinned SHA-256 before accepting.

- Refresh both signed UBI RPM locks for Expat 2.5.0-9.el9_9.11, glibc
  2.34-290.el9_9.3, shadow-utils 4.9-17.el9_9.1 and systemd 252-79.el9_9.4.

- Refresh both signed UBI RPM locks for published glibc and OpenSSL fixes,
  including current D-Bus, Expat, libzstd, systemd and OpenResty OpenSSL packages.

- Complete the previously blocked lock refresh now that UBI publishes the fixes:
  update both signed RPM closures and pin the official UBI 9.9 Minimal/Micro bases.

- Apply the owner's UBI installability rule to fixed High/Critical RPM findings:
  block published fixes, report publication-pending fixes, and fail closed on
  query/metadata/version errors. Non-RPM and non-UBI findings still block.
- Share reviewed UBI repository definitions between resolution and scanning;
  retain per-architecture availability evidence and deferred job summaries.
- Check both native architectures every six hours and maintain one tracking
  issue with notifications when availability or gate state changes.

### Added

- Rootless OpenResty 1.31.8.1 (NGINX 1.31.8 + LuaJIT) on pinned UBI 9.8.
- Signed, SHA-256/NEVRA-verified RPM bundles for amd64 and arm64; offline assembly.
- Explicit configuration guard, plaintext demo opt-out, read-only-root runtime.
- Real HTTP/Lua and restricted-process tests; native CI, SPDX SBOMs and blocking
  fixed High/Critical Trivy/Grype gates retaining unfixed findings.
- Read-only lock-candidate workflow and complete hash-pinned CI requirements.
- Provenance, licensing, advisory assessment and ordered qualification roadmap.
