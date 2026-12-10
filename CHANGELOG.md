# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-10

### Changed

- The default text output of `inspect` is now a short report of about 14 lines: one line describing the input, a compact pass/fail table, a verdict generated from the results, and a link to the cited research.
- Added `-v` / `--verbose`, which prints the previous full report: the header block, signature bytes, the measured size for each limit, the limit table with sources, algorithm notes, and the closing note on signatures.
- The short report keeps warnings (for example, a header that carries `x5c`) and the `--fail-on` gate line.
- `--json` output is unchanged and complete whether or not `-v` is given.
- `--fail-on` behavior and exit codes are unchanged.

## [0.1.0] - 2026-12-10

### Added

- `pqtoken inspect`: re-signs a JWT, a claims file, or a built-in sample ID token with classical and post-quantum algorithms (ES256, RS256, Ed25519, ML-DSA-44/65/87, SLH-DSA-SHA2-128s) using freshly generated keys, and reports token length and whether it fits common cookie, header, and URL limits.
- `--json` for machine-readable output and `--fail-on` for CI gates (exit 1 when a chosen limit is exceeded).
- Cited research notes in [`research/`](research/).

[Unreleased]: https://github.com/flatanimals/pqtoken/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/flatanimals/pqtoken/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/flatanimals/pqtoken/releases/tag/v0.1.0
