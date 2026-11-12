# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are CalVer `YYYY.M.N`.

## [Unreleased]

### Added

- Cargo workspace of five crates, following manifest v2026.11.1: lints, `cargo-deny`, CI, and static musl builds for x86_64 and aarch64.
- `dfh-session`: an append-only session log with an RFC 9162 Merkle tree, crash recovery and a lock against a second writer; content-addressed blobs; seals that are GPG-signed or unsigned and signed later, copied to an external seal folder.
- `dfh-session`: verification with failure and warning findings, an export folder with a signed `MANIFEST.sha256`, and a standalone `verify.py` (Python 3 standard library) that reaches the same verdict as `verify`.
- `config.toml` loading with `DFIR_HARNESS__SECTION__KEY` overrides and `config.example.toml`.
- Commands `verify SESSION [--verbose] [--seal-dir DIR | --no-seal-dir]`, `export SESSION --out DIR` and `seal SESSION [--sign-unsigned]`.
