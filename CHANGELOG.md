# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Transparent key parameters and return values now use
  `zcash_keys::keys::transparent` instead of `zcash_transparent::keys`, including
  `shape::ChangeInfo`, `shape::ShapeParams::transparent_change_path`,
  `viewing::TransparentAccountKey`, and `pairing`'s transparent address paths.
- Updated to `zcash_transparent 0.12` and `zcash_keys 0.17`. Consumers must use the
  same librustzcash source for their PCZTs and keys.
- The minimum supported Rust version is now 1.91.

## [0.1.0-pre.0] - 2026-10-02

Initial release.
