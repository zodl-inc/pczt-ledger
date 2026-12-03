# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `pczt_ledger::limits::{FIRMWARE_PIN, MIN_VERSION_SPLIT_CHANGE, MIN_VERSION_USER_ADDRESS,
  MIN_VERSION_ZERO_VALUE_DUMMIES}`
- `pczt_ledger::limits::{MAX_RETAINED_SHIELDED_OUTPUTS, MAX_SPLIT_CHANGE_OUTPUTS,
  MAX_TRANSPARENT_CHANGE_OUTPUTS, MAX_DECLARED_ACCOUNTS}`
- `pczt_ledger::limits::DeviceBounds::{V3_10_0, V3_11_1}`
- `pczt_ledger::limits::DeviceBounds::{retained_shielded_outputs, declared_accounts,
  zero_valued_outputs_reviewed, split_change}`
- `pczt_ledger::limits::DeviceCaps::{account_extension, user_address_extension}`
- `pczt_ledger::limits::LimitViolation::{TransparentAndShieldedChange,
  TooManyRetainedShieldedOutputs, TooManyRevealedChangeOutputs}`
- `pczt_ledger::plan::Plan::zero_valued_displayed_outputs`

### Changed
- The firmware pin moves from `LedgerHQ/app-zcash` v3.9.4 to v3.11.2. `DeviceBounds::for_caps`
  now returns `V3_10_0` for v3.10.0 and v3.11.0 and `V3_11_1` for v3.11.1 and v3.11.2, where it
  returned `None` before; v3.9.5, v3.10.1 and anything above v3.11.2 still return `None`.
- `DeviceBounds::MOST_PERMISSIVE` now splits change (`change_outputs` 5), accepts NU7, declares up
  to four accounts and does not review zero-valued outputs. `DeviceBounds::MOST_RESTRICTIVE` gains
  the retained-output budget.
- `validate_plan`: for a set with `split_change`, transparent change is limited to one output and
  refused beside shielded change, shielded change to `change_outputs`, and displayed outputs plus
  shielded change to `retained_shielded_outputs`; a transaction with no external output must have
  its change fit the displayed budget. Under `zero_valued_outputs_reviewed == false`, zero-valued
  outputs no longer count against the displayed budget or the memo budget.

## [0.1.0-pre.0] - 2026-10-02

Initial release.
