# pczt_ledger

A transport-agnostic Rust engine for signing Zcash transactions with Ledger
hardware wallets.

`pczt_ledger` turns a [PCZT] (ZIP 374) into the APDU stream the Ledger embedded
Zcash app consumes, collects the device's detached signatures, and applies them
back onto the PCZT — ready for the wallet to combine, finalize, and extract. It
is the Signer step of the PCZT role model, plus the two Updater passes that step
needs: one that puts the PCZT into the shape the device requires (derivation
paths, change marking) before anything is streamed, and one that stamps the
`hash160_preimage`s the transparent signatures attach to. The PCZT that comes
back therefore differs from the one that went in by more than its signatures.
The wallet owns transaction construction, proving, and broadcast.

[PCZT]: https://zips.z.cash/zip-0374

## Design

- **`no_std` core.** Everything from the redacted PCZT to the APDU bytes, and
  from the device's replies back onto the PCZT, builds without the standard
  library (`default-features = false`, with `alloc`): the build a
  firmware-side or FFI embedding makes. The `std` feature, on by default, adds
  the blocking `Transport` trait, the two optional transports and the
  `ceremony` runner. CI builds the `no_std` half into a bare-metal target.
- **Sans-I/O core.** The signing session is a pull-pump state machine; it hands
  out APDU bytes and absorbs replies, and never touches a device. Any
  embedding — a CLI, a wallet daemon, a mobile app driving Bluetooth from the
  platform side — carries the bytes however it likes.
- **Optional transports.** A blocking `Transport` trait ships with two concrete
  implementations behind off-by-default features that imply `std`:
  `transport-hid` (USB HID via `hidapi`) and `transport-speculos` (TCP to the
  [speculos] emulator). BLE
  embeddings use the frame codec in `framing` directly.
- **Pinned firmware.** Written against `LedgerHQ/app-zcash` v3.12.0
  (`3cabb654`). NU7 is available from v3.10.0 and NU8 from v3.12.0.
  The library supports compatible transactions on the releases listed in the
  crate documentation; SDKs can set their own minimum app version. An app
  older than v3.6.0 has no PCZT instructions. Versions from v3.6.0 up to
  v3.9.2 (exclusive) share the legacy profile. Later version gaps and
  releases beyond the pin require explicit fallback bounds
  (`SessionParams::with_unknown_version_bounds`), limited by the firmware
  version's historical capability introductions.
- **Fail closed, as far as the host can see.** Everything the host can check
  is checked before the first APDU: a transaction the device would refuse, or
  could display misleadingly, is rejected host-side. What the host cannot see
  stays with the device — the memo display budget when no viewing keys are
  supplied, the app's own per-run key-derivation budget, a change output the
  wallet did not declare — and the crate documentation names each such case
  where it arises.
- **V5 and V6 transactions.** The Ledger wire formats carry V5 and V6 only.
  V7 transactions, including ones with post-quantum transparent components,
  are rejected before any command is sent. For supported transactions,
  preflight checks that every supplied `user_address` identifies the receiver
  actually paid on the transaction's network.
- **Recipient addresses on the device.** With app v3.11.0 or later, a
  transparent payment or a shielded payment confirmed by the account's
  viewing keys can display its original Unified Address. The app must be
  able to reconstruct the complete Revision 0 address. If it cannot, or
  the effective firmware profile does not support the extension, the app
  uses its standard receiver display. From v3.11.3 a declared payment to
  another account of the device's seed can also show the original Unified
  Address if the destination is externally scoped. Earlier profiles and
  internal destinations use the account declaration alone.
- **Shielded outputs the device can open.** The app reviews a shielded output
  only by decrypting it: change under the account's internal IVK, anything
  else under the account's external OVK. A Ledger account's transactions must
  therefore build every other shielded output with `OvkPolicy::Sender`. One
  built with `OvkPolicy::Discard`, or under any other outgoing viewing key, is
  refused: before the first APDU when the session has the account's viewing
  keys (`PlanError::UndecryptableOutput`), and by the device when it does not.
  Only internal-scope outputs are change; an output to the account's own
  external address is reviewed as a payment. From v3.11.1 the app requires
  full authentication for shielded change and omits zero-valued shielded
  outputs from review. On any version, preflight refuses a zero-valued
  shielded output with a `user_address` unless it can verify that the
  device will display the payment.

[speculos]: https://github.com/LedgerHQ/speculos

## Documentation

API documentation — including the normative firmware pin, the known
discrepancies in the firmware's own documents, and the wire-contract notes — is
in the crate rustdoc, published on [docs.rs](https://docs.rs/pczt_ledger). To
build it locally:

```sh
cargo doc --no-deps --all-features --open
```

## Security

A finding that could make the device display one transaction and sign another,
leak key material or an address, misapply a signature, or weaken a host-side
refusal is a security issue. Please report it privately, as
[SECURITY.md](SECURITY.md) describes, rather than in a public issue.

## Contributing

Open an issue and wait for a maintainer to acknowledge the proposed change
before starting on a pull request; a PR without that prior discussion is likely
to be closed. Every change must pass the full CI matrix (tests, clippy, rustfmt
and rustdoc for every feature set, on the MSRV and on current stable). If AI
tools were used in preparing a commit, its message must carry a
`Co-Authored-By:` trailer naming the system, and the contributor remains the
sole responsible author. `AGENTS.md` has the full policy and the crate's
engineering rules.

## Minimum Supported Rust Version

Rust **1.91** or newer.

## License

Licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
   http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or
   http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
