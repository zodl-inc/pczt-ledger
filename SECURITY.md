# Security policy

`pczt_ledger` sits on the signing path of a hardware wallet. A bug that could
make a device display one transaction and sign another, leak key material or
an address, misapply a signature, or weaken one of the host-side refusals is a
security issue even when it looks like a robustness problem.

## Reporting

Please do not open a public issue for such a finding. Use GitHub's private
vulnerability reporting for this repository ("Security" → "Report a
vulnerability"), which reaches the maintainers without publishing the report.

Include the file and line the finding is about, the firmware commit you checked
it against, and a reproduction if you have one. This crate pins
`LedgerHQ/app-zcash` v3.12.0 (`3cabb65`) and supports v3.11.3 (`613551e`),
v3.11.2 (`c2d4ac3`), v3.11.1 (`631cbec`), v3.11.0 (`e2f212f`), v3.10.0
(`2db9d5a`), v3.9.4 (`1a0f649`), v3.9.3
(`22dc385`) and v3.9.2 (`0e048bb`), holding v3.6.0 through v3.9.2 to
v3.9.2's bounds; the crate documentation in `src/lib.rs` lists the normative
sources. Please verify
each factual claim against the source at the line it cites before filing —
the review standard this project holds itself to.

## Scope

In scope: everything under `src/` — the pre-flight checks (the crate's promise
is to refuse, before the first APDU, anything the device would refuse or could
display misleadingly), the wire encoding and parsing, framing and transports,
and the path that applies the device's signatures to the PCZT.

Out of scope: the Ledger app itself (report to Ledger), the `pczt` and
`librustzcash` crates (report upstream), and a host that is already
compromised — the crate does not defend a wallet against its own machine.

## Supported versions

The one release so far is the pre-release `0.1.0-pre.0` (see `CHANGELOG.md`).
Reports are taken against the `main` branch, and fixes land there.
