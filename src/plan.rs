//! PCZT → [`StreamPlan`] mapping.
//!
//! Every field the device sees is read through the `pczt` crate's **Verifier**
//! role (`pczt::roles::verifier::Verifier`), which hands out the fully-typed
//! protocol bundles (`orchard::pczt::Bundle`, `transparent::pczt::Bundle`).
//! Nothing here touches PCZT bytes: the crate charter forbids hand-rolled PCZT
//! parsing, and the typed bundles are also the only place several fields have
//! accessors at all.
//!
//! The mapping mirrors `crates/zcash-crypto/src/parse.rs` in
//! `LedgerHQ/ledger-zcash-utils` (`parse_pczt`), which is the host contract the
//! device was developed against; deviations from it are called out in the item
//! docs below.
//!
//! # Where each field comes from
//!
//! - **Global** — `Pczt::global()` getters (see [`GlobalFields`]).
//! - **Transparent** — the *wire* bundle (`Pczt::transparent()`) for
//!   `prevout_txid`, `prevout_index`, `sequence`, `value` and `script_pubkey`,
//!   which all have public getters and are already in exactly the device's
//!   representation; the Verifier's parsed bundle for `sighash_type`,
//!   `bip32_derivation` and the BIP 370 lock-time requirements, which have
//!   none.
//! - **Orchard / Ironwood** — entirely from the Verifier's parsed bundle: the
//!   wire type exposes no getter for `recipient`, `value`, `rho`, `rseed`,
//!   `alpha` or `zip32_derivation`.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::convert::Infallible;

use ff::PrimeField;
use orchard::{bundle::BundleVersion, keys::Scope, pczt::VerifyError};
use pczt::{
    roles::verifier::{OrchardError, TransparentError, Verifier},
    Pczt,
};
use zcash_address::{unified, ConversionError, TryFromAddress, ZcashAddress};
use zcash_keys::address::Receiver;
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    constants::V7_TX_VERSION,
    value::Zatoshis,
};
use zcash_transparent::address::TransparentAddress;
use zip32::AccountId;

use crate::apdu::encode::{
    BundleTrailerRecord, DerivationPath, OutputExtension, ShieldedActionRecord,
    ShieldedOutputExtensions, ShieldedPool, StreamPlan, TransparentDerivation,
    TransparentInputRecord, TransparentOutputRecord, TxFormat, Zip32Derivation,
    NOTE_VERSION_IRONWOOD, ORCHARD_RAW_ADDRESS_SIZE, SEED_FINGERPRINT_SIZE,
};
use crate::limits::{
    hash160, p2pkh_hash, valid_in_branch, validate_pczt_records, DeviceBounds, LimitViolation,
    Network, OutputExtensionSupport, Section, ShieldedOutputPolicy, MEMO_HASH_DISPLAY_LEN,
    V5_TX_VERSION, V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID,
};

mod shielded_output;

pub(crate) use self::shielded_output::{Review, ShieldedOutput};

/// The `common::Global` fields the `PCZT_HEADER` record needs.
///
/// Each is read through `pczt::common::Global`'s own accessor; see
/// [`read_global`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalFields {
    /// `tx_version` — 5 or 6.
    pub(crate) tx_version: u32,
    /// `version_group_id`.
    pub(crate) version_group_id: u32,
    /// `consensus_branch_id`, already a branch the protocol crate knows.
    pub(crate) consensus_branch_id: BranchId,
    /// `fallback_lock_time`, mirrored verbatim — see [`build_plan`] for why
    /// that is only sound when no transparent input imposes a lock time.
    pub(crate) fallback_lock_time: Option<u32>,
    /// `expiry_height`.
    pub(crate) expiry_height: BlockHeight,
    /// SLIP 44 coin type (133 mainnet, 1 testnet).
    pub(crate) coin_type: u32,
    /// `tx_modifiable` flags byte.
    pub(crate) tx_modifiable: u8,
}

impl GlobalFields {
    /// `tx_version` — 5 or 6.
    pub fn tx_version(&self) -> u32 {
        self.tx_version
    }

    /// `version_group_id`.
    pub fn version_group_id(&self) -> u32 {
        self.version_group_id
    }

    /// The consensus branch the transaction is built for.
    pub fn consensus_branch_id(&self) -> BranchId {
        self.consensus_branch_id
    }

    /// `fallback_lock_time`, mirrored verbatim.
    pub fn fallback_lock_time(&self) -> Option<u32> {
        self.fallback_lock_time
    }

    /// `expiry_height`.
    pub fn expiry_height(&self) -> BlockHeight {
        self.expiry_height
    }

    /// SLIP 44 coin type (133 mainnet, 1 testnet).
    pub fn coin_type(&self) -> u32 {
        self.coin_type
    }

    /// The `tx_modifiable` flags byte.
    pub fn tx_modifiable(&self) -> u8 {
        self.tx_modifiable
    }

    /// The transaction format these fields describe.
    ///
    /// Mirrors `parse_global` in the device's `src/parser/pczt/common.rs`,
    /// which accepts only the two `(tx_version, version_group_id)` pairs
    /// [`TxFormat`] names; anything else is
    /// [`PlanError::UnsupportedTxVersion`].
    ///
    /// # Errors
    ///
    /// [`PlanError::UnsupportedTxVersion`] when the transaction version and
    /// version group id are neither V5's nor V6's.
    pub fn format(&self) -> Result<TxFormat, PlanError> {
        match (self.tx_version, self.version_group_id) {
            (V5_TX_VERSION, V5_VERSION_GROUP_ID) => Ok(TxFormat::V5),
            (V6_TX_VERSION, V6_VERSION_GROUP_ID) => Ok(TxFormat::V6),
            (tx_version, version_group_id) => Err(PlanError::UnsupportedTxVersion {
                tx_version,
                version_group_id,
            }),
        }
    }
}

/// A PCZT this crate cannot turn into a device stream.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanError {
    /// The PCZT violates a transaction-wide invariant checked by the Verifier.
    InvalidPczt(pczt::ValidationError),
    /// The output's `user_address` does not identify its paid receiver on the
    /// transaction's network.
    UserAddressRefused {
        /// The output's section.
        section: Section,
        /// The output's index within the section.
        index: usize,
        /// Why the address was refused.
        reason: UserAddressRefusal,
    },
    /// `tx_version` / `version_group_id` are not a V5 or V6 pair.
    UnsupportedTxVersion {
        /// The transaction version.
        tx_version: u32,
        /// The version group id.
        version_group_id: u32,
    },
    /// `consensus_branch_id` is not a branch this crate's `zcash_protocol`
    /// knows.
    ///
    /// The device refuses it at the header (`BranchId::try_from` in
    /// `parse_global`, `src/parser/pczt/common.rs` @ `22dc385`) and the `pczt`
    /// extractor refuses it in the return path (`UnknownConsensusBranchId`).
    /// The device's set can be smaller: older app versions also refuse newer
    /// consensus branches this crate knows; that refusal is
    /// [`crate::limits::LimitViolation::BranchIdUnsupportedByDevice`].
    UnknownBranchId {
        /// The value in the PCZT.
        got: u32,
    },
    /// `consensus_branch_id` names a network upgrade the v5 and v6 transaction
    /// formats predate (Sprout through Canopy), under which the `pczt`
    /// extractor can produce no transaction (`UnsupportedConsensusBranchId`).
    BranchIdPredatesV5 {
        /// The value in the PCZT.
        got: u32,
    },
    /// The branch supports V5 but does not carry the declared transaction
    /// version; V6 requires NU6.3 or later.
    BranchIdVersionMismatch {
        /// The value in the PCZT.
        got: u32,
        /// The transaction version it was paired with.
        tx_version: u32,
    },
    /// The transparent bundle failed to parse.
    TransparentParse(String),
    /// The Orchard bundle failed to parse.
    OrchardParse(String),
    /// The Ironwood bundle failed to parse.
    IronwoodParse(String),
    /// A field the wire record needs is absent from the PCZT.
    MissingField {
        /// Which section.
        section: Section,
        /// Index within that section.
        index: usize,
        /// The PCZT field name.
        field: &'static str,
    },
    /// A transparent input does not carry exactly one `bip32_derivation`
    /// entry. The device reads the signing key locator from that entry alone
    /// (`PCZT_SIGN_TRANSPARENT` carries no path), so zero entries make the
    /// input unsignable and more than one is unrepresentable on the wire.
    TransparentDerivationCount {
        /// Index of the input.
        index: usize,
        /// Number of entries found.
        got: usize,
    },
    /// A transparent output carries more than one `bip32_derivation` entry;
    /// the wire format has a slot for zero or one.
    OutputDerivationCount {
        /// Index of the output.
        index: usize,
        /// Number of entries found.
        got: usize,
    },
    /// Shaping did not preserve the number of outputs in a section.
    ShapedOutputCountChanged {
        /// The affected section.
        section: Section,
    },
    /// A transparent input requires a lock time.
    ///
    /// The device does not run the BIP 370 lock-time determination: the
    /// per-input `required_time_lock_time` / `required_height_lock_time` fields
    /// are not part of the compact APDU subset, and `parse_global` assigns
    /// `locktime = fallback_lock_time.unwrap_or_default()` outright. A PCZT
    /// whose inputs impose a lock time would therefore be signed against a
    /// different `nLockTime` than the host computes, so it is refused rather
    /// than silently mis-signed.
    TransparentLockTimeRequired {
        /// Index of the input.
        index: usize,
    },
    /// A transparent input carries a `redeem_script`.
    ///
    /// The field belongs to a P2SH coin, and the only input this app signs
    /// for is P2PKH ([`crate::limits::LimitViolation::NonP2pkhInputScript`]);
    /// `zcash_transparent`'s own `Input::verify` refuses the combination as
    /// `NotP2sh`. It matters before that: the `pczt` Signer role keys an
    /// input's script code off `redeem_script.unwrap_or(script_pubkey)`
    /// (`append_signature`, `zcash_transparent` 0.10), so with the field set
    /// it looks the pubkey up under the redeem script's hash, finds no
    /// preimage, and refuses the device's signature — after the user has
    /// reviewed and approved the transaction and the device has signed the
    /// P2PKH digest, which the field does not change. No honest builder sets
    /// it on a P2PKH input; a hand-built or Combiner-modified PCZT can.
    RedeemScriptPresent {
        /// Index of the input.
        index: usize,
    },
    /// A non-empty shielded bundle whose wire `anchor` is absent.
    ///
    /// [ZIP 374] lets a V6 PCZT defer its anchors to proving time — the
    /// `SignerView::Compact` shape — and the `pczt` parser then substitutes
    /// the empty-tree placeholder. The bundle trailer the device reads
    /// carries the anchor and has no encoding for an absent one, so the only
    /// thing this crate could stream is the placeholder: an anchor the
    /// transaction does not carry. It is refused instead; the input to this
    /// crate is the `SignerView::Full` redaction, which keeps the anchor.
    /// (The V6 sighash does not commit to the anchor, so this is a matter of
    /// not sending the device invented data, not of a wrong digest.)
    ///
    /// On V5 the `pczt` parser refuses an absent anchor before this runs, as
    /// [`PlanError::OrchardParse`].
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    MissingAnchor {
        /// Which pool.
        section: Section,
    },
    /// The device's dummy-spend rule and the host's needs-a-signature rule
    /// disagree about this action.
    ///
    /// The device treats `spend_value == 0` as a dummy and refuses to sign it
    /// (`"PCZT orchard dummy spend must not be signed by the device"`), while
    /// the host-side finaliser treats "`spend_auth_sig` is absent" as needing a
    /// device signature. The two agree exactly when the IO Finalizer self-signed
    /// every zero-valued spend. They diverge for
    ///
    /// - a real spend of a zero-valued note, and
    /// - the wallet-controlled zero-value spends the post-NU6.3 Orchard builder
    ///   pairs with change outputs under the cross-address restriction,
    ///
    /// both of which leave a `spend_auth_sig` the device will never produce.
    /// Detecting it here fails closed before the first APDU instead of at the
    /// end of the ceremony.
    ///
    /// The unsigned zero-valued spend is the shape the post-NU6.3 builder
    /// emits for Orchard change (cross-address transfers are disabled at
    /// `orchard_v3`, so change is paired with a wallet-controlled zero-value
    /// spend the device will never sign): a transaction of that shape cannot
    /// be signed on this device at all.
    ///
    /// The action's value is deliberately not carried: it is a shielded
    /// amount, and an error is what a wallet logs.
    SpendClassificationMismatch {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
        /// Whether the action already carries a `spend_auth_sig`. `false`
        /// means an unsigned zero-valued spend; `true` a signed real one.
        already_signed: bool,
    },
    /// A spend still carries its `dummy_sk`.
    ///
    /// [ZIP 374]: "Signers MUST reject PCZTs that contain `dummy_sk` values".
    /// The IO Finalizer signs a dummy spend with its `dummy_sk` and clears
    /// the field; a PCZT that reaches a signer with one present has not been
    /// finalized, and is refused before the first APDU.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    DummySpendingKeyPresent {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// A real spend carries no `fvk`.
    ///
    /// `Signer::apply_orchard_spend_auth_signature` checks the spend's
    /// nullifier against its note components before it stores the
    /// device's signature, and tolerates only the four `Missing*` errors a
    /// compact view leaves behind; a missing `fvk` is not among them. Nothing
    /// on the wire needs the field, so a PCZT without it streams, is reviewed
    /// and approved, and fails in [`crate::apply`] afterwards. That is exactly
    /// what `zcash_client_backend::redact_pczt_for_batch_signer` produces — it
    /// clears the field by design — and why the input to this crate is the
    /// `SignerView::Full` redaction, which keeps it.
    MissingSpendFvk {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// An action's components do not agree with each other in a way the
    /// device, the `pczt` Signer role or the prover refuses.
    ///
    /// `check` names the field: `alpha` (zero, so `rk` would be the
    /// unrandomized `ak`), `cv_net` (not the commitment to the two values
    /// under `rcv`), `nullifier` (a real spend's note fields do not produce
    /// it under its `fvk`), `rk` (not `ak` randomized by `alpha`), or `cmx`
    /// (the output's recipient, value and `rseed` do not commit to it). The
    /// device runs the `cv_net`, `nullifier` and `rk` checks with its own key
    /// mid-stream and the `cmx` check for zero-valued outputs only; the
    /// Signer role runs the nullifier check before it stores a signature; the
    /// prover builds the output note from the declared `rseed` and fails on a
    /// `cmx` it does not commit to. Each is run here first, so that an opaque
    /// device refusal, or a failure after the review, is a named host error.
    ActionInconsistent {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
        /// Which check failed.
        check: &'static str,
        /// The `orchard` verifier's own error.
        error: String,
    },
    /// A real spend's `fvk` is not the caller's viewing key.
    ///
    /// The keys passed to [`build_plan_with_keys`] decide which outputs count
    /// as change and which the device will display; a key for another
    /// account would silently disable both accountings while the plan still
    /// reported its counts as exact, and the device — deriving its own key
    /// from the action's path — would refuse mid-stream. `orchard`'s
    /// `verify_nullifier` and `verify_rk` check the spend's `fvk` against the
    /// supplied key for every real spend, which is what binds the key to the
    /// PCZT.
    ViewingKeyMismatch {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// A shielded bundle whose version selects no note encryption domain, so
    /// the account's viewing keys cannot be applied to its outputs at all.
    ///
    /// Which domain an output was encrypted under is a property of its
    /// bundle — the value pool paired with the protocol version — and
    /// `orchard` owns that mapping ([`orchard::pczt::UnsupportedBundleVersion`]).
    /// For a pair it has no domain for, neither of the two trials
    /// [`Plan::displayed_shielded_outputs`] reproduces can be run, so the
    /// output is not classifiable as change, as displayed or as a dummy.
    ///
    /// Reading that as "the keys did not open it" would count every output of
    /// such a bundle as displayed and none as change: the host asserting an
    /// exact count for a bundle class it cannot interpret, against a device
    /// that would classify it some other way. It is refused before the first
    /// APDU instead. Without keys no trial is attempted at all, and the
    /// value-only count applies as it does for any bundle.
    ///
    /// No constructor of [`BundleVersion`] produces such a pair today, so no
    /// PCZT reaches this; it exists because
    /// a future pairing of variants `orchard` already has would change no
    /// enum and so break no exhaustive match upstream.
    UnsupportedBundleVersion {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
        /// The bundle version that has no note encryption domain.
        bundle_version: BundleVersion,
    },
    /// A nonzero shielded output that opens neither as change, as an
    /// outgoing payment, nor under any supplied sibling account's key.
    ///
    /// Without viewing keys the host cannot determine whether the device can
    /// open an output. See [`crate::viewing`].
    UndecryptableOutput {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// An output opens under keys supplied for the spending account as a
    /// destination account. The device does not accept this declaration.
    DeclaredAccountIsSpent {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
        /// The spending account.
        account: zip32::AccountId,
    },
    /// A note value above `MAX_MONEY`, which the device refuses at the
    /// action's value packet (`read_orchard_value` goes through
    /// `Zatoshis::from_nonnegative_i64_le_bytes`) and `orchard::value::NoteValue`
    /// does not bound.
    ValueOutOfRange {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
        /// Which value.
        field: &'static str,
    },
    /// A shielded bundle's `value_sum` is not the sum of its spend values
    /// less the sum of its output values, which the device checks at the
    /// trailer (`finish_orchard_value_sum_sign`) and refuses mid-stream.
    ValueSumMismatch {
        /// Which pool.
        section: Section,
    },
    /// A shielded bundle's `value_sum` does not fit in the `i64` the wire
    /// trailer carries.
    ValueSumOutOfRange {
        /// Which pool.
        section: Section,
    },
    /// A bundle's flags are not representable under its own `BundleVersion`.
    /// Cannot happen for a bundle the `orchard` crate parsed, but the
    /// conversion is fallible upstream.
    FlagsNotRepresentable {
        /// Which pool.
        section: Section,
    },
    /// An action's output pays a receiver other than its spent note's, in a
    /// bundle whose flags disable cross-address transfers.
    ///
    /// The Orchard pool's post-NU6.3 rule: a V6 transaction's Orchard bundle
    /// is `orchard_v3`, whose flags have no cross-address bit, so every
    /// action — padding included — must pay the receiver of the note it
    /// spends. `orchard` requires a signer to check it before signing
    /// (`Bundle::verify_cross_address_restriction`); the `pczt` Signer role
    /// does not, and the firmware reads the flags byte only to echo it
    /// (`parse_orchard_trailer`, `src/parser/pczt/orchard.rs` @ `22dc385`)
    /// and never compares the two receivers. Left unchecked, the whole
    /// transaction is streamed, reviewed, approved and signed, and refused
    /// by the IO Finalizer or the prover afterwards
    /// (`DisallowedCrossAddressTransfer`): a burnt approval for a condition
    /// the host could decide before the first APDU.
    CrossAddressTransferDisallowed {
        /// Which pool.
        section: Section,
    },
    /// The PCZT carries Sapling spends or outputs.
    ///
    /// The app has no PCZT Sapling command at all — the compact APDU subset
    /// covers transparent, Orchard and Ironwood only — so a Sapling bundle
    /// would be dropped from everything the user reviews and the device
    /// signs, and the signatures would commit to a sighash the finalized
    /// transaction does not have. The guard lives here rather than only in
    /// [`crate::session::validate_for_ledger`] so that
    /// [`build_plan`] cannot be used to plan such a transaction at all.
    SaplingPresent,
    /// A V5 transaction whose Ironwood bundle carries actions.
    ///
    /// The Ironwood pool exists only from V6, so a V5 stream never sends
    /// `PCZT_IRONWOOD_ACTION` and the device never sees the bundle: its
    /// actions would be invisible to both the on-device review and the
    /// device's signatures. This is the hazard class
    /// [`crate::session::LedgerViolation::SaplingPresent`] refuses for the
    /// Sapling pool, and the same predicate `Pczt::has_data_in_pool` applies.
    IronwoodOnV5 {
        /// Actions in the Ironwood bundle.
        actions: usize,
    },
}

impl core::fmt::Display for PlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PlanError::InvalidPczt(error) => write!(f, "invalid PCZT: {error}"),
            PlanError::UserAddressRefused {
                section,
                index,
                reason,
            } => {
                write!(
                    f,
                    "{section} {index} records the address the user entered, but {reason}"
                )
            }
            PlanError::UnsupportedTxVersion {
                tx_version,
                version_group_id,
            } => write!(
                f,
                "tx_version {tx_version} with version_group_id {version_group_id:#010x} is \
                 neither the V5 nor the V6 pair the device accepts"
            ),
            PlanError::UnknownBranchId { got } => write!(
                f,
                "consensus branch id {got:#010x} is not a network upgrade this crate knows; the \
                 device refuses it at the header and the PCZT extractor in the return path"
            ),
            PlanError::BranchIdPredatesV5 { got } => write!(
                f,
                "consensus branch id {got:#010x} names a network upgrade the v5 and v6 \
                 transaction formats predate; no transaction can be extracted under it"
            ),
            PlanError::BranchIdVersionMismatch { got, tx_version } => write!(
                f,
                "a v{tx_version} transaction is tagged with consensus branch id {got:#010x}, \
                 whose Orchard protocol revision is below the one the v6 format requires \
                 (NU6.3); the device would sign it and the PCZT extractor would then refuse it"
            ),
            PlanError::TransparentParse(message) => {
                write!(f, "the transparent bundle failed to parse: {message}")
            }
            PlanError::OrchardParse(message) => {
                write!(f, "the Orchard bundle failed to parse: {message}")
            }
            PlanError::IronwoodParse(message) => {
                write!(f, "the Ironwood bundle failed to parse: {message}")
            }
            PlanError::MissingField {
                section,
                index,
                field,
            } => write!(
                f,
                "{section} {index} is missing the `{field}` field the wire record needs"
            ),
            PlanError::TransparentDerivationCount { index, got } => write!(
                f,
                "transparent input {index} carries {got} bip32_derivation entries; the device \
                 reads the signing-key locator from exactly one"
            ),
            PlanError::OutputDerivationCount { index, got } => write!(
                f,
                "transparent output {index} carries {got} bip32_derivation entries; the wire \
                 format has a slot for zero or one"
            ),
            PlanError::ShapedOutputCountChanged { section } => {
                write!(f, "shaping changed the number of {section} outputs")
            }
            PlanError::TransparentLockTimeRequired { index } => write!(
                f,
                "transparent input {index} requires a lock time, which the device's compact APDU \
                 subset does not carry; signing would commit to a different nLockTime than the \
                 host computes"
            ),
            PlanError::RedeemScriptPresent { index } => write!(
                f,
                "transparent input {index} carries a redeem_script, which belongs to a P2SH coin; \
                 the app signs P2PKH inputs only, and the PCZT Signer role would key the script \
                 code off the redeem script and refuse the signature after the review"
            ),
            PlanError::MissingAnchor { section } => write!(
                f,
                "the {section} bundle is non-empty but its anchor is deferred (absent); the \
                 wire trailer has no encoding for an absent anchor, and this crate takes the \
                 SignerView::Full redaction, which keeps it"
            ),
            PlanError::SpendClassificationMismatch {
                section,
                index,
                already_signed: false,
            } => write!(
                f,
                "{section} {index} is a zero-valued spend with no spend_auth_sig: the device \
                 takes it for a dummy and will not sign it, and the host has nothing else to \
                 sign it with. This is the shape the post-NU6.3 builder gives Orchard change, \
                 and a transaction of that shape cannot be signed on this device"
            ),
            PlanError::SpendClassificationMismatch {
                section,
                index,
                already_signed: true,
            } => write!(
                f,
                "{section} {index} is a real spend that already carries a spend_auth_sig; \
                 the device would sign it again on request and the host would not ask, so the \
                 two signing loops would count different sets"
            ),
            PlanError::DummySpendingKeyPresent { section, index } => write!(
                f,
                "{section} {index} still carries its dummy_sk; ZIP 374 requires a signer to \
                 refuse it, and a PCZT with one has not been through the IO Finalizer"
            ),
            PlanError::MissingSpendFvk { section, index } => write!(
                f,
                "{section} {index} is a real spend with no `fvk`; the PCZT Signer role needs it \
                 to accept the device's signature, so the failure would land only after the \
                 review. Redact the PCZT with `SignerView::Full`; the batch-signer view clears \
                 the field"
            ),
            PlanError::ActionInconsistent {
                section,
                index,
                check,
                error,
            } => write!(
                f,
                "{section} {index} fails the {check} consistency check ({error}); the PCZT \
                 Signer role would refuse the device's signature after the review"
            ),
            PlanError::ViewingKeyMismatch { section, index } => write!(
                f,
                "{section} {index}'s `fvk` is not the viewing key supplied for this account; \
                 the PCZT was built for another account, or the wrong key was supplied"
            ),
            PlanError::UnsupportedBundleVersion {
                section,
                index,
                bundle_version,
            } => write!(
                f,
                "no note encryption domain is defined for the {section} bundle's {:?} value pool \
                 under protocol version {:?}, so neither of the decryption trials that classify \
                 {section} {index}'s output can be run; the host cannot reproduce the device's \
                 review of such a bundle and refuses before the first APDU",
                bundle_version.value_pool(),
                bundle_version.protocol_version()
            ),
            PlanError::UndecryptableOutput { section, index } => write!(
                f,
                "{section} {index} is a nonzero output that opens under neither the account's \
                 internal incoming viewing key nor its external outgoing viewing key; the \
                 device refuses it mid-stream as an output it cannot decrypt"
            ),
            PlanError::DeclaredAccountIsSpent {
                section,
                index,
                account,
            } => write!(
                f,
                "{section} {index} would declare the spending account {} as a destination",
                u32::from(*account)
            ),
            PlanError::ValueOutOfRange {
                section,
                index,
                field,
            } => write!(
                f,
                "{section} {index}'s {field} is above MAX_MONEY, which the device refuses at \
                 the value packet"
            ),
            PlanError::ValueSumMismatch { section } => write!(
                f,
                "the {section} bundle's value_sum is not the sum of its spend values less the \
                 sum of its output values, which the device refuses at the trailer"
            ),
            PlanError::ValueSumOutOfRange { section } => write!(
                f,
                "the {section} bundle's value_sum does not fit in the i64 the wire trailer \
                 carries"
            ),
            PlanError::FlagsNotRepresentable { section } => write!(
                f,
                "the {section} bundle's flags are not representable under its own BundleVersion"
            ),
            PlanError::CrossAddressTransferDisallowed { section } => write!(
                f,
                "the {section} bundle pays an output to a receiver other than its spent note's, \
                 and the bundle's flags disable cross-address transfers; the device would sign \
                 it and the IO Finalizer or the prover would then refuse it"
            ),
            PlanError::SaplingPresent => write!(
                f,
                "the PCZT carries Sapling spends or outputs, and the app has no PCZT Sapling \
                 command: a Sapling bundle would be invisible to both the on-device review and \
                 the device's signatures"
            ),
            PlanError::IronwoodOnV5 { actions } => write!(
                f,
                "a V5 transaction carries {actions} Ironwood action(s); the Ironwood pool exists \
                 only from V6, so a V5 stream never sends them and they would be invisible to \
                 both the on-device review and the device's signatures"
            ),
        }
    }
}

impl core::error::Error for PlanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidPczt(error) => Some(error),
            Self::UserAddressRefused { reason, .. } => Some(reason),
            _ => None,
        }
    }
}

/// Why an output's `user_address` was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserAddressRefusal {
    /// The string is not a Zcash address.
    NotAnAddress,
    /// The address is for a different network.
    WrongNetwork {
        /// The transaction's network.
        expected: NetworkType,
        /// The address's network.
        actual: NetworkType,
    },
    /// The address does not contain the paid receiver, or the output has none.
    MissingPaidReceiver,
    /// The transaction's coin type does not name a supported network.
    UnknownNetwork,
}

impl core::fmt::Display for UserAddressRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAnAddress => f.write_str("it is not a Zcash address"),
            Self::WrongNetwork { expected, actual } => {
                write!(
                    f,
                    "it belongs to {actual:?}; the transaction uses {expected:?}"
                )
            }
            Self::MissingPaidReceiver => {
                f.write_str("it does not contain the receiver of this output")
            }
            Self::UnknownNetwork => f.write_str("the transaction's network is unknown"),
        }
    }
}

impl core::error::Error for UserAddressRefusal {}

/// Retains the original ZIP 316 revision and items from a parsed address.
struct DecodedUnifiedAddress(unified::Address);

impl TryFromAddress for DecodedUnifiedAddress {
    type Error = Infallible;

    fn try_from_unified(
        _: NetworkType,
        address: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self(address))
    }
}

fn check_user_address(
    encoded: &str,
    receiver: Option<Receiver>,
    network: Option<NetworkType>,
) -> Result<Option<unified::Address>, UserAddressRefusal> {
    let address =
        ZcashAddress::try_from_encoded(encoded).map_err(|_| UserAddressRefusal::NotAnAddress)?;
    let receiver = receiver.ok_or(UserAddressRefusal::MissingPaidReceiver)?;
    let network = network.ok_or(UserAddressRefusal::UnknownNetwork)?;
    if receiver.corresponds_on(network, &address) {
        // Conversion borrows no encoded text and preserves all UA items.
        // A matching legacy transparent or TEX address has no UA to return.
        return Ok(address
            .convert::<DecodedUnifiedAddress>()
            .ok()
            .map(|address| address.0));
    }
    if !receiver.corresponds(&address) {
        return Err(UserAddressRefusal::MissingPaidReceiver);
    }
    match address.convert_if_network::<DecodedUnifiedAddress>(network) {
        Err(ConversionError::IncorrectNetwork { expected, actual }) => {
            Err(UserAddressRefusal::WrongNetwork { expected, actual })
        }
        _ => Err(UserAddressRefusal::MissingPaidReceiver),
    }
}

/// How the device renders one displayed shielded output's memo, which is
/// what its memo retention budget is counted over.
///
/// Mirrors `memo_display` in `src/parser/pczt.rs` @ `3cabb654`. The budget
/// itself is applied in [`validate_plan`], in stream order,
/// because whether a text memo is kept as text depends on what the earlier
/// outputs retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoDisplay {
    /// An empty memo — `0xF6` followed by zeros, or all zeros — retains
    /// nothing.
    Empty,
    /// A memo the device shows as text when the text fits what is left of the
    /// budget: its tag byte is at most `0xF4` and the bytes up to the last
    /// nonzero one are printable ASCII. It then retains that many bytes; past
    /// the budget it is rendered as its hash instead.
    Text(usize),
    /// Any other memo is rendered as its hash and retains
    /// [`crate::limits::MEMO_HASH_DISPLAY_LEN`] bytes.
    Hashed,
}

/// The largest memo tag byte that marks a text memo (ZIP 302).
const MEMO_TEXT_MAX_TAG: u8 = 0xF4;

/// The tag byte of an empty memo (ZIP 302).
const MEMO_EMPTY_TAG: u8 = 0xF6;

/// Classifies a memo the way the device's `memo_display` does.
pub(crate) fn memo_display(memo: &[u8; crate::viewing::MEMO_SIZE]) -> MemoDisplay {
    if memo[0] == MEMO_EMPTY_TAG && memo[1..].iter().all(|byte| *byte == 0) {
        return MemoDisplay::Empty;
    }
    let Some(len) = memo
        .iter()
        .rposition(|byte| *byte != 0)
        .map(|index| index + 1)
    else {
        return MemoDisplay::Empty;
    };
    // Printable ASCII is valid UTF-8, so the firmware's `from_utf8` step is
    // implied by its `is_displayable_memo_text`.
    let printable = memo[..len].iter().all(|byte| (0x20..=0x7E).contains(byte));
    if memo[0] <= MEMO_TEXT_MAX_TAG && printable {
        MemoDisplay::Text(len)
    } else {
        MemoDisplay::Hashed
    }
}

/// A [`StreamPlan`] plus the bookkeeping the session layer needs on top of it.
///
/// # Seed fingerprints are not sent
///
/// Every derivation record on the wire carries zeros where the PCZT carries
/// the wallet's ZIP 32 seed fingerprint: the fingerprint is a stable
/// identifier of the seed, with no business crossing the device link — a BLE
/// link in particular — on every transaction. Withholding it costs nothing,
/// because the pinned firmware reads the field out of every derivation and
/// only logs it, in the transparent, Orchard and Ironwood parsers alike
/// (`src/parser/pczt/transparent.rs`, `orchard.rs` and `ironwood.rs` @
/// `22dc385`). The PCZT itself is not touched: [`crate::shape`] keeps the real fingerprint on every derivation
/// it stamps, so the PCZT a wallet gets back is attributable. A firmware that
/// starts checking the field moves the pin; the crate docs list it among the
/// things a pin move re-checks.
#[derive(Clone, PartialEq, Eq)]
pub struct Plan {
    /// The records to stream, in wire order.
    pub(crate) stream: StreamPlan,
    /// The `Global` fields the header was built from.
    pub(crate) global: GlobalFields,
    /// Indices of Orchard actions the device will sign, ascending. Dummies are
    /// excluded: the device refuses them and counts its signing loop over this
    /// set only.
    pub(crate) orchard_real_spends: Vec<usize>,
    /// The same for the Ironwood bundle.
    pub(crate) ironwood_real_spends: Vec<usize>,
    shielded_outputs: ShieldedOutputClassifications,
    /// A projection for the public borrowed-slice getter. `None` also records
    /// missing viewing keys even when there are no shielded outputs.
    displayed_memos: Option<Vec<(Section, usize, MemoDisplay)>>,
    /// Actions whose `zip32_derivation` was absent and was replaced by a
    /// placeholder so the plan could still be built for validation.
    ///
    /// A plan built after [`crate::shape`] has run must have this empty; the
    /// session layer asserts that.
    pub(crate) missing_zip32: Vec<(Section, usize)>,
}

/// Classifications in action order, with the policy used for the plan's getters.
#[derive(Clone, PartialEq, Eq)]
struct ShieldedOutputClassifications {
    orchard: Vec<ShieldedOutput>,
    ironwood: Vec<ShieldedOutput>,
    policy: ShieldedOutputPolicy,
}

impl core::fmt::Debug for Plan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Plan")
            .field("stream", &self.stream)
            .field("global", &self.global)
            .field("orchard_real_spends", &self.orchard_real_spends)
            .field("ironwood_real_spends", &self.ironwood_real_spends)
            .field("missing_zip32", &self.missing_zip32)
            .finish_non_exhaustive()
    }
}

impl Plan {
    /// The wire records, in stream order.
    pub fn stream(&self) -> &StreamPlan {
        &self.stream
    }

    /// The header fields the plan was built from.
    pub fn global(&self) -> &GlobalFields {
        &self.global
    }

    /// Indices of the Orchard actions the device is asked to sign.
    pub fn orchard_real_spends(&self) -> &[usize] {
        &self.orchard_real_spends
    }

    /// Indices of the Ironwood actions the device is asked to sign.
    pub fn ironwood_real_spends(&self) -> &[usize] {
        &self.ironwood_real_spends
    }

    /// The actions that carried no `zip32_derivation`, as `(section, index)`.
    pub fn missing_zip32(&self) -> &[(Section, usize)] {
        &self.missing_zip32
    }

    /// The shielded outputs charged against the displayed-output budget
    /// before any change is revealed. The final review can also show change.
    /// Without viewing keys this counts nonzero shielded outputs, which can
    /// overcount change and undercount zero-valued payments on legacy firmware.
    pub fn displayed_shielded_outputs(&self) -> usize {
        self.displayed_count(self.shielded_outputs.policy)
    }

    /// The shielded outputs retained as change before deciding which outputs
    /// to show, or `None` when the plan was built without viewing keys.
    pub fn shielded_change_outputs(&self) -> Option<usize> {
        self.change_count(self.shielded_outputs.policy)
    }

    /// Memo dispositions for the pre-reveal displayed-output slots, in stream
    /// order, before applying the retention budget. `None` without viewing keys.
    pub fn displayed_memos(&self) -> Option<&[(Section, usize, MemoDisplay)]> {
        self.displayed_memos.as_deref()
    }

    /// The transaction format the plan streams.
    pub fn format(&self) -> TxFormat {
        self.stream.format()
    }

    /// Whether [`Self::displayed_shielded_outputs`] is exact for the device's
    /// pre-reveal budget (`true`) or counts the nonzero outputs (`false`).
    ///
    /// This is exact when the plan was built with the account's viewing keys.
    pub fn displayed_count_is_exact(&self) -> bool {
        self.displayed_memos.is_some()
    }

    /// One classification per shielded action, in stream order.
    pub(crate) fn shielded_outputs(
        &self,
    ) -> impl Iterator<Item = (Section, usize, ShieldedOutput)> + '_ {
        [
            (Section::Orchard, self.shielded_outputs.orchard.as_slice()),
            (Section::Ironwood, self.shielded_outputs.ironwood.as_slice()),
        ]
        .into_iter()
        .flat_map(|(section, outputs)| {
            outputs
                .iter()
                .copied()
                .enumerate()
                .map(move |(index, output)| (section, index, output))
        })
    }

    fn reviews(
        &self,
        policy: ShieldedOutputPolicy,
    ) -> impl Iterator<Item = (Section, usize, Review)> + '_ {
        self.shielded_outputs()
            .zip(
                self.stream
                    .orchard_actions()
                    .iter()
                    .chain(self.stream.ironwood_actions().unwrap_or_default()),
            )
            .map(move |((section, index, output), record)| {
                let account = record
                    .extension()
                    .and_then(OutputExtension::destination_account);
                (
                    section,
                    index,
                    output.review_with_declaration(policy, account),
                )
            })
    }

    fn displayed_count(&self, policy: ShieldedOutputPolicy) -> usize {
        self.reviews(policy)
            .filter(|(_, _, review)| matches!(review, Review::Displayed(_)))
            .count()
    }

    fn review_memos(
        &self,
        policy: ShieldedOutputPolicy,
    ) -> impl Iterator<Item = (Section, usize, MemoDisplay)> + '_ {
        self.reviews(policy)
            .filter_map(|(section, index, review)| match review {
                Review::Displayed(Some(memo)) => Some((section, index, memo)),
                _ => None,
            })
    }

    fn change_count(&self, policy: ShieldedOutputPolicy) -> Option<usize> {
        self.displayed_count_is_exact().then(|| {
            self.reviews(policy)
                .filter(|(_, _, review)| *review == Review::Change)
                .count()
        })
    }

    /// `review_outputs` reveals change when there is no external recipient.
    /// `reveal_transparent_change` on newer apps does not affect this
    /// shielded count: a valid plan cannot have both kinds of change.
    fn reveals_change(&self, displayed_shielded: usize) -> bool {
        displayed_shielded == 0
            && self
                .stream
                .transparent_outputs
                .iter()
                .all(|output| output.derivation.is_some())
    }
}

/// Reads the `common::Global` fields.
///
/// Every field is taken through `pczt::common::Global`'s own accessor.
///
/// # Errors
///
/// [`PlanError::UnsupportedTxVersion`] for V7, or [`PlanError::UnknownBranchId`]
/// when `consensus_branch_id` is not a branch this crate's `zcash_protocol` knows.
pub fn read_global(pczt: &Pczt) -> Result<GlobalFields, PlanError> {
    let global = pczt.global();

    // V7 has no Ledger wire format, regardless of its branch or bundles.
    if *global.tx_version() == V7_TX_VERSION {
        return Err(PlanError::UnsupportedTxVersion {
            tx_version: *global.tx_version(),
            version_group_id: *global.version_group_id(),
        });
    }

    let got = *global.consensus_branch_id();
    let consensus_branch_id =
        BranchId::try_from(got).map_err(|_| PlanError::UnknownBranchId { got })?;

    Ok(GlobalFields {
        tx_version: *global.tx_version(),
        version_group_id: *global.version_group_id(),
        consensus_branch_id,
        fallback_lock_time: *global.fallback_lock_time(),
        expiry_height: BlockHeight::from_u32(*global.expiry_height()),
        coin_type: *global.coin_type(),
        tx_modifiable: *global.tx_modifiable(),
    })
}

/// [`crate::limits::validate_records`] plus the checks that need the whole [`Plan`]
/// rather than only its wire records.
///
/// Those are: the shielded displayed-output budget, which is counted from the
/// PCZT (see [`Plan::displayed_shielded_outputs`]) and has no representation
/// in the [`crate::apdu::encode::StreamPlan`] the device is sent; the memo
/// retention budget and, on an app before v3.9.4, any memo the review would
/// hash, for a plan built with viewing keys; identifiable shielded payments
/// that would go unreviewed under the supplied bounds; a review with no output
/// on it; change compatibility and the retained shielded output budget; and
/// an unmarked twin of a transparent change output.
///
/// # Errors
///
/// `Err` with every violation [`crate::limits::validate_records`] finds,
/// except for missing ZIP 32 paths that shaping will fill, plus, from the whole
/// plan, [`LimitViolation::TooManyDisplayedShieldedOutputs`],
/// [`LimitViolation::MemoRetentionBudgetExceeded`],
/// [`LimitViolation::HashedMemoUnsupported`],
/// [`LimitViolation::NoReviewableOutputs`],
/// [`LimitViolation::ZeroValuedOutputNotReviewed`],
/// [`LimitViolation::ShieldedOutputAuthenticationRequired`],
/// [`LimitViolation::DeclaredOutputUnreadable`],
/// [`LimitViolation::TooManyChangeOutputs`],
/// [`LimitViolation::TooManyTransparentChangeOutputs`],
/// [`LimitViolation::MixedTransparentAndShieldedChange`],
/// [`LimitViolation::TooManyRetainedShieldedOutputs`],
/// [`LimitViolation::TooManyRevealedChangeOutputs`], and
/// [`LimitViolation::UnmarkedChangeOutput`].
pub fn validate_plan(plan: &Plan, bounds: &DeviceBounds) -> Result<(), Vec<LimitViolation>> {
    let mut out = match validate_pczt_records(&plan.stream, bounds, &plan.missing_zip32) {
        Ok(()) => Vec::new(),
        Err(violations) => violations,
    };

    let policy = bounds.shielded_output_policy();
    let mut displayed = 0;
    let mut shielded_change = 0;
    let mut memo_budget = Some(bounds.retained_memo_bytes);
    for (section, index, review) in plan.reviews(policy) {
        match review {
            Review::Change => shielded_change += 1,
            Review::Displayed(memo) => {
                displayed += 1;
                let (Some(memo), Some(remaining)) = (memo, memo_budget.as_mut()) else {
                    continue;
                };
                // `memo_display` runs in stream order and retains a hash
                // for text that no longer fits. Stop charging memos after
                // exhaustion, but continue counting the outputs.
                match memo {
                    MemoDisplay::Empty => continue,
                    MemoDisplay::Text(len) if len <= *remaining => {
                        *remaining -= len;
                        continue;
                    }
                    MemoDisplay::Text(_) | MemoDisplay::Hashed => {}
                }
                if MEMO_HASH_DISPLAY_LEN > *remaining {
                    out.push(LimitViolation::MemoRetentionBudgetExceeded {
                        section,
                        index,
                        max: bounds.retained_memo_bytes,
                    });
                    memo_budget = None;
                } else {
                    if !bounds.hashed_memo_review() {
                        out.push(LimitViolation::HashedMemoUnsupported { section, index });
                    }
                    *remaining -= MEMO_HASH_DISPLAY_LEN;
                }
            }
            Review::UnreviewedPayment => {
                out.push(LimitViolation::ZeroValuedOutputNotReviewed { section, index });
            }
            Review::Unopened => {
                out.push(LimitViolation::ShieldedOutputAuthenticationRequired { section, index });
            }
            Review::DeclaredUnreadable => {
                out.push(LimitViolation::DeclaredOutputUnreadable { section, index });
            }
            Review::Dummy | Review::Unknown => {}
        }
    }

    let exact = plan.displayed_count_is_exact();
    let max_displayed = bounds.displayed_shielded_outputs;
    if displayed > max_displayed {
        out.push(LimitViolation::TooManyDisplayedShieldedOutputs {
            got: displayed,
            max: max_displayed,
            exact,
        });
    }

    // Change can be revealed when there are no displayed outputs. Legacy
    // firmware can also review a zero-valued note if a key opens it; firmware
    // that skips all undeclared zero-valued notes needs no keys for this check:
    // the keyless displayed count is zero exactly when there is no nonzero note.
    let shielded = exact.then_some(shielded_change);
    let no_shielded_review = displayed == 0
        && match shielded {
            Some(count) => count == 0,
            None => policy == ShieldedOutputPolicy::AuthenticatedChange,
        };
    if plan.stream.transparent_outputs.is_empty() && no_shielded_review {
        out.push(LimitViolation::NoReviewableOutputs);
    }

    // A transparent output is change exactly when its own record carries a
    // derivation. This remains knowable with no shielded viewing keys.
    let outputs = &plan.stream.transparent_outputs;
    let transparent_change = outputs
        .iter()
        .filter(|output| output.derivation.is_some())
        .count();
    if let crate::limits::ChangeRule::Split {
        transparent: max_transparent,
        retained: max_retained,
    } = bounds.rules.change
    {
        if transparent_change > max_transparent {
            out.push(LimitViolation::TooManyTransparentChangeOutputs {
                got: transparent_change,
                max: max_transparent,
            });
        }
        if let Some(shielded_change) = shielded {
            if transparent_change != 0 && shielded_change != 0 {
                out.push(LimitViolation::MixedTransparentAndShieldedChange);
            }
            let retained = displayed + shielded_change;
            if retained > max_retained {
                out.push(LimitViolation::TooManyRetainedShieldedOutputs {
                    got: retained,
                    max: max_retained,
                });
            }
            if shielded_change > max_displayed && plan.reveals_change(displayed) {
                out.push(LimitViolation::TooManyRevealedChangeOutputs {
                    got: shielded_change,
                    max: max_displayed,
                });
            }
        }
    } else {
        let got = shielded.unwrap_or(0) + transparent_change;
        let max = bounds.change_outputs();
        if got > max {
            out.push(LimitViolation::TooManyChangeOutputs { got, max, shielded });
        }
    }

    // The same per-output rule means an unmarked output paying the change
    // address is shown as a payment to a third party; see
    // `LimitViolation::UnmarkedChangeOutput`.
    for (change, marked) in outputs.iter().enumerate() {
        let Some(derivation) = &marked.derivation else {
            continue;
        };
        let change_hash = hash160(&derivation.pubkey);
        for (index, other) in outputs.iter().enumerate() {
            if other.derivation.is_none() && p2pkh_hash(&other.script_pubkey) == Some(change_hash) {
                out.push(LimitViolation::UnmarkedChangeOutput { change, index });
            }
        }
    }

    if out.is_empty() {
        Ok(())
    } else {
        Err(out)
    }
}

/// Checks whether the consensus branch carries the transaction format, using
/// the version predicate in `parse_global` from firmware 3.10.0. [`read_global`]
/// has already rejected an unrecognized branch.
///
/// # Errors
///
/// [`PlanError::BranchIdPredatesV5`] for a branch that predates V5, and
/// [`PlanError::BranchIdVersionMismatch`] for a branch that carries V5
/// but not the requested format.
pub fn check_branch_id(global: &GlobalFields, format: TxFormat) -> Result<(), PlanError> {
    let branch = global.consensus_branch_id;
    let got = u32::from(branch);
    if valid_in_branch(format, branch) {
        Ok(())
    } else if !valid_in_branch(TxFormat::V5, branch) {
        Err(PlanError::BranchIdPredatesV5 { got })
    } else {
        Err(PlanError::BranchIdVersionMismatch {
            got,
            tx_version: global.tx_version,
        })
    }
}

/// Maps a PCZT onto the device's wire records.
///
/// # `fallback_lock_time`
///
/// The field is mirrored verbatim, as `ledger-zcash-utils`' `parse_global`
/// does. That is only equivalent to the BIP 370 determination when no
/// transparent input imposes a lock time, because the device applies
/// `locktime = fallback_lock_time.unwrap_or_default()` directly and never sees
/// the per-input requirements. [`PlanError::TransparentLockTimeRequired`]
/// enforces the precondition rather than leaving it implicit.
///
/// # `sequence`
///
/// Also mirrored verbatim (`Option<u32>`, `None` meaning the device's
/// `DEFAULT_SEQUENCE`), matching both the PCZT field and the host contract.
///
/// # Missing `zip32_derivation`
///
/// An action without one gets a placeholder (zeroed fingerprint, empty path)
/// and is recorded in [`Plan::missing_zip32`], so that a plan can be built for
/// validation *before* [`crate::shape`] stamps the real paths. A plan whose
/// `missing_zip32` is non-empty must never be streamed: the device rejects an
/// action with no path.
///
/// # Errors
///
/// As [`build_plan_with_keys`].
pub fn build_plan(pczt: &Pczt) -> Result<Plan, PlanError> {
    build_plan_with_keys(pczt, None)
}

/// [`build_plan`], with the account's shielded viewing keys.
///
/// The review getters use the legacy classification: a match of the compact
/// ciphertext under the internal IVK is change, and a payment recoverable
/// under the external OVK is displayed even at zero value. No destination
/// declarations are attached without bounds. Use
/// [`crate::session::validate_for_ledger_with_keys`] to build against specific
/// device bounds, or [`crate::session::preflight`] for a particular device and
/// spending account.
///
/// The keys do two things. They classify each shielded output as change or as
/// displayed, the way the device does: with them,
/// [`Plan::displayed_shielded_outputs`] is the device's own count and
/// [`Plan::shielded_change_outputs`] is populated; without them the first is a
/// count over the nonzero outputs, which the device's own can exceed as well
/// as fall short of, and the second is `None`. And they are bound to the PCZT:
/// every real spend's `fvk` must be the supplied key
/// ([`PlanError::ViewingKeyMismatch`]), and its `rk` must be that key's `ak`
/// randomized by the streamed `alpha`, which is the check the device runs with
/// its own key mid-stream. Everything else about the plan is identical, so a
/// caller with no key loses nothing but precision.
///
/// # The shielded bundles
///
/// The wire records are the device's whole view of the transaction, so each
/// Orchard-protocol bundle must arrive complete and self-consistent; the
/// input this crate is written for is the `SignerView::Full` redaction of a
/// PCZT the IO Finalizer has finished with.
///
/// Complete: every action carries its spend's `recipient`, `value`, `rho`,
/// `rseed` and `alpha`, its output's `recipient`, `value` and `rseed`, and the
/// action's own `rcv`; every real spend carries its `fvk`; and a non-empty
/// bundle carries its anchor. `zip32_derivation` is the one field a plan can
/// be built without — see "Missing `zip32_derivation`" on [`build_plan`]. The
/// `Compact` redaction, which drops the `fvk` and the anchors, is not enough.
///
/// Self-consistent: no spend carries a `dummy_sk` or a zero `alpha`;
/// `spend_auth_sig` is present on exactly the zero-valued spends, because the
/// device signs exactly the others; no value exceeds `MAX_MONEY`; and the
/// bundle's `value_sum` is what its actions add up to and fits in an `i64`.
/// Each action's components must agree — `cv_net` with the two values under
/// `rcv`, `cmx` with the output's recipient, value and `rseed`, and a real
/// spend's `rk` and nullifier with its `fvk` — and, where the bundle's flags
/// disable cross-address transfers, every output must pay the receiver of the
/// note its action spends.
///
/// Each of those has a [`PlanError`] of its own, whose docs say what refuses
/// it and when: the host here, the device mid-stream, the `pczt` Signer role
/// in the return path, or the prover.
///
/// # One signer
///
/// Every action is taken to be this account's: the device is asked to sign
/// exactly the real spends that arrive without a `spend_auth_sig`. A PCZT
/// still travelling between signers, whose unsigned real spends are not all
/// this device's, is planned as if the device could produce every one of
/// them, and the device would sign each with the key it derives at that
/// action's own path. Two checks stand in the way: with the account's viewing
/// keys, every real spend's `fvk` must be the supplied key
/// ([`PlanError::ViewingKeyMismatch`]), and [`crate::shape`] refuses a bundle
/// whose actions do not share one account path
/// ([`crate::shape::ShapeError::NonUniformPath`]). Neither reaches a
/// co-signer's action at that same path whose derivation the PCZT does not
/// carry, so a multi-party PCZT has to be split by signer before it gets
/// here.
///
/// # Errors
///
/// Every [`PlanError`]: [`PlanError::SaplingPresent`] for a Sapling bundle;
/// what [`read_global`], [`GlobalFields::format`] and [`check_branch_id`]
/// refuse in the `Global`; [`PlanError::TransparentParse`],
/// [`PlanError::OrchardParse`] and [`PlanError::IronwoodParse`] when an
/// upstream parser refuses a bundle; [`PlanError::IronwoodOnV5`] for Ironwood
/// actions on a V5 transaction; [`PlanError::CrossAddressTransferDisallowed`]
/// for an action of a restricted bundle that pays a receiver other than the
/// one it spends from; per transparent record
/// [`PlanError::TransparentLockTimeRequired`],
/// [`PlanError::RedeemScriptPresent`],
/// [`PlanError::TransparentDerivationCount`] and
/// [`PlanError::OutputDerivationCount`]; and per action a missing field, a
/// value past `MAX_MONEY`, a component that does not agree with the others
/// ([`PlanError::ActionInconsistent`]), a spend that contradicts its
/// classification, a dummy spending key left in place, a missing anchor, a
/// value sum that is not the actions' or does not fit the trailer, and,
/// with keys, a viewing key for another spending account or an output that
/// none of the applicable keys open.
/// [`PlanError::InvalidPczt`] reports a transaction-wide Verifier failure.
/// [`PlanError::UserAddressRefused`] reports a `user_address` that does not
/// identify the paid receiver on the transaction's network.
pub fn build_plan_with_keys(
    pczt: &Pczt,
    keys: Option<&crate::viewing::AccountViewingKeys>,
) -> Result<Plan, PlanError> {
    build_with_policy(
        pczt,
        keys,
        OutputSelection {
            review: ShieldedOutputPolicy::Legacy,
            extensions: OutputExtensionSupport::None,
            spending_account: None,
        },
        None,
    )
}

pub(crate) fn build_plan_for_bounds(
    pczt: &Pczt,
    keys: Option<&crate::viewing::AccountViewingKeys>,
    bounds: &DeviceBounds,
    spending_account: Option<AccountId>,
) -> Result<Plan, PlanError> {
    build_with_policy(
        pczt,
        keys,
        OutputSelection {
            review: bounds.shielded_output_policy(),
            extensions: bounds.output_extension_support(),
            spending_account,
        },
        None,
    )
}

/// Rebuilds the validated plan after the shaping Updater. `pczt` must be the
/// result of shaping the same PCZT that produced `before`, with the same
/// viewing keys. Shaping changes derivation metadata only; the shielded
/// action order, values, recipients, ciphertexts, bundle domains, and user
/// addresses are unchanged. A transparent output marked as change during
/// shaping drops its extension.
pub(crate) fn rebuild_plan_after_shape(
    pczt: &Pczt,
    keys: Option<&crate::viewing::AccountViewingKeys>,
    before: Plan,
) -> Result<Plan, PlanError> {
    let Plan {
        mut stream,
        shielded_outputs,
        ..
    } = before;
    for (section, before, after) in [
        (
            Section::TransparentOutput,
            stream.transparent_outputs.len(),
            pczt.transparent().outputs().len(),
        ),
        (
            Section::Orchard,
            stream.orchard_actions.len(),
            pczt.orchard().actions().len(),
        ),
        (
            Section::Ironwood,
            stream.ironwood_actions.as_deref().unwrap_or_default().len(),
            pczt.ironwood().actions().len(),
        ),
    ] {
        if before != after {
            return Err(PlanError::ShapedOutputCountChanged { section });
        }
    }
    let verified = VerifiedOutputs {
        classifications: shielded_outputs,
        transparent_extensions: stream
            .transparent_outputs
            .iter_mut()
            .map(TransparentOutputRecord::take_extension)
            .collect(),
        orchard_extensions: stream
            .orchard_actions
            .iter_mut()
            .map(|action| action.extension.take())
            .collect(),
        ironwood_extensions: stream
            .ironwood_actions
            .as_deref_mut()
            .unwrap_or_default()
            .iter_mut()
            .map(|action| action.extension.take())
            .collect(),
    };
    drop(stream);
    build_with_policy(
        pczt,
        keys,
        OutputSelection {
            review: verified.classifications.policy,
            extensions: OutputExtensionSupport::None,
            spending_account: None,
        },
        Some(&verified),
    )
}

struct VerifiedOutputs {
    classifications: ShieldedOutputClassifications,
    transparent_extensions: Vec<Option<OutputExtension>>,
    orchard_extensions: Vec<Option<ShieldedOutputExtensions>>,
    ironwood_extensions: Vec<Option<ShieldedOutputExtensions>>,
}

/// Rules for choosing shielded metadata from a verified output classification.
#[derive(Clone, Copy)]
struct OutputSelection {
    review: ShieldedOutputPolicy,
    extensions: OutputExtensionSupport,
    spending_account: Option<AccountId>,
}

impl OutputSelection {
    fn reports_user_address(self) -> bool {
        self.spending_account.is_some() && self.extensions.supports_user_address()
    }

    fn select_shielded_extension(
        self,
        record: ShieldedActionRecord,
        output: ShieldedOutput,
        user_address: Option<&unified::Address>,
        section: Section,
        index: usize,
    ) -> Result<ShieldedActionRecord, PlanError> {
        if let Some(spending_account) = self
            .spending_account
            .filter(|_| self.extensions.supports_destination_account())
        {
            if let Some(other) = output.other_account() {
                if spending_account == other.account {
                    return Err(PlanError::DeclaredAccountIsSpent {
                        section,
                        index,
                        account: other.account,
                    });
                }
                if !other.source_key_alias {
                    let address = user_address.filter(|_| {
                        self.extensions.supports_combined() && other.scope == Scope::External
                    });
                    return Ok(record.with_destination_account(other.account, address));
                }
            }
        }

        if let Some(address) = user_address.filter(|_| {
            self.reports_user_address()
                && matches!(output.review(self.review), Review::Displayed(Some(_)))
        }) {
            let pool = if section == Section::Ironwood {
                ShieldedPool::Ironwood
            } else {
                ShieldedPool::Orchard
            };
            Ok(record.with_user_address(pool, address))
        } else {
            Ok(record)
        }
    }
}

fn build_with_policy(
    pczt: &Pczt,
    keys: Option<&crate::viewing::AccountViewingKeys>,
    selection: OutputSelection,
    before_shape: Option<&VerifiedOutputs>,
) -> Result<Plan, PlanError> {
    let global = read_global(pczt)?;
    // No pool this plan cannot carry may hold data: a bundle the stream
    // never sends would be invisible to the review and the signatures alike.
    if pczt.has_data_in_pool(zcash_protocol::PoolType::SAPLING) {
        return Err(PlanError::SaplingPresent);
    }

    let format = global.format()?;
    check_branch_id(&global, format)?;
    let network = Network::from_coin_type(global.coin_type).map(Network::network_type);

    // The Ironwood section is parsed only for V6 below, so a V5 PCZT that
    // carries Ironwood actions has to be refused here rather than silently
    // planned without them. `validate_records`' "V6 iff Ironwood" check cannot
    // catch it: it compares against `stream.ironwood_actions`, which a V5 plan
    // leaves `None` by construction.
    if format == TxFormat::V5 {
        let actions = pczt.ironwood().actions().len();
        if actions != 0 {
            return Err(PlanError::IronwoodOnV5 { actions });
        }
    }

    let header = crate::apdu::encode::HeaderRecord {
        pczt_version: format.pczt_version(),
        tx_version: global.tx_version,
        version_group_id: global.version_group_id,
        consensus_branch_id: u32::from(global.consensus_branch_id),
        fallback_lock_time: global.fallback_lock_time,
        expiry_height: u32::from(global.expiry_height),
        coin_type: global.coin_type,
        tx_modifiable: global.tx_modifiable,
    };

    // Wire-side transparent fields, which are already in the device's
    // representation and need no parse.
    let wire_inputs = pczt.transparent().inputs();
    let wire_outputs = pczt.transparent().outputs();

    // Anchors are read from the wire bundle so that a *deferred* (absent)
    // anchor is distinguishable from a real one: the parser substitutes the
    // empty-tree placeholder for an absent anchor, and the parsed bundle then
    // cannot tell the two apart.
    let wire_orchard_anchor = *pczt.orchard().anchor();
    let wire_ironwood_anchor = *pczt.ironwood().anchor();

    let mut transparent_inputs = Vec::with_capacity(wire_inputs.len());
    let mut transparent_outputs = Vec::with_capacity(wire_outputs.len());
    let mut orchard = BundleRecords::default();
    let mut ironwood = BundleRecords::default();

    // The Verifier consumes the PCZT and lends the parsed bundles inside a
    // closure, so the conversions write into the slots above.
    // The clone copies every `alpha`, `rcv` and `rseed` into `pczt` types
    // that do not zeroize, as does every intermediate bundle the Verifier
    // builds; `Verifier::new` takes ownership and nothing upstream wipes, so
    // the `reserve_exact` discipline below covers this crate's own buffers
    // only.
    let verifier = Verifier::new(pczt.clone())
        .map_err(PlanError::InvalidPczt)?
        .with_transparent::<PlanError, _>(|bundle| {
            for (index, input) in bundle.inputs().iter().enumerate() {
                if input.required_time_lock_time().is_some()
                    || input.required_height_lock_time().is_some()
                {
                    return Err(TransparentError::Custom(
                        PlanError::TransparentLockTimeRequired { index },
                    ));
                }

                // A `redeem_script` belongs to a P2SH coin. On the P2PKH
                // inputs this app signs it only redirects the `pczt` Signer's
                // script code, and the signature the user approved fails to
                // apply; refused here rather than at `finish`.
                if input.redeem_script().is_some() {
                    return Err(TransparentError::Custom(PlanError::RedeemScriptPresent {
                        index,
                    }));
                }

                let wire = wire_inputs.get(index).ok_or_else(|| {
                    TransparentError::Custom(PlanError::TransparentParse(format!(
                        "input {index} is missing from the wire bundle"
                    )))
                })?;
                let derivation = sole_derivation(input.bip32_derivation()).ok_or(
                    TransparentError::Custom(PlanError::TransparentDerivationCount {
                        index,
                        got: input.bip32_derivation().len(),
                    }),
                )?;

                transparent_inputs.push(TransparentInputRecord {
                    prevout_txid: *wire.prevout_txid(),
                    prevout_index: *wire.prevout_index(),
                    sequence: *wire.sequence(),
                    value: *wire.value(),
                    script_pubkey: wire.script_pubkey().clone(),
                    sighash_type: input.sighash_type().encode(),
                    derivation,
                });
            }

            for (index, output) in bundle.outputs().iter().enumerate() {
                let user_address = if let (None, Some(address)) =
                    (before_shape, output.user_address().as_deref())
                {
                    let paid = TransparentAddress::from_script_pubkey(output.script_pubkey());
                    let address =
                        check_user_address(address, paid.map(Receiver::Transparent), network)
                            .map_err(|reason| {
                                TransparentError::Custom(PlanError::UserAddressRefused {
                                    section: Section::TransparentOutput,
                                    index,
                                    reason,
                                })
                            })?;
                    address.zip(paid)
                } else {
                    None
                };
                let wire = wire_outputs.get(index).ok_or_else(|| {
                    TransparentError::Custom(PlanError::TransparentParse(format!(
                        "output {index} is missing from the wire bundle"
                    )))
                })?;
                let derivation = match output.bip32_derivation().len() {
                    0 => None,
                    1 => Some(sole_derivation(output.bip32_derivation()).expect("len == 1")),
                    got => {
                        return Err(TransparentError::Custom(PlanError::OutputDerivationCount {
                            index,
                            got,
                        }))
                    }
                };

                let record = TransparentOutputRecord::new(
                    *wire.value(),
                    wire.script_pubkey().clone(),
                    derivation,
                );
                transparent_outputs.push(match (before_shape, user_address) {
                    (Some(before), _) => {
                        let previous = before.transparent_extensions.get(index).ok_or(
                            TransparentError::Custom(PlanError::ShapedOutputCountChanged {
                                section: Section::TransparentOutput,
                            }),
                        )?;
                        record.with_previous_extension(previous.as_ref())
                    }
                    (None, Some((address, paid))) if selection.reports_user_address() => {
                        record.with_user_address(&address, paid)
                    }
                    _ => record,
                });
            }

            Ok(())
        })
        .map_err(|e| match e {
            TransparentError::Custom(inner) => inner,
            other => PlanError::TransparentParse(format!("{other:?}")),
        })?;

    let verifier = verifier
        .with_orchard::<PlanError, _>(|bundle| {
            orchard = convert_bundle(
                Section::Orchard,
                bundle,
                wire_orchard_anchor,
                keys,
                network,
                before_shape.map(|before| {
                    (
                        before.classifications.orchard.as_slice(),
                        before.orchard_extensions.as_slice(),
                    )
                }),
                before_shape.is_none().then_some(selection),
            )
            .map_err(OrchardError::Custom)?;
            Ok(())
        })
        .map_err(|e| match e {
            OrchardError::Custom(inner) => inner,
            other => PlanError::OrchardParse(format!("{other:?}")),
        })?;

    // The Ironwood pool exists only from V6; below that the section is the
    // canonical empty bundle and parsing it would be meaningless work.
    if format == TxFormat::V6 {
        verifier
            .with_ironwood::<PlanError, _>(|bundle| {
                ironwood = convert_bundle(
                    Section::Ironwood,
                    bundle,
                    wire_ironwood_anchor,
                    keys,
                    network,
                    before_shape.map(|before| {
                        (
                            before.classifications.ironwood.as_slice(),
                            before.ironwood_extensions.as_slice(),
                        )
                    }),
                    before_shape.is_none().then_some(selection),
                )
                .map_err(OrchardError::Custom)?;
                Ok(())
            })
            .map_err(|e| match e {
                OrchardError::Custom(inner) => inner,
                other => PlanError::IronwoodParse(format!("{other:?}")),
            })?;
    }

    let mut missing_zip32 = orchard.missing_zip32;
    missing_zip32.extend(ironwood.missing_zip32);

    let stream = StreamPlan {
        header,
        transparent_inputs,
        transparent_outputs,
        orchard_actions: orchard.actions,
        orchard_trailer: orchard.trailer,
        ironwood_actions: (format == TxFormat::V6).then_some(ironwood.actions),
        ironwood_trailer: ironwood.trailer,
    };

    let mut plan = Plan {
        stream,
        global,
        orchard_real_spends: orchard.real_spends,
        ironwood_real_spends: ironwood.real_spends,
        shielded_outputs: ShieldedOutputClassifications {
            orchard: orchard.outputs,
            ironwood: ironwood.outputs,
            policy: selection.review,
        },
        displayed_memos: None,
        missing_zip32,
    };
    plan.displayed_memos = keys.map(|_| plan.review_memos(selection.review).collect());
    Ok(plan)
}

/// One converted shielded bundle.
#[derive(Debug, Default)]
struct BundleRecords {
    actions: Vec<ShieldedActionRecord>,
    trailer: Option<BundleTrailerRecord>,
    real_spends: Vec<usize>,
    outputs: Vec<ShieldedOutput>,
    missing_zip32: Vec<(Section, usize)>,
}

/// Extracts the single `bip32_derivation` entry of a transparent input or
/// output, or `None` if the map does not hold exactly one.
fn sole_derivation(
    map: &BTreeMap<[u8; 33], zcash_transparent::pczt::Bip32Derivation>,
) -> Option<TransparentDerivation> {
    if map.len() != 1 {
        return None;
    }
    let (pubkey, derivation) = map.iter().next().expect("len == 1");
    Some(TransparentDerivation {
        pubkey: *pubkey,
        // Zeros on the wire; see `Plan`.
        seed_fingerprint: [0u8; SEED_FINGERPRINT_SIZE],
        path: DerivationPath(
            derivation
                .derivation_path()
                .iter()
                .copied()
                .map(u32::from)
                .collect(),
        ),
    })
}

/// Converts one parsed Orchard-protocol bundle into wire records.
///
/// What the bundle must carry for this to succeed is the caller's contract,
/// and is documented as such under "The shielded bundles" in
/// [`build_plan_with_keys`].
fn convert_bundle(
    section: Section,
    bundle: &orchard::pczt::Bundle,
    wire_anchor: Option<[u8; 32]>,
    keys: Option<&crate::viewing::AccountViewingKeys>,
    network: Option<NetworkType>,
    before_shape: Option<(&[ShieldedOutput], &[Option<ShieldedOutputExtensions>])>,
    selection: Option<OutputSelection>,
) -> Result<BundleRecords, PlanError> {
    let mut out = BundleRecords::default();

    // Sized up front: the records are wiped on drop, but a `Vec` that grows
    // moves them and leaves the old buffer behind unwiped.
    out.actions.reserve_exact(bundle.actions().len());
    out.outputs.reserve_exact(bundle.actions().len());

    if bundle.actions().is_empty() {
        // An empty bundle carries no trailer: `docs/PCZT_APDU.md`, "Bundle
        // trailer packet, only when the action count is greater than 0".
        return Ok(out);
    }

    // The bundle's value pool and protocol version, read once for the whole
    // bundle: they select the note encryption domain every trial decryption
    // below runs in, and they are what the trailer's flags byte is encoded
    // against. Both are properties of the bundle rather than of an action, so
    // an action is never asked for either.
    let bundle_version = *bundle.bundle_version();

    // Every action's note version is the bundle's: the `pczt` parser assigns
    // `bundle_version().note_version()` into each Spend and Output as it
    // parses them, so there is no per-action wire value that could disagree.
    // The Ironwood lead byte is fixed by the section rather than read from
    // either.
    let note_plaintext_version = match section {
        // `parse_orchard_output_metadata` accepts only the 115-byte packet, so
        // an Orchard action must not carry the byte at all.
        Section::Orchard => None,
        // The `pczt` parser hardcodes `BundleVersion::ironwood_v3()` for this
        // pool, whose note version is V3 by construction, so the lead byte is
        // a constant. Emit the 116-byte form explicitly: the 115-byte form
        // means the same thing — the device's per-action reset leaves the
        // field at 0x03 — but `ledger-zcash-utils::parse::ParsedIronwoodAction`,
        // the host contract the device was developed against, always carries
        // the byte.
        Section::Ironwood => Some(NOTE_VERSION_IRONWOOD),
        Section::TransparentInput | Section::TransparentOutput => None,
    };

    // The post-NU6.3 Orchard rule, run before the per-action checks so that
    // a missing recipient is still reported by name and index below: with
    // cross-address transfers disabled, every action's output must pay the
    // receiver of the note it spends. `orchard` requires a signer to check
    // it; the `pczt` Signer role does not, and the firmware only echoes the
    // flags byte, so nothing between here and the IO Finalizer would.
    match bundle.verify_cross_address_restriction() {
        Ok(()) | Err(VerifyError::MissingRecipient) => {}
        Err(_) => return Err(PlanError::CrossAddressTransferDisallowed { section }),
    }

    // Σ spend values − Σ output values, checked against the trailer below.
    let mut net_value: i128 = 0;

    for (index, action) in bundle.actions().iter().enumerate() {
        let spend = action.spend();
        let output = action.output();

        let missing = |field| PlanError::MissingField {
            section,
            index,
            field,
        };

        let spend_recipient: [u8; ORCHARD_RAW_ADDRESS_SIZE] = spend
            .recipient()
            .map(|r| r.to_raw_address_bytes())
            .ok_or_else(|| missing("spend.recipient"))?;
        let spend_value = spend
            .value()
            .map(|v| v.inner())
            .ok_or_else(|| missing("spend.value"))?;
        let spend_rho = spend
            .rho()
            .map(|r| r.to_bytes())
            .ok_or_else(|| missing("spend.rho"))?;
        let spend_rseed = spend
            .rseed()
            .map(|r| *r.as_bytes())
            .ok_or_else(|| missing("spend.rseed"))?;
        let alpha = spend
            .alpha()
            .map(|a| a.to_repr())
            .ok_or_else(|| missing("spend.alpha"))?;
        // `rk = ak.randomize(alpha)`: a zero `alpha` puts `ak` itself on
        // chain as `rk`, and the device does not check for it either.
        if alpha == [0u8; 32] {
            return Err(PlanError::ActionInconsistent {
                section,
                index,
                check: "alpha",
                error: "alpha is zero, so rk would be the unrandomized ak".into(),
            });
        }
        if spend.dummy_sk().is_some() {
            return Err(PlanError::DummySpendingKeyPresent { section, index });
        }

        let zip32_derivation = match spend.zip32_derivation().as_ref() {
            Some(d) => Zip32Derivation {
                // Zeros on the wire; see `Plan`.
                seed_fingerprint: [0u8; SEED_FINGERPRINT_SIZE],
                path: DerivationPath(d.derivation_path().iter().map(|c| c.index()).collect()),
            },
            None => {
                out.missing_zip32.push((section, index));
                Zip32Derivation {
                    seed_fingerprint: [0u8; 32],
                    path: DerivationPath(Vec::new()),
                }
            }
        };

        let recipient_address = output
            .recipient()
            .ok_or_else(|| missing("output.recipient"))?;
        let recipient: [u8; ORCHARD_RAW_ADDRESS_SIZE] = recipient_address.to_raw_address_bytes();
        let value = output
            .value()
            .map(|v| v.inner())
            .ok_or_else(|| missing("output.value"))?;
        let rseed = output
            .rseed()
            .map(|r| *r.as_bytes())
            .ok_or_else(|| missing("output.rseed"))?;
        let rcv = action
            .rcv()
            .as_ref()
            .map(|r| r.to_bytes())
            .ok_or_else(|| missing("rcv"))?;

        // `read_orchard_value` on the device bounds both values at
        // `MAX_MONEY`; `orchard::value::NoteValue` does not.
        for (field, raw) in [("spend value", spend_value), ("output value", value)] {
            if Zatoshis::from_u64(raw).is_err() {
                return Err(PlanError::ValueOutOfRange {
                    section,
                    index,
                    field,
                });
            }
        }
        net_value += i128::from(spend_value) - i128::from(value);

        // `verify_current_orchard_cv_net` on the device recomputes the value
        // commitment from both values and `rcv`; every input to it is in the
        // record, so the same check runs here, without a key.
        if let Err(error) = action.verify_cv_net() {
            return Err(PlanError::ActionInconsistent {
                section,
                index,
                check: "cv_net",
                error: format!("{error:?}"),
            });
        }

        // `validate_current_orchard_dummy_output` on the device recomputes a
        // zero-valued output's note commitment from the streamed recipient,
        // value, `rseed` and the spend's nullifier, and refuses a mismatch
        // mid-stream; for an output it deciphers it never reads the streamed
        // `rseed` at all, so a declared `rseed` that disagrees with the
        // ciphertext's is reviewed, approved and signed, and fails only when
        // the prover builds the output note from it. Every input to the
        // check is in the record, so it runs here for every output, without
        // a key.
        if let Err(error) = output.verify_note_commitment(spend) {
            return Err(PlanError::ActionInconsistent {
                section,
                index,
                check: "cmx",
                error: format!("{error:?}"),
            });
        }

        let user_address =
            if let (None, Some(address)) = (before_shape, output.user_address().as_deref()) {
                let receiver = output.recipient().map(Receiver::Orchard);
                check_user_address(address, receiver, network).map_err(|reason| {
                    PlanError::UserAddressRefused {
                        section,
                        index,
                        reason,
                    }
                })?
            } else {
                None
            };

        let note = output.encrypted_note();

        // The device's rule (`is_real_spend = spend_value != 0`,
        // `src/parser/pczt/orchard.rs`) and the host's rule (an action needs a
        // device signature iff its `spend_auth_sig` is absent) must agree, or
        // the signing loops would count different sets. Both read the action
        // alone, so an unsigned real spend is taken to be this device's; see
        // "One signer" on `build_plan_with_keys` for what that assumes.
        let already_signed = spend.spend_auth_sig().is_some();
        let device_would_sign = spend_value != 0;
        if device_would_sign == already_signed {
            return Err(PlanError::SpendClassificationMismatch {
                section,
                index,
                already_signed,
            });
        }
        if device_would_sign {
            // What `Signer::apply_orchard_spend_auth_signature` runs before it
            // stores the device's signature, run here first, with the same
            // tolerance: the four `Missing*` errors of a compact view are not
            // failures, a missing `fvk` and everything else is. A PCZT that
            // fails here would otherwise fail in `apply`, after the review.
            match spend.verify_nullifier(None) {
                Ok(())
                | Err(
                    VerifyError::MissingRecipient
                    | VerifyError::MissingValue
                    | VerifyError::MissingRho
                    | VerifyError::MissingRandomSeed,
                ) => {}
                Err(VerifyError::MissingFullViewingKey) => {
                    return Err(PlanError::MissingSpendFvk { section, index });
                }
                Err(other) => {
                    return Err(PlanError::ActionInconsistent {
                        section,
                        index,
                        check: "nullifier",
                        error: format!("{other:?}"),
                    });
                }
            }

            // `verify_current_orchard_rk` on the device recomputes `rk` from
            // the key it derives at the action's path and the streamed
            // `alpha`, and refuses a mismatch mid-stream. Under the PCZT's own
            // `fvk` the identity is checkable here without a key; under the
            // caller's key it also binds that key to the PCZT, together with
            // the nullifier check, which `orchard` runs against the key the
            // spend names (`MismatchedFullViewingKey`).
            let expected_fvk = keys.map(|k| k.orchard_fvk());
            let checks = [
                ("rk", spend.verify_rk(expected_fvk)),
                (
                    "nullifier",
                    match expected_fvk {
                        Some(fvk) => spend.verify_nullifier(Some(fvk)),
                        None => Ok(()),
                    },
                ),
            ];
            for (check, result) in checks {
                match result {
                    Ok(()) => {}
                    Err(VerifyError::MismatchedFullViewingKey) => {
                        return Err(PlanError::ViewingKeyMismatch { section, index });
                    }
                    Err(other) => {
                        return Err(PlanError::ActionInconsistent {
                            section,
                            index,
                            check,
                            error: format!("{other:?}"),
                        });
                    }
                }
            }
            out.real_spends.push(index);
        }

        let (classification, extension) = match before_shape {
            Some((outputs, extensions)) => outputs
                .get(index)
                .copied()
                .zip(extensions.get(index).cloned())
                .ok_or(PlanError::ShapedOutputCountChanged { section })?,
            None => (
                ShieldedOutput::classify(action, bundle_version, keys, section, index)?,
                None,
            ),
        };
        out.outputs.push(classification);

        let record = ShieldedActionRecord {
            cv_net: action.cv_net().to_bytes(),
            nullifier: spend.nullifier().to_bytes(),
            rk: spend.rk().into(),
            spend_recipient,
            spend_value,
            spend_rho,
            spend_rseed,
            alpha,
            zip32_derivation,
            cmx: output.cmx().to_bytes(),
            ephemeral_key: note.epk_bytes,
            enc_ciphertext: note.enc_ciphertext.0,
            out_ciphertext: note.out_ciphertext,
            recipient,
            value,
            rseed,
            rcv,
            note_plaintext_version,
            extension,
        };
        out.actions.push(match selection {
            Some(selection) => selection.select_shielded_extension(
                record,
                classification,
                user_address.as_ref(),
                section,
                index,
            )?,
            None => record,
        });
    }

    let anchor = wire_anchor.ok_or(PlanError::MissingAnchor { section })?;

    let (magnitude, sign) = bundle.value_sum().magnitude_sign();
    let value_sum = i64::try_from(magnitude)
        .map(|m| {
            if matches!(sign, orchard::value::Sign::Negative) {
                -m
            } else {
                m
            }
        })
        .map_err(|_| PlanError::ValueSumOutOfRange { section })?;
    // `finish_orchard_value_sum_sign` refuses a trailer whose value sum is not
    // what the actions add up to; the sum needs no key.
    if i128::from(value_sum) != net_value {
        return Err(PlanError::ValueSumMismatch { section });
    }

    out.trailer = Some(BundleTrailerRecord {
        flags: bundle
            .flags()
            .to_byte(bundle_version)
            .ok_or(PlanError::FlagsNotRepresentable { section })?,
        value_sum,
        anchor,
    });

    Ok(out)
}

#[cfg(test)]
mod tests;
