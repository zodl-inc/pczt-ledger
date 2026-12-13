//! Device limits and capability gating.
//!
//! The numbers come from `src/consts.rs` in `LedgerHQ/app-zcash` and are
//! restated in `docs/PCZT_APDU.md`. Checking them on the host is not
//! redundant: the device answers a violation with a status word that resets
//! the whole transaction context, so a stream that cannot succeed is better
//! stopped before its first APDU.
//!
//! # The counts move with the app version
//!
//! v3.9.3 (`22dc385`) raised three of the four record bounds, so a single
//! set of constants would be wrong for one firmware or the other. v3.9.4
//! (`1a0f649`) kept v3.9.3's bounds and fixed how the review hashes a memo it
//! cannot show as text; [`DeviceBounds::hashed_memo_review`] carries that
//! difference. v3.10.0 kept the record bounds and added a retained-output
//! budget, change split across several shielded notes, transfers declared to
//! another account of the seed and the NU7 branch; v3.11.0 added the user
//! address extension; v3.11.1 stopped decrypting zero-valued shielded
//! outputs, which are dummies to it whatever they hold. v3.11.2 lists only
//! build changes in its release notes, among them a `ledger_device_sdk`
//! upgrade, and keeps v3.11.1's set (see [`DeviceBounds::V3_11_1`]).
//! v3.11.3 changes the review but no bound, and accepts both output
//! extensions on one output ([`DeviceBounds::V3_11_3`]); v3.12.0, the pin,
//! accepts the NU8 branch ([`DeviceBounds::V3_12_0`]).
//! [`DeviceBounds`] carries one set, [`DeviceBounds::for_caps`] picks the
//! set for a reported version, and [`validate_records`] takes the set rather
//! than reading a constant. The two review budgets v3.9.3 added are the one
//! thing every set shares: the firmware that lacks them exits the app when
//! the review it was sent does not fit, so the host holds every version to
//! them (see [`DeviceBounds::displayed_shielded_outputs`]).
//!
//! A version this crate has not been checked against has no set of its own:
//! [`DeviceBounds::for_caps`] answers `None` rather than picking one, and the
//! caller says which bounds such a device is held to.
//! [`DeviceBounds::MOST_RESTRICTIVE`] is the conservative choice — the
//! strictest combination of every known set, which refuses host-side any
//! count a known app would refuse mid-stream — and
//! [`DeviceBounds::MOST_PERMISSIVE`] is the other. Neither is the newer app's
//! own set: an app that lowers a bound below every known set refuses,
//! mid-stream, a plan either of them passes. The consensus branches an app
//! accepts are the one exception: a session reads them off the version
//! ([`DeviceCaps::branch_support`]) whichever set holds it, since an app that
//! dropped an active network upgrade's branch id could sign nothing.
//!
//! This module validates a [`StreamPlan`] — counts, script shapes, field
//! widths, version coherence. The *PCZT-level* checks (that the records agree
//! with the PCZT they came from) belong to the session layer.

use alloc::vec::Vec;

use orchard::keys::Scope;
use zcash_protocol::consensus::{BranchId, NetworkType};

use crate::apdu::encode::{
    BundleTrailerRecord, DeclaredScope, OutputExtension, PaidOutputKind, ShieldedActionRecord,
    StreamPlan, TransparentInputRecord, TransparentOutputRecord, TxFormat,
    MAX_DECLARED_ACCOUNT_INDEX, MAX_PATH_COMPONENTS, NOTE_VERSION_IRONWOOD,
    OUTPUT_EXTENSION_ACCOUNT, OUTPUT_EXTENSION_USER_ADDRESS, PCZT_VERSION_V5, PCZT_VERSION_V6,
    SIGHASH_ALL,
};

/// `MAX_PCZT_TRANSPARENT_OUTPUTS_NUMBER` — unchanged across every supported
/// app version; also carried in [`DeviceBounds`] for uniformity.
pub const MAX_TRANSPARENT_OUTPUTS: usize = 10;

/// `MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER` — the shielded outputs one
/// transaction may put on the review screen, across both shielded pools
/// (`src/consts.rs` @ `22dc385`: "half the count the device was measured to
/// survive, so the budget holds even with memo retention and address
/// encoding at their worst"). New in v3.9.3, and applied by this crate on
/// every version; see [`DeviceBounds::displayed_shielded_outputs`].
pub const MAX_DISPLAYED_SHIELDED_OUTPUTS: usize = 4;

/// `MAX_RETAINED_MEMO_BYTES` — the bytes of memo text one transaction may keep
/// for its review, across both shielded pools (`src/parser/pczt.rs` @
/// `22dc385`, "set to hold two maximum-length memos verbatim"). New in v3.9.3,
/// and applied by this crate on every version; see
/// [`DeviceBounds::retained_memo_bytes`] for the rule.
pub const MAX_RETAINED_MEMO_BYTES: usize = 1024;

/// The change outputs every known app version accepts in one transaction,
/// across every pool together; see [`DeviceBounds::change_outputs`].
pub const MAX_CHANGE_OUTPUTS: usize = 1;

/// `MAX_PCZT_SHIELDED_RETAINED_OUTPUTS_NUMBER` — the shielded outputs one
/// transaction may keep for its review, displayed outputs and hidden change
/// notes together, across both shielded pools (`src/consts.rs` @ v3.10.0:
/// "Six (one recipient, five change notes) fits Nano X"). New in v3.10.0; see
/// [`DeviceBounds::retained_shielded_outputs`].
pub const MAX_RETAINED_SHIELDED_OUTPUTS: usize = 6;

/// The shielded change notes this crate lets a transaction carry for an app
/// from v3.10.0: the retained budget less one recipient's slot.
///
/// Host policy, stricter than the firmware, which has no change-note
/// constant and bounds change notes only through
/// [`MAX_RETAINED_SHIELDED_OUTPUTS`], shared with the displayed outputs
/// (`claim_retained_shielded_output`). The two agree whenever one shielded
/// recipient is displayed (`docs/PCZT_APDU.md`, "Common rules": "up to five
/// beside one recipient"); with none, the app also accepts a sixth note.
pub const MAX_SPLIT_CHANGE_OUTPUTS: usize = MAX_RETAINED_SHIELDED_OUTPUTS - 1;

/// The transparent change outputs every known app version accepts: one
/// (`finish_transparent_output`, "Multiple change outputs detected").
pub const MAX_TRANSPARENT_CHANGE_OUTPUTS: usize = 1;

/// `MAX_PCZT_OWN_ACCOUNTS` — the distinct other accounts of the seed one
/// transaction may pay through a declared output, from v3.10.0
/// (`src/consts.rs`: "each costs one Orchard derivation").
pub const MAX_DECLARED_ACCOUNTS: usize = 4;

/// `MEMO_HASH_DISPLAY_LEN` — what a memo rendered as its hash retains: 64
/// hex characters (`src/parser/pczt.rs` @ `22dc385`).
pub const MEMO_HASH_DISPLAY_LEN: usize = 64;

/// Whether a connected app's header parser accepts a consensus branch id; see
/// [`DeviceBounds::branch_support`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchSupport {
    /// `parse_global` accepts the id.
    Accepted,
    /// `parse_global`'s `BranchId::try_from` refuses the id, so the app refuses
    /// the PCZT at the header APDU; see
    /// [`LimitViolation::BranchIdUnsupportedByDevice`].
    RefusedAtHeader,
}

/// The record bounds one app version enforces.
///
/// Each bound is the largest count `src/parser/pczt/*.rs` accepts at the
/// section's count packet; a bundle declaring more is refused there, before
/// any per-record field is read (`docs/PCZT_APDU.md` @ `22dc385`).
///
/// The only values are the named sets below and what [`DeviceBounds::for_caps`]
/// picks among them: a set no firmware enforces cannot be built, so every
/// record index a signing command carries is inside the one byte it has room
/// for (see [`crate::session::SessionError::SigningIndexTooLarge`], the
/// tripwire that says so).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceBounds {
    /// `MAX_PCZT_TRANSPARENT_INPUTS_NUMBER`.
    pub(crate) transparent_inputs: usize,
    /// `MAX_PCZT_TRANSPARENT_OUTPUTS_NUMBER`.
    pub(crate) transparent_outputs: usize,
    /// `MAX_PCZT_ORCHARD_ACTIONS_NUMBER`.
    pub(crate) orchard_actions: usize,
    /// `MAX_PCZT_IRONWOOD_ACTIONS_NUMBER`.
    pub(crate) ironwood_actions: usize,
    /// `MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER`, counted across *both*
    /// shielded pools.
    ///
    /// The budget exists in the firmware from v3.9.3, and this crate applies
    /// it on every version, because an app without it has nothing in its
    /// place: every displayed output holds an encoded address, an output
    /// record and its review fields for as long as the review is on screen,
    /// and the allocation the heap cannot serve is not a status word but a
    /// panic, whose handler exits the app (`src/main.rs` @ `0e048bb`,
    /// `panic_handler`; `src/consts.rs` and `src/parser/pczt.rs` @ `22dc385`
    /// on why the budgets were added). The budget is half the count the
    /// device was measured to survive, so holding a v3.9.2 app to it is what
    /// keeps that app from being taken down by the review it was sent.
    ///
    /// See [`crate::plan::Plan::displayed_shielded_outputs`] for what the host
    /// can and cannot count against it.
    pub(crate) displayed_shielded_outputs: usize,
    /// `MAX_RETAINED_MEMO_BYTES`, the memo retention budget across both
    /// shielded pools, applied on every version for the reason
    /// [`DeviceBounds::displayed_shielded_outputs`] gives.
    ///
    /// `memo_display` (`src/parser/pczt.rs` @ `22dc385`) runs for every
    /// displayed output, in stream order: an empty memo retains nothing; a
    /// printable-ASCII memo that fits what is left of the budget retains its
    /// length; anything else retains [`MEMO_HASH_DISPLAY_LEN`] for its hash,
    /// and when even that does not fit the device refuses with
    /// `NotEnoughMemorySpace` — mid-stream up to v3.11.0, and from v3.11.1 held
    /// back to the review packet, which it answers `Deny`
    /// (`defer_output_refusal`). A v3.9.2 app renders memos the same
    /// way but keeps a text memo whole where v3.9.3 would hash it. Under a
    /// display budget of [`MAX_DISPLAYED_SHIELDED_OUTPUTS`] the first two
    /// memos always fit this budget, so only the third and the fourth can be
    /// kept whole where the host counted a hash, each by up to a 512-byte
    /// memo less [`MEMO_HASH_DISPLAY_LEN`]: v3.9.2 retains at most 896 bytes
    /// more than the host counted for it. The
    /// host can only run the accounting with the account's viewing keys,
    /// which is what recovers the memos; see
    /// [`crate::plan::Plan::displayed_memos`].
    pub(crate) retained_memo_bytes: usize,
    /// Whether the app shows a memo it cannot render as text as the correct
    /// BLAKE2b-256 digest of the memo field.
    ///
    /// `memo_display` renders a memo as text only when every byte is printable
    /// ASCII and it fits what is left of the retention budget; anything else —
    /// a line break, a tab, an emoji, any non-ASCII byte, a lead byte above the
    /// text tag, or text past the budget — is shown as a hash. Up to v3.9.3
    /// that hash is taken with `Blake2b_256::default()`, a context the app
    /// never initializes (`src/parser/pczt.rs` @ `22dc385`,
    /// `src/parser/pczt/orchard.rs` @ `0e048bb`), so what the review shows, if
    /// it gets that far, is not the memo's digest. v3.9.4 initializes it
    /// (`c07c46e`, "fix(pczt): initialize the memo hasher before use").
    ///
    /// When this is `false`, a plan built with the account's viewing keys is
    /// refused before the first APDU if any displayed memo would reach the hash
    /// ([`LimitViolation::HashedMemoUnsupported`]). Without the keys the memos
    /// cannot be recovered, so such a plan is streamed and the app's hashing
    /// is the user's only view of the memo.
    pub(crate) hashed_memo_review: bool,
    /// The shielded change notes one transaction may carry.
    ///
    /// One before v3.10.0, and then for every pool together:
    /// `TxInfo::is_change_found` is cleared when the transparent output count
    /// arrives and set by the change branch of the transparent, Orchard and
    /// Ironwood parsers alike, and the second change output the device meets
    /// is refused mid-stream with `"Multiple change outputs detected"`
    /// (`finish_transparent_output`, `push_deciphered_orchard_output` and
    /// `push_deciphered_ironwood_output`, the same at `0e048bb`, `22dc385` and
    /// `1a0f649`).
    ///
    /// From v3.10.0 the shielded parsers read the flag only to refuse shielded
    /// change beside transparent change, and the app bounds change notes only
    /// together with the displayed outputs, by
    /// [`DeviceBounds::retained_shielded_outputs`]. The bound here is then
    /// host policy, [`MAX_SPLIT_CHANGE_OUTPUTS`]: what the retained budget
    /// leaves beside one recipient, one note fewer than the app accepts when
    /// no shielded recipient is displayed. Transparent change stays
    /// at [`MAX_TRANSPARENT_CHANGE_OUTPUTS`] on every version and is refused
    /// beside a shielded change note (`"Transparent and shielded change
    /// outputs detected"`); see [`LimitViolation::TransparentAndShieldedChange`].
    ///
    /// A wallet that splits change across several notes reads this before it
    /// builds the transaction, from the bounds of the version the device
    /// reports, and splits into no more notes than it allows. See
    /// [`LimitViolation::TooManyChangeOutputs`] for the check.
    pub(crate) change_outputs: usize,
    /// How the app's header parser treats the NU7 consensus branch id
    /// (`0x77190AD9`); read through [`DeviceBounds::branch_support`].
    ///
    /// [`BranchSupport::RefusedAtHeader`] before v3.10.0. Those apps link
    /// `zcash_protocol` 0.10.4 (`Cargo.lock` at `0e048bb`, `22dc385` and
    /// `1a0f649`), where `BranchId::Nu7` exists only under
    /// `cfg(zcash_unstable = "nu7")`, which the app's build does not set, so
    /// `parse_global`'s `BranchId::try_from` refuses the id at the header. This
    /// crate's `zcash_protocol` accepts it unconditionally, so without this the
    /// refusal would come from the device instead of before the first APDU.
    /// v3.10.0 accepts it ("Accept the NU7 consensus branch id"). See
    /// [`LimitViolation::BranchIdUnsupportedByDevice`].
    ///
    /// Held to an app's caps, this is the caps' answer
    /// ([`DeviceCaps::branch_support`]), whatever the set says.
    pub(crate) nu7_branch: BranchSupport,
    /// How the app's header parser treats the NU8 consensus branch id
    /// (`0x42E13092`); read through [`DeviceBounds::branch_support`].
    ///
    /// [`BranchSupport::RefusedAtHeader`] before v3.12.0. Those apps link a
    /// `zcash_protocol` without `BranchId::Nu8` (0.11.0 in `Cargo.lock`
    /// through v3.11.3), so `parse_global`'s `BranchId::try_from` refuses the
    /// id at the header. This crate's `zcash_protocol` defines it, so without
    /// this the refusal would come from the device instead of before the first
    /// APDU. v3.12.0 accepts it ("Accept the NU8 consensus branch id"). See
    /// [`LimitViolation::BranchIdUnsupportedByDevice`].
    ///
    /// Held to an app's caps, this is the caps' answer
    /// ([`DeviceCaps::branch_support`]), whatever the set says.
    pub(crate) nu8_branch: BranchSupport,
    /// `MAX_PCZT_SHIELDED_RETAINED_OUTPUTS_NUMBER`: the displayed shielded
    /// outputs and hidden change notes one transaction may hold for its review
    /// together, or `None` for an app without the budget.
    ///
    /// `claim_retained_shielded_output` (`src/parser/pczt.rs` @ v3.10.0) claims a
    /// slot for every shielded output it keeps, change included, and refuses
    /// the one past the budget with `NotEnoughMemorySpace`; from v3.11.1 that
    /// refusal is held back to the review packet, which it answers `Deny`. Before v3.10.0 a
    /// transaction holds at most one change note, so the displayed budget and
    /// [`DeviceBounds::change_outputs`] bound it on their own. See
    /// [`LimitViolation::TooManyRetainedShieldedOutputs`].
    pub(crate) retained_shielded_outputs: Option<usize>,
    /// `MAX_PCZT_OWN_ACCOUNTS`: the distinct other accounts of the seed one
    /// transaction may declare outputs to (output extension tag `0x01`), or
    /// zero for an app that does not read the extension.
    pub(crate) declared_accounts: usize,
    /// Whether the user address output extension (tag `0x02`) may be sent to
    /// an app that reads it ([`DeviceCaps::user_address_extension`]).
    ///
    /// `false` on the sets of apps that predate the extension, `true` on the
    /// sets from v3.10.0, whose apps the caps tell apart. For a version this
    /// crate has not been checked against it is the caller's choice of set:
    /// [`DeviceBounds::MOST_RESTRICTIVE`] sends no extension the crate has not
    /// read that app's parser for, [`DeviceBounds::MOST_PERMISSIVE`] sends it.
    pub(crate) user_address_extension: bool,
    /// Whether the app reviews a zero-valued shielded output that its account's
    /// outgoing viewing key opens.
    ///
    /// Up to v3.11.0 it does: a zero-valued output is trial-decrypted like any
    /// other and, when the OVK opens it, displayed with its memo. From v3.11.1
    /// "zero-valued shielded outputs are accepted only as dummy outputs and are
    /// never shown": the output is settled by its note commitment and never
    /// decrypted, so it takes neither a displayed slot nor any memo budget,
    /// and a zero-valued note to the account's internal scope is not change
    /// (`recognize_undeclared_orchard_output`).
    ///
    /// This is the answer the budgets read: whether zero-valued outputs count
    /// against the displayed, memo, change and retained budgets.
    /// [`DeviceBounds::zero_valued_outputs_fill_review`] is the answer the
    /// checks for an empty review read.
    pub(crate) zero_valued_outputs_reviewed: bool,
    /// Whether the zero-valued outputs the account's keys open count as
    /// outputs on the review, for the checks that ask whether the review holds
    /// anything ([`LimitViolation::NoReviewableOutputs`]) or anything external
    /// ([`LimitViolation::TooManyRevealedChangeOutputs`]), and whether such an
    /// output can be reviewed at all
    /// ([`LimitViolation::ZeroValuedOutputNotReviewed`]).
    ///
    /// The same as [`DeviceBounds::zero_valued_outputs_reviewed`] on the set of
    /// every app version. The two differ only on the sets that stand for every
    /// known app at once, where each check takes the answer that is strict, or
    /// lax, for it: counting zero-valued outputs refuses more against a budget
    /// and less as something on the review.
    pub(crate) zero_valued_outputs_fill_review: bool,
    /// Whether the app lets shielded change be split across several notes.
    ///
    /// Before v3.10.0 one change output is accepted for the whole
    /// transaction, every pool together. From v3.10.0 the shielded parsers keep
    /// no such flag: transparent change stays at one output and is refused
    /// beside shielded change, and shielded change is bounded by
    /// [`DeviceBounds::change_outputs`] and the retained budget.
    pub(crate) split_change: bool,
    /// Whether an output declared to an external address of another account
    /// may carry the user address extension (tag `0x02`) beside its
    /// destination-account declaration (tag `0x01`).
    ///
    /// From v3.11.3 `parse_output_extensions` accepts the two together, and
    /// the review shows the unified address the user entered in place of the
    /// declared note's Orchard-only address. Earlier apps refuse the pair with
    /// `IncorrectData`. The app refuses the user address on a declared output
    /// that pays an internal address of the account, whatever this says
    /// (`recognize_own_account_output`).
    pub(crate) account_with_user_address: bool,
}

impl DeviceBounds {
    /// `MAX_PCZT_TRANSPARENT_INPUTS_NUMBER`.
    pub const fn transparent_inputs(&self) -> usize {
        self.transparent_inputs
    }

    /// `MAX_PCZT_TRANSPARENT_OUTPUTS_NUMBER`.
    pub const fn transparent_outputs(&self) -> usize {
        self.transparent_outputs
    }

    /// `MAX_PCZT_ORCHARD_ACTIONS_NUMBER`.
    pub const fn orchard_actions(&self) -> usize {
        self.orchard_actions
    }

    /// `MAX_PCZT_IRONWOOD_ACTIONS_NUMBER`.
    pub const fn ironwood_actions(&self) -> usize {
        self.ironwood_actions
    }

    /// `MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER`, counted across both
    /// shielded pools and applied on every app version.
    pub const fn displayed_shielded_outputs(&self) -> usize {
        self.displayed_shielded_outputs
    }

    /// `MAX_RETAINED_MEMO_BYTES`, the memo retention budget across both
    /// shielded pools, applied on every app version.
    pub const fn retained_memo_bytes(&self) -> usize {
        self.retained_memo_bytes
    }

    /// Whether the app shows a hashed memo as its correct digest; see
    /// [`LimitViolation::HashedMemoUnsupported`] for what `false` refuses.
    pub const fn hashed_memo_review(&self) -> bool {
        self.hashed_memo_review
    }

    /// The shielded change notes one transaction may carry: how many notes a
    /// wallet may split its change into. One before v3.10.0, the app's own
    /// limit; [`MAX_SPLIT_CHANGE_OUTPUTS`] from it, a host policy stricter
    /// than the app, which bounds change only through
    /// [`DeviceBounds::retained_shielded_outputs`]. See
    /// [`LimitViolation::TooManyChangeOutputs`].
    pub const fn change_outputs(&self) -> usize {
        self.change_outputs
    }

    /// Whether the app's header parser accepts the consensus branch id
    /// `branch`.
    ///
    /// [`BranchSupport::Accepted`] for every branch before NU7; for NU7 from
    /// v3.10.0 and for NU8 from v3.12.0. This answers for the header parser
    /// only: the extractor also requires NU5 or later, and NU6.3 or later for
    /// a v6 transaction, which [`crate::plan::check_branch_id`] applies. See
    /// [`LimitViolation::BranchIdUnsupportedByDevice`].
    ///
    /// A device-independent answer for NU7 and NU8: a session holds the set to
    /// the connected app's caps instead ([`DeviceCaps::branch_support`]), so
    /// [`DeviceBounds::MOST_RESTRICTIVE`] does not refuse a branch to an app
    /// version that accepts it, nor [`DeviceBounds::MOST_PERMISSIVE`] admit
    /// one for an app that does not.
    pub const fn branch_support(&self, branch: BranchId) -> BranchSupport {
        header_branch_support(branch, self.nu7_branch, self.nu8_branch)
    }

    /// `MAX_PCZT_SHIELDED_RETAINED_OUTPUTS_NUMBER`, or `None` for an app
    /// without the budget; see [`LimitViolation::TooManyRetainedShieldedOutputs`].
    pub const fn retained_shielded_outputs(&self) -> Option<usize> {
        self.retained_shielded_outputs
    }

    /// `MAX_PCZT_OWN_ACCOUNTS`, or zero for an app that does not read the
    /// destination-account extension.
    pub const fn declared_accounts(&self) -> usize {
        self.declared_accounts
    }

    /// Whether the user address output extension may be sent to an app that
    /// reads it; `false` on [`DeviceBounds::MOST_RESTRICTIVE`].
    pub const fn user_address_extension(&self) -> bool {
        self.user_address_extension
    }

    /// Whether the app reviews a zero-valued shielded output its account's
    /// outgoing viewing key opens; `false` from v3.11.1, which treats every
    /// zero-valued output as a dummy.
    pub const fn zero_valued_outputs_reviewed(&self) -> bool {
        self.zero_valued_outputs_reviewed
    }

    /// Whether a zero-valued shielded output the account's keys open counts
    /// as an output on the review, for [`LimitViolation::NoReviewableOutputs`],
    /// [`LimitViolation::TooManyRevealedChangeOutputs`] and
    /// [`LimitViolation::ZeroValuedOutputNotReviewed`]. The same as
    /// [`DeviceBounds::zero_valued_outputs_reviewed`] on the set of every app
    /// version; `false` on [`DeviceBounds::MOST_RESTRICTIVE`] and `true` on
    /// [`DeviceBounds::MOST_PERMISSIVE`].
    pub const fn zero_valued_outputs_fill_review(&self) -> bool {
        self.zero_valued_outputs_fill_review
    }

    /// Whether the app lets shielded change be split across several notes,
    /// from v3.10.0; see [`LimitViolation::TransparentAndShieldedChange`].
    pub const fn split_change(&self) -> bool {
        self.split_change
    }

    /// Whether an output declared to an external address of another account
    /// may carry the user address extension beside its declaration, from
    /// v3.11.3; see [`LimitViolation::AccountWithUserAddressUnsupported`].
    pub const fn account_with_user_address(&self) -> bool {
        self.account_with_user_address
    }

    /// v3.6.0 through v3.9.2: ten of everything (`src/consts.rs` @
    /// `0e048bb`, all four "due to device memory constraints"), and the two
    /// review budgets the app itself does not have.
    ///
    /// Without them an app of this line holds every displayed output's
    /// address and memo for the review with no bound but the heap, and the
    /// allocation it cannot serve exits the app instead of answering a status
    /// word. The budgets are the envelope the same hardware was measured to
    /// survive, so they are applied here as well; see
    /// [`DeviceBounds::displayed_shielded_outputs`]. Its memo hash is taken
    /// with an uninitialized context; see
    /// [`DeviceBounds::hashed_memo_review`].
    pub const V3_9_2: DeviceBounds = DeviceBounds {
        transparent_inputs: 10,
        transparent_outputs: MAX_TRANSPARENT_OUTPUTS,
        orchard_actions: 10,
        ironwood_actions: 10,
        displayed_shielded_outputs: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        retained_memo_bytes: MAX_RETAINED_MEMO_BYTES,
        hashed_memo_review: false,
        change_outputs: MAX_CHANGE_OUTPUTS,
        nu7_branch: BranchSupport::RefusedAtHeader,
        nu8_branch: BranchSupport::RefusedAtHeader,
        retained_shielded_outputs: None,
        declared_accounts: 0,
        user_address_extension: false,
        zero_valued_outputs_reviewed: true,
        zero_valued_outputs_fill_review: true,
        split_change: false,
        account_with_user_address: false,
    };

    /// v3.9.3.
    ///
    /// `src/consts.rs` @ `22dc385`: the transparent-input bound became 32
    /// ("32 inputs parse, review and sign on Nano X, with the run failing well
    /// above"), both shielded bounds became 32, the transparent-output bound
    /// stayed at 10, and `MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER = 4`
    /// appeared to bound the *review* separately from the spend — which is
    /// what let the action bounds rise at all. `src/parser/pczt.rs` added the
    /// memo retention budget, [`MAX_RETAINED_MEMO_BYTES`], for the same
    /// reason. Its memo hash is still taken with an uninitialized context;
    /// see [`DeviceBounds::hashed_memo_review`].
    pub const V3_9_3: DeviceBounds = DeviceBounds {
        transparent_inputs: 32,
        transparent_outputs: MAX_TRANSPARENT_OUTPUTS,
        orchard_actions: 32,
        ironwood_actions: 32,
        displayed_shielded_outputs: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        retained_memo_bytes: MAX_RETAINED_MEMO_BYTES,
        hashed_memo_review: false,
        change_outputs: MAX_CHANGE_OUTPUTS,
        nu7_branch: BranchSupport::RefusedAtHeader,
        nu8_branch: BranchSupport::RefusedAtHeader,
        retained_shielded_outputs: None,
        declared_accounts: 0,
        user_address_extension: false,
        zero_valued_outputs_reviewed: true,
        zero_valued_outputs_fill_review: true,
        split_change: false,
        account_with_user_address: false,
    };

    /// v3.9.4.
    ///
    /// v3.9.3's record bounds and review budgets, unchanged: between
    /// `22dc385` and `1a0f649` neither `src/consts.rs` nor any parser but
    /// `memo_display` moved. The one runtime change is that the memo hash is
    /// taken with an initialized context, so a hashed memo is reviewable; see
    /// [`DeviceBounds::hashed_memo_review`].
    pub const V3_9_4: DeviceBounds = DeviceBounds {
        transparent_inputs: 32,
        transparent_outputs: MAX_TRANSPARENT_OUTPUTS,
        orchard_actions: 32,
        ironwood_actions: 32,
        displayed_shielded_outputs: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        retained_memo_bytes: MAX_RETAINED_MEMO_BYTES,
        hashed_memo_review: true,
        change_outputs: MAX_CHANGE_OUTPUTS,
        nu7_branch: BranchSupport::RefusedAtHeader,
        nu8_branch: BranchSupport::RefusedAtHeader,
        retained_shielded_outputs: None,
        declared_accounts: 0,
        user_address_extension: false,
        zero_valued_outputs_reviewed: true,
        zero_valued_outputs_fill_review: true,
        split_change: false,
        account_with_user_address: false,
    };

    /// v3.10.0 and v3.11.0.
    ///
    /// v3.9.4's record bounds and review budgets, unchanged in `src/consts.rs`
    /// through v3.12.0. What moved is the change and review model: shielded
    /// change may be split across [`MAX_SPLIT_CHANGE_OUTPUTS`] notes under the
    /// new [`MAX_RETAINED_SHIELDED_OUTPUTS`] budget, an output may be declared to
    /// one of [`MAX_DECLARED_ACCOUNTS`] other accounts of the seed, and the
    /// NU7 branch is accepted. v3.11.0 adds the user address extension, which
    /// is a capability rather than a bound ([`DeviceCaps::user_address_extension`]).
    pub const V3_10_0: DeviceBounds = DeviceBounds {
        transparent_inputs: 32,
        transparent_outputs: MAX_TRANSPARENT_OUTPUTS,
        orchard_actions: 32,
        ironwood_actions: 32,
        displayed_shielded_outputs: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        retained_memo_bytes: MAX_RETAINED_MEMO_BYTES,
        hashed_memo_review: true,
        change_outputs: MAX_SPLIT_CHANGE_OUTPUTS,
        nu7_branch: BranchSupport::Accepted,
        nu8_branch: BranchSupport::RefusedAtHeader,
        retained_shielded_outputs: Some(MAX_RETAINED_SHIELDED_OUTPUTS),
        declared_accounts: MAX_DECLARED_ACCOUNTS,
        user_address_extension: true,
        zero_valued_outputs_reviewed: true,
        zero_valued_outputs_fill_review: true,
        split_change: true,
        account_with_user_address: false,
    };

    /// v3.11.1 and v3.11.2.
    ///
    /// [`DeviceBounds::V3_10_0`] except that a zero-valued shielded output is a
    /// dummy and never reviewed ([`DeviceBounds::zero_valued_outputs_reviewed`]).
    ///
    /// v3.11.2 gets this set too. Its release notes list no record bound,
    /// review rule or APDU change: it builds with the built-in Rust targets
    /// instead of custom target specs, pins a nightly toolchain, and upgrades
    /// `ledger_device_sdk` from 1.44.2 to 1.47.1. At v3.11.2 the bounds in
    /// `src/consts.rs` are v3.10.0's, and the PCZT parser and the review
    /// rules of `docs/PCZT_APDU.md` are the ones this set encodes. What the SDK
    /// upgrade changes inside the SDK, below the app's sources, is not
    /// something this set can see.
    pub const V3_11_1: DeviceBounds = DeviceBounds {
        transparent_inputs: 32,
        transparent_outputs: MAX_TRANSPARENT_OUTPUTS,
        orchard_actions: 32,
        ironwood_actions: 32,
        displayed_shielded_outputs: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        retained_memo_bytes: MAX_RETAINED_MEMO_BYTES,
        hashed_memo_review: true,
        change_outputs: MAX_SPLIT_CHANGE_OUTPUTS,
        nu7_branch: BranchSupport::Accepted,
        nu8_branch: BranchSupport::RefusedAtHeader,
        retained_shielded_outputs: Some(MAX_RETAINED_SHIELDED_OUTPUTS),
        declared_accounts: MAX_DECLARED_ACCOUNTS,
        user_address_extension: true,
        zero_valued_outputs_reviewed: false,
        zero_valued_outputs_fill_review: false,
        split_change: true,
        account_with_user_address: false,
    };

    /// v3.11.3.
    ///
    /// [`DeviceBounds::V3_11_1`] except that an output declared to an external
    /// address of another account may carry the user address beside its
    /// declaration ([`DeviceBounds::account_with_user_address`]). The rest of
    /// v3.11.3 changes what the review shows (accounts named by ordinal,
    /// change and internal addresses shown by account, each output's pool)
    /// and leaves `src/consts.rs` and every count of this set as they were.
    pub const V3_11_3: DeviceBounds = DeviceBounds {
        transparent_inputs: 32,
        transparent_outputs: MAX_TRANSPARENT_OUTPUTS,
        orchard_actions: 32,
        ironwood_actions: 32,
        displayed_shielded_outputs: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        retained_memo_bytes: MAX_RETAINED_MEMO_BYTES,
        hashed_memo_review: true,
        change_outputs: MAX_SPLIT_CHANGE_OUTPUTS,
        nu7_branch: BranchSupport::Accepted,
        nu8_branch: BranchSupport::RefusedAtHeader,
        retained_shielded_outputs: Some(MAX_RETAINED_SHIELDED_OUTPUTS),
        declared_accounts: MAX_DECLARED_ACCOUNTS,
        user_address_extension: true,
        zero_valued_outputs_reviewed: false,
        zero_valued_outputs_fill_review: false,
        split_change: true,
        account_with_user_address: true,
    };

    /// v3.12.0, the firmware pin.
    ///
    /// [`DeviceBounds::V3_11_3`] except that the NU8 branch is accepted
    /// ([`DeviceBounds::branch_support`]). v3.12.0's only change to the app's
    /// sources over v3.11.3 is NU8: `parse_global` accepts its branch id, and
    /// `orchard_pool_closed_to_deposits` keeps value from entering the Orchard
    /// pool under it as under NU7. `src/consts.rs` is unchanged.
    pub const V3_12_0: DeviceBounds = DeviceBounds {
        transparent_inputs: 32,
        transparent_outputs: MAX_TRANSPARENT_OUTPUTS,
        orchard_actions: 32,
        ironwood_actions: 32,
        displayed_shielded_outputs: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        retained_memo_bytes: MAX_RETAINED_MEMO_BYTES,
        hashed_memo_review: true,
        change_outputs: MAX_SPLIT_CHANGE_OUTPUTS,
        nu7_branch: BranchSupport::Accepted,
        nu8_branch: BranchSupport::Accepted,
        retained_shielded_outputs: Some(MAX_RETAINED_SHIELDED_OUTPUTS),
        declared_accounts: MAX_DECLARED_ACCOUNTS,
        user_address_extension: true,
        zero_valued_outputs_reviewed: false,
        zero_valued_outputs_fill_review: false,
        split_change: true,
        account_with_user_address: true,
    };

    /// The strictest set any supported app is held to.
    ///
    /// The strictest combination of every known set, deliberately: the
    /// smallest count of each kind, the smallest of each budget, and no
    /// hashed memo on the review. A plan
    /// validated against it is streamable to *every* app this crate knows,
    /// while the reverse is not true. It promises nothing about an app this
    /// crate does not know: one that lowers a bound below every known set
    /// refuses, mid-stream, a plan this set passes. At the current pins its
    /// counts are [`DeviceBounds::V3_9_2`]'s, number for number, with the
    /// retained-output budget of the newer sets added and zero-valued outputs
    /// reviewed, which counts them against the displayed budget but not as
    /// outputs on the review ([`DeviceBounds::zero_valued_outputs_fill_review`]).
    ///
    /// This is one of the two sets a caller chooses between for an app version
    /// this crate has not been checked against, which
    /// [`DeviceBounds::for_caps`] declines to choose for it; the other is
    /// [`DeviceBounds::MOST_PERMISSIVE`]. Such an app is sent no output
    /// extension under it: it declares no account and sends no user address,
    /// alone or beside a declaration. A session holds it to the consensus
    /// branches the app's version accepts ([`DeviceCaps::branch_support`]), not
    /// to this set's.
    pub const MOST_RESTRICTIVE: DeviceBounds = DeviceBounds {
        transparent_inputs: 10,
        transparent_outputs: MAX_TRANSPARENT_OUTPUTS,
        orchard_actions: 10,
        ironwood_actions: 10,
        displayed_shielded_outputs: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        retained_memo_bytes: MAX_RETAINED_MEMO_BYTES,
        hashed_memo_review: false,
        change_outputs: MAX_CHANGE_OUTPUTS,
        nu7_branch: BranchSupport::RefusedAtHeader,
        nu8_branch: BranchSupport::RefusedAtHeader,
        retained_shielded_outputs: Some(MAX_RETAINED_SHIELDED_OUTPUTS),
        declared_accounts: 0,
        user_address_extension: false,
        zero_valued_outputs_reviewed: true,
        zero_valued_outputs_fill_review: false,
        split_change: false,
        account_with_user_address: false,
    };

    /// The most permissive set any supported app is held to.
    ///
    /// For the caller that must not refuse before it knows what it is talking
    /// to: a pre-flight check run before `GET_FIRMWARE_VERSION`, whose job is
    /// to catch what *no* firmware would accept. The authoritative,
    /// version-gated check runs afterwards, in
    /// [`crate::session::LedgerSignSession::new`]. The two budgets are the
    /// same on every set, so they are here as well: no app version is sent
    /// more than they allow. Zero-valued outputs count against no budget, and
    /// as outputs on the review
    /// ([`DeviceBounds::zero_valued_outputs_fill_review`]). It splits change,
    /// so it carries the retained-output budget every app that splits change
    /// has; an app that does not holds no more than that budget.
    ///
    /// It is also the other of the two sets a caller chooses between for an
    /// app version this crate has not been checked against — see
    /// [`DeviceBounds::MOST_RESTRICTIVE`], which is the conservative one of the
    /// two. Such an app is sent every output extension its caps read, and a
    /// session holds it to the consensus branches its version accepts
    /// ([`DeviceCaps::branch_support`]), not to this set's.
    pub const MOST_PERMISSIVE: DeviceBounds = DeviceBounds {
        transparent_inputs: 32,
        transparent_outputs: MAX_TRANSPARENT_OUTPUTS,
        orchard_actions: 32,
        ironwood_actions: 32,
        displayed_shielded_outputs: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        retained_memo_bytes: MAX_RETAINED_MEMO_BYTES,
        hashed_memo_review: true,
        change_outputs: MAX_SPLIT_CHANGE_OUTPUTS,
        nu7_branch: BranchSupport::Accepted,
        nu8_branch: BranchSupport::Accepted,
        retained_shielded_outputs: Some(MAX_RETAINED_SHIELDED_OUTPUTS),
        declared_accounts: MAX_DECLARED_ACCOUNTS,
        user_address_extension: true,
        zero_valued_outputs_reviewed: false,
        zero_valued_outputs_fill_review: true,
        split_change: true,
        account_with_user_address: true,
    };

    /// The bounds a reported app version enforces, or `None` for a version
    /// this crate has not been checked against.
    ///
    /// Each released version from v3.9.3 gets its set by exact match: v3.9.3
    /// [`DeviceBounds::V3_9_3`], v3.9.4 [`DeviceBounds::V3_9_4`], v3.10.0 and
    /// v3.11.0 [`DeviceBounds::V3_10_0`], v3.11.1 and v3.11.2
    /// [`DeviceBounds::V3_11_1`], v3.11.3 [`DeviceBounds::V3_11_3`], v3.12.0
    /// [`DeviceBounds::V3_12_0`]. Anything below v3.9.3 — v3.6.0 through
    /// v3.9.2, the versions that share `0e048bb`'s constants — gets
    /// [`DeviceBounds::V3_9_2`]; any other version from v3.9.3 up, unreleased or
    /// above [`FIRMWARE_PIN`], answers `None`. A newer app is *not* assumed to be at least as
    /// permissive, and this crate has not read its constants either, so there
    /// is no set to return: moving the firmware pin is the deliberate step
    /// that gives such a version one.
    ///
    /// Until then the choice belongs to the caller, explicitly:
    /// [`DeviceBounds::MOST_RESTRICTIVE`] to hold the device to what every
    /// known app takes, or [`DeviceBounds::MOST_PERMISSIVE`] to hold it to
    /// what the most permissive known app takes. See
    /// [`crate::session::SessionParams::unknown_version_bounds`] for where a
    /// signing session takes that choice.
    #[must_use]
    pub const fn for_caps(caps: &DeviceCaps) -> Option<DeviceBounds> {
        if version_equals(caps.version, MIN_VERSION_NU8) {
            Some(DeviceBounds::V3_12_0)
        } else if version_equals(caps.version, MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS) {
            Some(DeviceBounds::V3_11_3)
        } else if version_equals(caps.version, BUILD_ONLY_RELEASE)
            || version_equals(caps.version, MIN_VERSION_ZERO_VALUE_DUMMIES)
        {
            Some(DeviceBounds::V3_11_1)
        } else if version_equals(caps.version, MIN_VERSION_USER_ADDRESS)
            || version_equals(caps.version, MIN_VERSION_SPLIT_CHANGE)
        {
            Some(DeviceBounds::V3_10_0)
        } else if version_equals(caps.version, MIN_VERSION_MEMO_HASH_FIX) {
            Some(DeviceBounds::V3_9_4)
        } else if version_equals(caps.version, MIN_VERSION_RAISED_BOUNDS) {
            Some(DeviceBounds::V3_9_3)
        } else if version_at_least(caps.version, MIN_VERSION_RAISED_BOUNDS) {
            None
        } else {
            Some(DeviceBounds::V3_9_2)
        }
    }

    /// These bounds as an app with `caps` is held to them: an app that does
    /// not read an output extension is declared no account
    /// ([`DeviceBounds::declared_accounts`] zero) or sent no user address
    /// ([`DeviceBounds::user_address_extension`] `false`), and one that does
    /// not accept both on one output is sent no pair
    /// ([`DeviceBounds::account_with_user_address`] `false`). Every other bound
    /// is unchanged, and a released version's own set declares the same
    /// accounts to it narrowed as not.
    ///
    /// The consensus branches the app accepts are the caps' answer
    /// ([`DeviceCaps::branch_support`]) in place of the set's, widening as well
    /// as narrowing: a later app that dropped an active network upgrade's
    /// branch id could sign nothing on that network.
    /// A released version's own set agrees with its caps.
    #[must_use]
    pub(crate) const fn for_app(self, caps: &DeviceCaps) -> DeviceBounds {
        DeviceBounds {
            nu7_branch: caps.nu7_branch,
            nu8_branch: caps.nu8_branch,
            declared_accounts: if caps.account_extension {
                self.declared_accounts
            } else {
                0
            },
            user_address_extension: self.user_address_extension && caps.user_address_extension,
            account_with_user_address: self.account_with_user_address
                && caps.account_with_user_address,
            ..self
        }
    }

    /// Whether an output extension with this tag reaches an app held to these
    /// bounds: the one answer [`fit_extensions_to_device`], which removes the
    /// extensions that do not, and [`crate::plan::validate_plan`], which
    /// refuses what their removal leaves unreviewable, both read.
    pub(crate) const fn delivers_extension(&self, tag: u8) -> bool {
        match tag {
            OUTPUT_EXTENSION_ACCOUNT => self.declared_accounts > 0,
            OUTPUT_EXTENSION_USER_ADDRESS => self.user_address_extension,
            _ => false,
        }
    }

    /// Whether a declared output's user address reaches an app held to these
    /// bounds beside its declaration: both tags reach it, and it accepts them
    /// together ([`DeviceBounds::account_with_user_address`]).
    pub(crate) const fn delivers_account_with_user_address(&self) -> bool {
        self.account_with_user_address
            && self.delivers_extension(OUTPUT_EXTENSION_ACCOUNT)
            && self.delivers_extension(OUTPUT_EXTENSION_USER_ADDRESS)
    }
}

/// How a header parser that accepts NU7 as `nu7` and NU8 as `nu8` treats
/// `branch`: every branch before NU7 is accepted by every supported app.
///
/// Spelled out per branch, without a catch-all, so that a branch a newer
/// `zcash_protocol` adds is a compile error here until someone decides whether
/// the app knows it.
const fn header_branch_support(
    branch: BranchId,
    nu7: BranchSupport,
    nu8: BranchSupport,
) -> BranchSupport {
    match branch {
        BranchId::Sprout
        | BranchId::Overwinter
        | BranchId::Sapling
        | BranchId::Blossom
        | BranchId::Heartwood
        | BranchId::Canopy
        | BranchId::Nu5
        | BranchId::Nu6
        | BranchId::Nu6_1
        | BranchId::Nu6_2
        | BranchId::Nu6_3 => BranchSupport::Accepted,
        BranchId::Nu7 => nu7,
        BranchId::Nu8 => nu8,
    }
}

/// [`BranchSupport::Accepted`] for an app at `version` when the branch is
/// accepted from `min`, [`BranchSupport::RefusedAtHeader`] otherwise.
const fn support_from(version: (u8, u8, u8), min: (u8, u8, u8)) -> BranchSupport {
    if version_at_least(version, min) {
        BranchSupport::Accepted
    } else {
        BranchSupport::RefusedAtHeader
    }
}

/// `(major, minor, patch)` equality, in a `const fn` because tuple
/// `PartialEq` is not one.
const fn version_equals(got: (u8, u8, u8), want: (u8, u8, u8)) -> bool {
    got.0 == want.0 && got.1 == want.1 && got.2 == want.2
}

/// `(major, minor, patch)` comparison, in a `const fn` because tuple `PartialOrd`
/// is not one.
const fn version_at_least(got: (u8, u8, u8), want: (u8, u8, u8)) -> bool {
    if got.0 != want.0 {
        return got.0 > want.0;
    }
    if got.1 != want.1 {
        return got.1 > want.1;
    }
    got.2 >= want.2
}

/// `MAX_PCZT_SCRIPT_SIZE` — the raw `script_pubkey` bound, prefix excluded.
///
/// `src/consts.rs`: "PCZT path, where every transparent input's script is
/// retained for the session. 252 is the host's own limit, the single-byte
/// CompactSize boundary."
pub const MAX_SCRIPT_SIZE: usize = 252;

// The transaction versions and version group ids the app accepts
// (`src/consts.rs` @ `22dc385`), re-exported from `zcash_protocol` rather than
// restated so that they cannot drift from the protocol crate. The firmware's
// values are pinned by `apdu::encode::tests::version_constants_match_the_firmware`.
pub use zcash_protocol::constants::{
    V5_TX_VERSION, V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID,
};

/// `MAX_ACCOUNT_INDEX` (`src/consts.rs`) — the largest account index a
/// transparent change output's derivation path may name.
///
/// The app's one account bound, so defined as
/// [`MAX_DECLARED_ACCOUNT_INDEX`]. `check_bip44_compliance` in
/// `Bip44CheckMode::Full` (`src/utils.rs`; there named
/// `MAX_BIP44_ACCOUNT_RECOMMENDED` @ `22dc385` and `0e048bb`, with the same
/// value), which every transparent *output* derivation is put through
/// (`finish_transparent_output_bip32_derivation`,
/// `src/parser/pczt/transparent.rs`). Signing paths are checked in
/// `Bip44CheckMode::TransparentSigning` (a transparent input's) and
/// `Bip44CheckMode::Zip32Only` (a shielded action's), neither of which bounds
/// the account, so a shielded-only transaction from a higher account is fine;
/// one with transparent change is refused mid-stream unless it is refused
/// here first.
pub const MAX_BIP44_ACCOUNT: u32 = MAX_DECLARED_ACCOUNT_INDEX;

/// `MAX_BIP44_ADDRESS_INDEX_RECOMMENDED` — the largest address index a
/// transparent change output's derivation path may name, under the same rule
/// as [`MAX_BIP44_ACCOUNT`]. Read unmasked by the firmware, so a hardened
/// index exceeds it on its own.
pub const MAX_BIP44_ADDRESS_INDEX: u32 = 50_000;

/// Zcash mainnet BIP 44 coin type.
pub const COIN_TYPE_MAINNET: u32 = 133;
/// Zcash testnet BIP 44 coin type.
pub const COIN_TYPE_TESTNET: u32 = 1;

/// Which Zcash network the transaction is for.
///
/// The device build is network-specific: `ZCASH_BIP44_COIN_TYPE` is a compile
/// time constant, and `parse_global` answers `"Unsupported PCZT coin_type"` for
/// anything else. A testnet PCZT on a mainnet device therefore fails at the
/// header, whatever the host does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Mainnet, SLIP 44 coin type 133.
    Main,
    /// Testnet, SLIP 44 coin type 1.
    Test,
}

impl Network {
    /// The SLIP 44 coin type.
    pub const fn coin_type(self) -> u32 {
        match self {
            Network::Main => COIN_TYPE_MAINNET,
            Network::Test => COIN_TYPE_TESTNET,
        }
    }

    /// The network whose SLIP 44 coin type this is, if any.
    pub const fn from_coin_type(coin_type: u32) -> Option<Network> {
        match coin_type {
            COIN_TYPE_MAINNET => Some(Network::Main),
            COIN_TYPE_TESTNET => Some(Network::Test),
            _ => None,
        }
    }

    /// The network as the address encodings name it.
    pub const fn network_type(self) -> NetworkType {
        match self {
            Network::Main => NetworkType::Main,
            Network::Test => NetworkType::Test,
        }
    }
}

/// A [`zcash_protocol::consensus::NetworkType`] with no Ledger app build.
///
/// Regtest is the one refused value, and the refusal is deliberate: the device
/// build's coin type is a compile-time constant with no regtest value, and
/// regtest shares SLIP 44 coin type 1 with testnet — so a regtest transaction
/// signed "as testnet" would be signed silently rather than knowingly. A caller
/// that really wants to drive a testnet device against a regtest chain has to
/// say [`Network::Test`] itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedNetwork(NetworkType);

impl UnsupportedNetwork {
    /// The network that was refused.
    pub const fn network_type(&self) -> NetworkType {
        self.0
    }
}

impl core::fmt::Display for UnsupportedNetwork {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "no Ledger Zcash app build exists for {:?}: the app's coin type is a compile-time \
             constant with only mainnet and testnet values",
            self.0
        )
    }
}

impl core::error::Error for UnsupportedNetwork {}

impl TryFrom<NetworkType> for Network {
    type Error = UnsupportedNetwork;

    fn try_from(value: NetworkType) -> Result<Self, Self::Error> {
        match value {
            NetworkType::Main => Ok(Network::Main),
            NetworkType::Test => Ok(Network::Test),
            // See [`UnsupportedNetwork`]: regtest is refused, not mapped.
            NetworkType::Regtest => Err(UnsupportedNetwork(value)),
        }
    }
}

/// First app version to speak the PCZT instructions at all.
pub const MIN_VERSION_PCZT: (u8, u8, u8) = (3, 6, 0);
/// First app version with the Ironwood pool (`INS_PCZT_IRONWOOD_ACTION`).
///
/// 3.9.0 and 3.9.1 were never released — the app's tags jump from 3.6.0 to
/// 3.9.2 — so this is the conservative floor for the 3.9.x line rather than a
/// version that shipped. Nothing is mis-gated by it: a pre-Ironwood build
/// answers the instruction with `InsNotSupported` and fails closed as
/// `WrongApp` anyway.
pub const MIN_VERSION_IRONWOOD: (u8, u8, u8) = (3, 9, 0);
/// First app version with the raised record bounds and the shielded
/// displayed-output budget (`src/consts.rs` @ `22dc385`).
pub const MIN_VERSION_RAISED_BOUNDS: (u8, u8, u8) = (3, 9, 3);
/// First app version whose review shows a hashed memo as its correct digest
/// (`c07c46e`, released as `1a0f649`); see
/// [`DeviceBounds::hashed_memo_review`].
pub const MIN_VERSION_MEMO_HASH_FIX: (u8, u8, u8) = (3, 9, 4);
/// First app version with the retained-output budget, shielded change split
/// across several notes, the destination-account output extension (tag
/// `0x01`) and the NU7 branch.
pub const MIN_VERSION_SPLIT_CHANGE: (u8, u8, u8) = (3, 10, 0);
/// First app version whose `parse_global` accepts the NU7 consensus branch id
/// (`0x77190AD9`); see [`DeviceCaps::branch_support`].
pub const MIN_VERSION_NU7: (u8, u8, u8) = (3, 10, 0);
/// First app version with the user address output extension (tag `0x02`),
/// and with the warning screen shown before the review when a displayed
/// shielded output carries none.
pub const MIN_VERSION_USER_ADDRESS: (u8, u8, u8) = (3, 11, 0);
/// First app version that treats every zero-valued shielded output as a dummy,
/// and that answers `Deny` from a `Transaction cannot be verified` screen when
/// a shielded output fails its checks.
pub const MIN_VERSION_ZERO_VALUE_DUMMIES: (u8, u8, u8) = (3, 11, 1);
/// v3.11.2, a release whose notes list build changes only; it keeps
/// v3.11.1's bounds ([`DeviceBounds::V3_11_1`]).
const BUILD_ONLY_RELEASE: (u8, u8, u8) = (3, 11, 2);
/// First app version that accepts the destination-account and user address
/// output extensions together on one output (`parse_output_extensions`), and
/// that names accounts on its screens by their ordinal (`1st Account`).
pub const MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS: (u8, u8, u8) = (3, 11, 3);
/// First app version whose `parse_global` accepts the NU8 consensus branch id
/// (`0x42E13092`); see [`DeviceCaps::branch_support`].
pub const MIN_VERSION_NU8: (u8, u8, u8) = (3, 12, 0);
/// The firmware pin: the newest app version this crate was checked against
/// (`LedgerHQ/app-zcash` `docs/PCZT_APDU.md` and `src/` at the v3.12.0 tags).
pub const FIRMWARE_PIN: (u8, u8, u8) = (3, 12, 0);

/// What a connected device can do, derived from its reported app version.
///
/// An older app answers an instruction it does not know with
/// `InsNotSupported` (`0x6D00`) and no diagnostic, so the host has to gate on
/// the version it read from `GET_FIRMWARE_VERSION`.
///
/// [`DeviceCaps::from_version`] is the only constructor, so every value is a
/// function of a version: a session takes the caller's caps as the version
/// it *expects*, and its first command reads the connected device's version
/// and refuses to continue on a disagreement
/// ([`crate::session::SessionError::CapsMismatch`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceCaps {
    /// The app version reported by `GET_FIRMWARE_VERSION`.
    pub(crate) version: (u8, u8, u8),
    /// Whether the `PCZT_*` instructions are available.
    pub(crate) pczt: bool,
    /// Whether `PCZT_IRONWOOD_ACTION` / `PCZT_SIGN_IRONWOOD` are available,
    /// i.e. whether a V6 transaction can be signed at all.
    pub(crate) ironwood: bool,
    /// Whether the app reads the destination-account output extension (tag
    /// `0x01`).
    pub(crate) account_extension: bool,
    /// Whether the app reads the user address output extension (tag `0x02`).
    pub(crate) user_address_extension: bool,
    /// Whether the app accepts tags `0x01` and `0x02` together on one output.
    pub(crate) account_with_user_address: bool,
    /// How the app's header parser treats the NU7 consensus branch id:
    /// [`BranchSupport::Accepted`] from [`MIN_VERSION_NU7`].
    pub(crate) nu7_branch: BranchSupport,
    /// How the app's header parser treats the NU8 consensus branch id:
    /// [`BranchSupport::Accepted`] from [`MIN_VERSION_NU8`].
    pub(crate) nu8_branch: BranchSupport,
}

impl DeviceCaps {
    /// Derives capabilities from a reported app version.
    pub fn from_version(major: u8, minor: u8, patch: u8) -> Self {
        let v = (major, minor, patch);
        DeviceCaps {
            version: v,
            pczt: v >= MIN_VERSION_PCZT,
            ironwood: v >= MIN_VERSION_IRONWOOD,
            account_extension: v >= MIN_VERSION_SPLIT_CHANGE,
            user_address_extension: v >= MIN_VERSION_USER_ADDRESS,
            account_with_user_address: v >= MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS,
            nu7_branch: support_from(v, MIN_VERSION_NU7),
            nu8_branch: support_from(v, MIN_VERSION_NU8),
        }
    }

    /// The app version, as `(major, minor, patch)`.
    pub const fn version(&self) -> (u8, u8, u8) {
        self.version
    }

    /// Whether the `PCZT_*` instructions are available.
    pub const fn pczt(&self) -> bool {
        self.pczt
    }

    /// Whether the Ironwood pool's instructions are available, i.e. whether a
    /// V6 transaction can be signed at all.
    pub const fn ironwood(&self) -> bool {
        self.ironwood
    }

    /// Whether the app reads the destination-account output extension (tag
    /// `0x01`), from v3.10.0. An app that predates it refuses the longer output
    /// packet with `IncorrectData`.
    ///
    /// Derived from the version alone, so a version above [`FIRMWARE_PIN`]
    /// reports it too; whether such an app is sent the extension is the
    /// bounds set's answer ([`DeviceBounds::declared_accounts`]).
    pub const fn account_extension(&self) -> bool {
        self.account_extension
    }

    /// Whether the app reads the user address output extension (tag `0x02`),
    /// from v3.11.0, and so can show a payment's whole unified address. An
    /// app from v3.11.0 shown a displayed shielded output without it warns
    /// that the address cannot be checked; an older app refuses the longer
    /// output packet with `IncorrectData`.
    ///
    /// Derived from the version alone, so a version above [`FIRMWARE_PIN`]
    /// reports it too; whether such an app is sent the extension is the
    /// bounds set's answer ([`DeviceBounds::user_address_extension`]).
    pub const fn user_address_extension(&self) -> bool {
        self.user_address_extension
    }

    /// Whether the app accepts the destination-account and user address
    /// output extensions together on one output, from v3.11.3; an older app
    /// refuses the pair with `IncorrectData`.
    ///
    /// Derived from the version alone, so a version above [`FIRMWARE_PIN`]
    /// reports it too; whether such an app is sent the pair is the bounds
    /// set's answer ([`DeviceBounds::account_with_user_address`]).
    pub const fn account_with_user_address(&self) -> bool {
        self.account_with_user_address
    }

    /// Whether the app's header parser accepts the consensus branch id
    /// `branch`: [`BranchSupport::Accepted`] for every branch before NU7, for
    /// NU7 from [`MIN_VERSION_NU7`] and for NU8 from [`MIN_VERSION_NU8`].
    ///
    /// Derived from the version alone, and the answer a session holds every
    /// bounds set to ([`DeviceBounds::branch_support`]), including for a
    /// version above [`FIRMWARE_PIN`]: an app that dropped an active network
    /// upgrade's branch id could sign nothing on that network.
    pub const fn branch_support(&self, branch: BranchId) -> BranchSupport {
        header_branch_support(branch, self.nu7_branch, self.nu8_branch)
    }

    /// The record bounds this app version enforces, or `None` for a version
    /// this crate has not been checked against: one from v3.9.3 up that is
    /// unreleased or above [`FIRMWARE_PIN`]. See [`DeviceBounds::for_caps`]
    /// for the choice `None` leaves to the caller.
    #[must_use]
    pub const fn bounds(&self) -> Option<DeviceBounds> {
        DeviceBounds::for_caps(self)
    }
}

/// A way a plan cannot be streamed to the device.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LimitViolation {
    /// More records of one kind than the device can hold.
    TooManyRecords {
        /// Which section.
        section: Section,
        /// Records in the plan.
        got: usize,
        /// The device's cap.
        max: usize,
    },
    /// A `script_pubkey` exceeds [`MAX_SCRIPT_SIZE`].
    ScriptTooLong {
        /// Which section the script belongs to.
        section: Section,
        /// Index within that section.
        index: usize,
        /// Raw script length.
        got: usize,
    },
    /// A transparent *input*'s `script_pubkey` is not the 25-byte P2PKH form.
    ///
    /// `output_script_is_regular` applied to inputs in
    /// `src/parser/pczt/transparent.rs` @ `22dc385`, refusing with
    /// `IncorrectData`: "the only key this app derives on the transparent tree
    /// pays to a P2PKH hash. Any other shape is one it cannot produce a valid
    /// signature for — a P2SH input would need a redeem script the wire format
    /// does not carry — so accepting it would sign something unspendable."
    ///
    /// Checked for **every** app version, not only v3.9.3. The reasoning holds
    /// on v3.9.2 too: it has no such check, so it signs the input and returns
    /// a signature that cannot spend it. Turning a silently useless signature
    /// into a pre-flight refusal is not a regression for that device.
    NonP2pkhInputScript {
        /// Index of the input.
        index: usize,
    },
    /// A transparent output script is neither P2PKH nor P2SH.
    ///
    /// `docs/APDU.md`: "An output's `script_pubkey` must be a standard P2PKH
    /// or P2SH script. Any other form, including OP_RETURN, is refused with
    /// `IncorrectData`."
    NonStandardOutputScript {
        /// Index of the output.
        index: usize,
    },
    /// A transparent output carries no value.
    ///
    /// `check_output_displayable` (`ledger_zcash_crypto/src/transparent_script.rs`,
    /// both pins) answers `CheckDispOutput::None` for `amount == 0` before it
    /// looks at the script, and `finish_transparent_output` turns that into
    /// `"Unsupported transparent output script cannot be safely reviewed"` —
    /// `IncorrectData`, mid-stream, after the inputs have gone out. The rule
    /// is the same class as the script-shape rule above, and is mirrored here
    /// for the same reason.
    ZeroValuedTransparentOutput {
        /// Index of the output.
        index: usize,
    },
    /// A transparent output record carries both a change derivation and a
    /// user address. The app reads the output extension block only after a
    /// `bip32_derivation` count of zero, so the address would not be sent:
    /// change carries no user address
    /// ([`TransparentOutputRecord::with_user_address`]).
    UserAddressOnChangeOutput {
        /// Index of the output.
        index: usize,
    },
    /// An output's user address was not built for its kind of output: the
    /// receivers were checked for a shielded output on a transparent one or
    /// for a transparent output on a shielded one, or they are empty on a
    /// transparent output, which only a wipe makes. The app refuses a
    /// receiver of the paid kind, a second transparent receiver, and an empty
    /// value beside a transparent output with `IncorrectData`
    /// ([`UserAddressReceivers::new`](crate::apdu::encode::UserAddressReceivers::new)).
    UserAddressNotForOutput {
        /// The output's section.
        section: Section,
        /// Index of the output or action.
        index: usize,
    },
    /// A zero-valued shielded output carries a user address. A zero-valued
    /// output pays nobody, so an address on it describes nothing real; from
    /// v3.11.1 the app settles every undeclared zero-valued output as a dummy
    /// and refuses a user address on it (`validate_current_orchard_dummy_output`
    /// and its Ironwood twin). This crate attaches a user address only to a
    /// nonzero output and refuses one on a zero-valued output on every
    /// version.
    UserAddressOnZeroValuedOutput {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// An output declares a destination account above
    /// [`MAX_DECLARED_ACCOUNT_INDEX`], which the app refuses mid-stream
    /// (`parse_output_extensions`: "PCZT output account index out of range").
    DeclaredAccountIndexOutOfRange {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
        /// The declared account index.
        got: u32,
    },
    /// A transparent record's `bip32_derivation` names a pubkey that does not
    /// pay the record's `script_pubkey`: the script is not P2PKH, or its hash
    /// is not `HASH160(pubkey)`.
    ///
    /// For an **input**, the derivation is the device's signing-key locator,
    /// so the device would sign with a key that cannot spend the coin. Nothing
    /// on the device catches it, and the host's own return path fails only at
    /// [`crate::apply`] — after the user has reviewed and approved the whole
    /// transaction. That burned approval is what this pre-flight prevents.
    ///
    /// For an **output**, the derivation is what marks it as change. The
    /// device re-derives the pubkey from the path and compares it with the one
    /// supplied, but a pubkey that derives correctly and does not hash to the
    /// output's script is not an abort there: `check_output_displayable`
    /// classifies the output as a third-party recipient, and the wallet's own
    /// change is shown to the user as a payment to someone else. The shaping
    /// pass applies this rule to the change output it stamps; this is the same
    /// rule applied to a derivation the PCZT arrived with.
    DerivationPubkeyMismatch {
        /// Which section.
        section: Section,
        /// Index within that section.
        index: usize,
    },
    /// A transparent input declares a sighash type other than `SIGHASH_ALL`.
    UnsupportedSighashType {
        /// Index of the input.
        index: usize,
        /// The type declared.
        got: u8,
    },
    /// A derivation path is longer than the device's `MAX_ZCASH_BIP32_PATH`.
    PathTooLong {
        /// Which section.
        section: Section,
        /// Index within that section.
        index: usize,
        /// Number of components.
        got: usize,
    },
    /// The PCZT version does not match the transaction version: version 1 is
    /// required for V5, version 2 for V6.
    PcztVersionMismatch {
        /// The PCZT version in the header.
        pczt_version: u32,
        /// The transaction version in the header.
        tx_version: u32,
    },
    /// `tx_version` / `version_group_id` are not a recognised pair.
    UnsupportedTxVersion {
        /// The transaction version.
        tx_version: u32,
        /// The version group id.
        version_group_id: u32,
    },
    /// An Ironwood bundle on a plan that declares V5, which
    /// `parse_ironwood_actions_start` rejects outright, or a V6 plan with no
    /// Ironwood bundle at all, which leaves the transaction reviewed by
    /// nothing and therefore unsignable.
    IronwoodBundleMismatch {
        /// The transaction version in the header.
        tx_version: u32,
        /// Whether the plan carries an Ironwood bundle.
        has_ironwood: bool,
    },
    /// A non-empty bundle without its trailer, or a trailer on an empty
    /// bundle.
    TrailerMismatch {
        /// Which pool.
        section: Section,
        /// Number of actions.
        actions: usize,
        /// Whether a trailer is present.
        has_trailer: bool,
    },
    /// An Orchard action carries a `notePlaintextVersion` byte, which
    /// `parse_orchard_output_metadata` has no 116-byte form for, an Ironwood
    /// action carries one that is not `0x03`, or an Ironwood action carries
    /// an output extension without one: `parse_ironwood_output_metadata`
    /// reads the byte after `rcv` whenever the packet is longer than 115
    /// bytes, so the extension's tag would be read as the version and
    /// refused.
    BadNotePlaintextVersion {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
        /// The byte in the record, if any.
        got: Option<u8>,
    },
    /// The `coin_type` is neither mainnet nor testnet. The device compares it
    /// against its own build constant, so even a valid-looking value can be
    /// refused by the wrong build.
    UnknownCoinType {
        /// The value in the header.
        got: u32,
    },
    /// The connected app is too old for the PCZT instructions.
    PcztUnsupported {
        /// The version reported by the device.
        version: (u8, u8, u8),
        /// The version that first supports them.
        required: (u8, u8, u8),
    },
    /// More shielded outputs would reach the device's review screen than the
    /// `MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER` budget allows.
    ///
    /// `claim_displayed_shielded_output` (`src/parser/pczt.rs` @ `22dc385`)
    /// refuses the one past the budget with `NotEnoughMemorySpace`
    /// (`0x6A84`) — mid-stream, at whichever action packet happens to cross
    /// it, taking the transaction context with it, up to v3.11.0; from v3.11.1
    /// the app holds the refusal back to where the review would start
    /// (`defer_output_refusal`) and answers the review packet `Deny` from a
    /// `Transaction cannot be verified` screen. An app before v3.9.3 has
    /// no budget and no refusal: it holds every displayed output for the
    /// review until the heap gives out, and then exits. Counting on the host
    /// turns both into a refusal before the first APDU; see
    /// [`DeviceBounds::displayed_shielded_outputs`].
    ///
    /// `got` is [`crate::plan::Plan::displayed_shielded_outputs`]; `exact`
    /// says whether that is the device's own count or the count of the
    /// nonzero outputs, which the device's can exceed as well as fall short
    /// of.
    TooManyDisplayedShieldedOutputs {
        /// Outputs this plan is expected to display, across both pools.
        got: usize,
        /// The device's budget.
        max: usize,
        /// Whether `got` is the count the device itself would reach.
        ///
        /// `true` when the plan was built with the account's viewing keys, so
        /// change outputs were discounted and zero-valued outputs classified
        /// exactly as the device does. `false` when it was not: `got` is then
        /// a count over the nonzero outputs, change included, so a refusal
        /// may be one the device would not make, and a pass is no promise — a
        /// zero-valued output the account's OVK opens takes a slot on an app
        /// up to v3.11.0 and none here. See
        /// [`crate::plan::Plan::displayed_shielded_outputs`].
        exact: bool,
    },
    /// The displayed outputs' memos would exhaust the memo retention budget,
    /// [`MAX_RETAINED_MEMO_BYTES`], which an app from v3.9.3 refuses with
    /// `NotEnoughMemorySpace` (`0x6A84`) at the offending action, mid-stream,
    /// up to v3.11.0; from v3.11.1 the app holds the refusal back to where the
    /// review would start (`defer_output_refusal`) and answers the review
    /// packet `Deny`. An older app does not bound it at all.
    ///
    /// Counted only for a plan built with the account's viewing keys, which
    /// are what recover the memos; see [`DeviceBounds::retained_memo_bytes`]
    /// for the rule and [`crate::plan::Plan::displayed_memos`] for the count.
    MemoRetentionBudgetExceeded {
        /// Which pool the offending output is in.
        section: Section,
        /// Index of the action whose memo does not fit.
        index: usize,
        /// The device's budget.
        max: usize,
    },
    /// A displayed memo would be shown as its hash on an app that computes
    /// that hash with an uninitialized context (every version before v3.9.4;
    /// see [`DeviceBounds::hashed_memo_review`]).
    ///
    /// The memo reaches the hash when it is not all printable ASCII — a line
    /// break, a tab, an emoji, any non-ASCII text, a lead byte above the text
    /// tag — or when it is text that no longer fits the retention budget. The
    /// user would be asked to approve a digest that is not the memo's, if the
    /// app gets as far as showing one. Updating the Ledger Zcash app to v3.9.4
    /// or later removes the refusal; so does a memo of printable ASCII within
    /// the budget.
    ///
    /// Raised only for a plan built with the account's viewing keys, which are
    /// what recover the memos; see [`crate::plan::Plan::displayed_memos`].
    HashedMemoUnsupported {
        /// Which pool the offending output is in.
        section: Section,
        /// Index of the action whose memo would be hashed.
        index: usize,
    },
    /// `consensus_branch_id` is a branch this crate knows and the connected
    /// app does not: NU7 (`0x77190AD9`), on an app before v3.10.0, and NU8
    /// (`0x42E13092`), on an app before v3.12.0. The app refuses it at the
    /// header APDU (`BranchId::try_from` in `parse_global`,
    /// `src/parser/pczt/common.rs`), so nothing would be signed; this pulls
    /// the refusal before the first APDU. A session reads the app's version
    /// for it ([`DeviceCaps::branch_support`]); validation without a device
    /// reads the bounds ([`DeviceBounds::branch_support`]).
    BranchIdUnsupportedByDevice {
        /// The value in the PCZT.
        got: u32,
    },
    /// The transaction carries more change outputs than the connected app's
    /// limit allows, counted over the outputs that limit covers.
    ///
    /// Before v3.10.0, under bounds without [`DeviceBounds::split_change`],
    /// the limit is one, [`DeviceBounds::change_outputs`], for the whole
    /// transaction across every pool, and the app refuses the
    /// second change output it meets mid-stream with `"Multiple change outputs
    /// detected"` — before the review, so nothing is approved, but after every
    /// record before it has been streamed, and as a bare `IncorrectData` the
    /// host cannot tell from any other parse failure. `got` then counts the
    /// change of every pool that could be counted.
    ///
    /// From v3.10.0, under bounds with [`DeviceBounds::split_change`], each
    /// pool is counted on its own, and this is raised once per pool over its
    /// limit:
    ///
    /// - transparent change, limited to [`MAX_TRANSPARENT_CHANGE_OUTPUTS`] by
    ///   the app, which refuses the second one mid-stream with the same
    ///   message. `got` counts transparent change alone, so `shielded` is
    ///   `Some(0)`;
    /// - shielded change, limited to [`DeviceBounds::change_outputs`],
    ///   [`MAX_SPLIT_CHANGE_OUTPUTS`], by host policy: the app bounds change
    ///   notes only together with the displayed outputs, by
    ///   [`DeviceBounds::retained_shielded_outputs`], and accepts a sixth note
    ///   when no shielded recipient is displayed. `got` counts shielded change
    ///   alone, so `shielded` is `Some(got)`.
    ///
    /// A wallet whose note-management policy splits change across several
    /// notes produces this, and has to build with no more change notes than
    /// the limit; reading [`DeviceBounds::change_outputs`] before building is
    /// how it avoids the refusal altogether.
    ///
    /// The transparent half needs no key: an output is change to the device
    /// exactly when it carries a `bip32_derivation`, which is in the plan
    /// (`change_pk_hash` is cleared as every output's script starts, in
    /// `parse_transparent_output_script_start` at both pins, so no output is
    /// classified from another's derivation). The
    /// shielded half is counted only for a plan built with the account's
    /// viewing keys — without them the host cannot tell a shielded change
    /// output from a payment — so a refusal raised without keys is one the
    /// device would make too; the keys only let it be raised for shielded
    /// change as well. See [`crate::plan::Plan::shielded_change_outputs`].
    TooManyChangeOutputs {
        /// Change outputs counted against `max`: across every pool without
        /// [`DeviceBounds::split_change`], and in the one pool over its limit
        /// with it.
        got: usize,
        /// The limit `got` is held to.
        max: usize,
        /// How many of `got` are shielded. `None` only without
        /// [`DeviceBounds::split_change`], for a plan built without viewing
        /// keys: `got` then counts transparent change alone, because shielded
        /// change could not be counted.
        shielded: Option<usize>,
    },
    /// A transparent change output beside a shielded change note, which an
    /// app from v3.10.0 refuses at the shielded one with `"Transparent and
    /// shielded change outputs detected"` (`push_deciphered_orchard_output` and
    /// its Ironwood twin). v3.10.0 and v3.11.0 refuse it mid-stream, with that
    /// action's status word; from v3.11.1 the app holds the refusal back to
    /// where the review would start (`defer_output_refusal`) and answers the
    /// review packet `Deny` from a `Transaction cannot be verified` screen.
    ///
    /// Counted only with the account's viewing keys, which are what make a
    /// shielded output change.
    TransparentAndShieldedChange {
        /// The shielded change notes beside the transparent change output.
        shielded: usize,
    },
    /// More displayed outputs and shielded change notes together than the
    /// connected app's [`DeviceBounds::retained_shielded_outputs`] budget.
    /// v3.10.0 and v3.11.0 refuse the output past it mid-stream with
    /// `NotEnoughMemorySpace` (`claim_retained_shielded_output`); from v3.11.1
    /// the app holds the refusal back to where the review would start
    /// (`defer_output_refusal`) and answers the review packet `Deny` from a
    /// `Transaction cannot be verified` screen.
    ///
    /// The change half is counted only with the account's viewing keys; without
    /// them `got` is the displayed count alone.
    TooManyRetainedShieldedOutputs {
        /// Displayed outputs plus counted change notes.
        got: usize,
        /// The connected app's budget.
        max: usize,
    },
    /// A transaction with no external output — every output the wallet's own
    /// change — whose change notes do not fit the displayed budget.
    ///
    /// The app shows such a transaction's change notes on the review in place
    /// of a recipient (`reveal_self_outputs` in the trailer handler), and
    /// refuses the review when there are more than
    /// [`DeviceBounds::displayed_shielded_outputs`] of them: shielding or
    /// rebalancing into more notes than the review can show. Known only with
    /// the account's viewing keys. A zero-valued output is external to an app
    /// up to v3.11.0 that displays it, and nothing to one from v3.11.1; see
    /// [`DeviceBounds::zero_valued_outputs_fill_review`].
    TooManyRevealedChangeOutputs {
        /// Shielded change notes.
        got: usize,
        /// The displayed budget.
        max: usize,
    },
    /// More distinct accounts declared by destination-account extensions than
    /// the app derives keys for (`MAX_PCZT_OWN_ACCOUNTS`), which it refuses
    /// mid-stream with `NotEnoughMemorySpace`.
    TooManyDeclaredAccounts {
        /// Distinct accounts declared.
        got: usize,
        /// [`DeviceBounds::declared_accounts`].
        max: usize,
    },
    /// An output that pays another account of the seed, which the account's
    /// external OVK does not open, sent to an app without its declaration: the
    /// app has no key to open it with and refuses it as undecryptable.
    DeclaredOutputUnreadable {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// A transparent output with no `bip32_derivation` pays the same P2PKH
    /// hash as one that carries one: the wallet's own change address, paid
    /// twice, with only one of the two marked.
    ///
    /// The device classifies an output as change from that output's own
    /// derivation alone (`change_pk_hash` is cleared as every output's script
    /// starts, in `parse_transparent_output_script_start` at both pins), so
    /// the unmarked one is displayed as a payment to a third
    /// party — at the wallet's own change address. Marking both is not an
    /// option either: the device refuses the second change output it meets
    /// ([`LimitViolation::TooManyChangeOutputs`]). The host cannot tell such
    /// an output from a payment the user deliberately addressed to their own
    /// change address, and refuses both; the transaction has to be rebuilt
    /// with a single change output.
    UnmarkedChangeOutput {
        /// Index of the output that carries the derivation.
        change: usize,
        /// Index of the unmarked output paying the same hash.
        index: usize,
    },
    /// The transaction's fee is negative: its transparent inputs plus its
    /// shielded value balances are less than its transparent outputs.
    ///
    /// `review_outputs` (`src/parser/pczt/common.rs`, the same at `22dc385`
    /// and `0e048bb`) computes the fee as the transparent input total plus
    /// the Orchard and Ironwood `value_sum`s less the transparent output
    /// total, and refuses a negative one with `IncorrectData` at the packet
    /// carrying `P2_PCZT_FINISHED` — before the review, so no approval is
    /// burnt, but after the whole transaction has been streamed. Every term
    /// is in the plan, so it is refused here first.
    NegativeFee,
    /// The Orchard bundle's `value_sum` is negative — its outputs exceed its
    /// spends, so value enters the Orchard pool — under a consensus branch
    /// that closes the pool to deposits: NU6.3 and later ([ZIP 258]).
    ///
    /// `finish_orchard_value_sum_sign` (`src/parser/pczt/orchard.rs`) refuses
    /// it at the Orchard trailer, under the branches
    /// `orchard_pool_closed_to_deposits` names, after the transaction's
    /// transparent and Orchard records have been streamed; the transaction
    /// could not be mined either. The Ironwood pool has no such rule.
    ///
    /// [ZIP 258]: https://zips.z.cash/zip-0258
    OrchardPoolClosedToDeposits {
        /// The transaction's consensus branch.
        branch: BranchId,
    },
    /// The device would have no output to put on the review: no transparent
    /// output, and no shielded output that opens under the account's external
    /// OVK or internal IVK — every shielded output a padding dummy, so the
    /// whole transaction goes to the fee.
    ///
    /// `review_outputs` (`src/parser/pczt/common.rs`, the same at `0e048bb`,
    /// `22dc385` and `1a0f649`) refuses it
    /// with `IncorrectData` at the packet carrying `P2_PCZT_FINISHED`, "No
    /// PCZT outputs to display", after every action's `alpha`, `rcv` and
    /// `rseed` has been streamed. The device's list holds every transparent
    /// output it accepts and every shielded output it could open, change
    /// included, so it is empty exactly when this plan counts no transparent
    /// output, no displayed shielded output and no shielded change. An app
    /// from v3.11.1 opens no zero-valued output, so it lists none either; see
    /// [`DeviceBounds::zero_valued_outputs_fill_review`].
    ///
    /// Raised only for a plan built with the account's viewing keys, whose
    /// shielded counts are the device's own. Without them the host cannot
    /// tell a zero-valued output the account's OVK opens — which the device
    /// lists — from a padding dummy, so a plan with no nonzero output is
    /// streamed and the device decides. Only a degenerate or tampered PCZT
    /// has this shape; no wallet builds one to spend.
    NoReviewableOutputs,
    /// A zero-valued shielded output that the account's external OVK opens
    /// and its internal IVK does not, under bounds on which such an output is
    /// not on the review ([`DeviceBounds::zero_valued_outputs_fill_review`]).
    ///
    /// From v3.11.1 the app settles every zero-valued output that declares no
    /// account as a dummy by its note commitment alone, before any decryption
    /// (`recognize_undeclared_orchard_output`,
    /// `recognize_undeclared_ironwood_output`,
    /// `validate_current_ironwood_dummy_output`), so it neither shows the
    /// output nor its memo, and signs. The OVK opening it is what tells it from
    /// a padding dummy, which no key of the account opens and which passes:
    /// it is a note the wallet wrote, paying an address the user is not shown.
    /// It is refused whatever its memo, since the output itself goes
    /// unreviewed.
    ///
    /// A zero-valued output the internal IVK opens is change, which no app
    /// shows whatever its value, and is not refused. Raised only for a plan
    /// built with the account's viewing keys: without them such an output
    /// cannot be told from a padding dummy
    /// ([`crate::plan::Plan::zero_valued_displayed_outputs`]).
    ZeroValuedOutputNotReviewed {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// The connected app is too old for the Ironwood pool.
    IronwoodUnsupported {
        /// The version reported by the device.
        version: (u8, u8, u8),
        /// The version that first supports it.
        required: (u8, u8, u8),
    },
    /// An output extension the connected app does not read, which it refuses
    /// with `IncorrectData` (`0x6A80`). [`fit_extensions_to_device`] removes
    /// them.
    OutputExtensionUnsupported {
        /// The output's section.
        section: Section,
        /// Index of the output or action.
        index: usize,
        /// The extension's tag.
        tag: u8,
        /// The version reported by the device.
        version: (u8, u8, u8),
    },
    /// An output carries the user address extension beside its
    /// destination-account declaration, which an app before v3.11.3 refuses
    /// with `IncorrectData` (`parse_output_extensions`), or under bounds that
    /// do not send the pair ([`DeviceBounds::account_with_user_address`]).
    /// [`fit_extensions_to_device`] sends no pair to such an app.
    AccountWithUserAddressUnsupported {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// An output carries the user address extension beside a
    /// destination-account declaration without being proven to pay an
    /// external address of the declared account: the account's internal key
    /// opens it, or no declared account's key does. No user enters an
    /// internal address, and the app refuses the user address on such an
    /// output with `IncorrectData` (`recognize_own_account_output`).
    UserAddressOnInternalDeclaredOutput {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
}

/// Which part of a plan a violation refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// `PCZT_TRANSPARENT_INPUT`.
    TransparentInput,
    /// `PCZT_TRANSPARENT_OUTPUT`.
    TransparentOutput,
    /// `PCZT_ORCHARD_ACTION`.
    Orchard,
    /// `PCZT_IRONWOOD_ACTION`.
    Ironwood,
}

impl core::fmt::Display for Section {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Section::TransparentInput => "transparent input",
            Section::TransparentOutput => "transparent output",
            Section::Orchard => "Orchard action",
            Section::Ironwood => "Ironwood action",
        })
    }
}

impl core::fmt::Display for LimitViolation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LimitViolation::TooManyRecords { section, got, max } => write!(
                f,
                "the transaction has {got} {section}(s), and the connected device holds at most \
                 {max}"
            ),
            LimitViolation::ScriptTooLong {
                section,
                index,
                got,
            } => write!(
                f,
                "{section} {index} carries a {got}-byte script_pubkey, above the device's \
                 {MAX_SCRIPT_SIZE}-byte cap"
            ),
            LimitViolation::NonP2pkhInputScript { index } => write!(
                f,
                "transparent input {index}'s script_pubkey is not the 25-byte P2PKH form, the \
                 only script this app can produce a spendable signature for"
            ),
            LimitViolation::NonStandardOutputScript { index } => write!(
                f,
                "transparent output {index}'s script_pubkey is neither P2PKH nor P2SH, which the \
                 device refuses"
            ),
            LimitViolation::ZeroValuedTransparentOutput { index } => write!(
                f,
                "transparent output {index} carries no value, which the device refuses as an \
                 output it cannot safely review"
            ),
            LimitViolation::UserAddressOnChangeOutput { index } => write!(
                f,
                "transparent output {index} is marked as change and also carries a user \
                 address, which the device reads only on an output that is not change"
            ),
            LimitViolation::UserAddressNotForOutput { section, index } => write!(
                f,
                "{section} {index} carries a user address whose receivers were not built for \
                 that kind of output, which the device refuses"
            ),
            LimitViolation::UserAddressOnZeroValuedOutput { section, index } => write!(
                f,
                "{section} {index} carries no value and a user address, which describes no \
                 payment"
            ),
            LimitViolation::DeclaredAccountIndexOutOfRange {
                section,
                index,
                got,
            } => write!(
                f,
                "{section} {index} declares account {got} as its destination, and the device \
                 accepts at most account {MAX_DECLARED_ACCOUNT_INDEX}"
            ),
            LimitViolation::DerivationPubkeyMismatch { section, index } => write!(
                f,
                "{section} {index}'s bip32_derivation names a pubkey that does not pay its \
                 script_pubkey; {}",
                match section {
                    Section::TransparentInput => {
                        "the device would sign with a key that cannot spend the coin, and the \
                         signature could never be applied"
                    }
                    Section::TransparentOutput => {
                        "the device would show the wallet's own change as a third-party \
                         recipient"
                    }
                    Section::Orchard | Section::Ironwood => {
                        "internal error: a shielded action carries no bip32_derivation"
                    }
                }
            ),
            LimitViolation::UnsupportedSighashType { index, got } => write!(
                f,
                "transparent input {index} declares sighash type {got:#04x}; the device signs \
                 SIGHASH_ALL (0x01) only"
            ),
            LimitViolation::PathTooLong {
                section,
                index,
                got,
            } => write!(
                f,
                "{section} {index} carries a {got}-component derivation path, above the device's \
                 maximum of {}",
                crate::apdu::encode::MAX_PATH_COMPONENTS
            ),
            LimitViolation::PcztVersionMismatch {
                pczt_version,
                tx_version,
            } => write!(
                f,
                "PCZT encoding version {pczt_version} does not match transaction version \
                 {tx_version}: the device requires encoding 1 for V5 and 2 for V6"
            ),
            LimitViolation::UnsupportedTxVersion {
                tx_version,
                version_group_id,
            } => write!(
                f,
                "tx_version {tx_version} with version_group_id {version_group_id:#010x} is \
                 neither the V5 nor the V6 pair the device accepts"
            ),
            LimitViolation::IronwoodBundleMismatch {
                tx_version,
                has_ironwood,
            } => {
                if *has_ironwood {
                    write!(
                        f,
                        "the plan carries an Ironwood bundle on a V{tx_version} transaction, \
                         which the device rejects outright"
                    )
                } else {
                    write!(
                        f,
                        "a V{tx_version} plan carries no Ironwood bundle, leaving the \
                         transaction reviewed by nothing and therefore unsignable"
                    )
                }
            }
            LimitViolation::TrailerMismatch {
                section,
                actions,
                has_trailer,
            } => write!(
                f,
                "the {section} bundle has {actions} action(s) but its trailer is {}: a non-empty \
                 bundle requires one and an empty bundle forbids it",
                if *has_trailer { "present" } else { "absent" },
            ),
            LimitViolation::BadNotePlaintextVersion {
                section,
                index,
                got,
            } => match got {
                Some(got) => write!(
                    f,
                    "{section} {index} carries notePlaintextVersion {got:#04x}; an Orchard \
                     action must carry none and an Ironwood action only 0x03"
                ),
                None => write!(
                    f,
                    "{section} {index} carries no notePlaintextVersion byte where one was \
                     expected"
                ),
            },
            LimitViolation::UnknownCoinType { got } => write!(
                f,
                "coin type {got} is neither mainnet (133) nor testnet (1); no device build \
                 accepts it"
            ),
            LimitViolation::PcztUnsupported { version, required } => write!(
                f,
                "the connected app is v{}.{}.{}, and the PCZT instructions first appear in \
                 v{}.{}.{}",
                version.0, version.1, version.2, required.0, required.1, required.2,
            ),
            LimitViolation::TooManyDisplayedShieldedOutputs {
                got,
                max,
                exact: true,
            } => write!(
                f,
                "this transaction would put {got} shielded outputs on the device's review \
                 screen, and it displays at most {max}; build the transaction with fewer \
                 recipients"
            ),
            LimitViolation::TooManyDisplayedShieldedOutputs {
                got,
                max,
                exact: false,
            } => write!(
                f,
                "this transaction would put about {got} shielded outputs on the device's \
                 review screen, and it displays at most {max}. {got} is a count over the nonzero \
                 outputs, not the device's own: without the account's viewing keys every \
                 nonzero output is counted, change included, so a transaction the device would \
                 accept can be refused here. Provide the account's viewing keys via \
                 SessionParams to make the displayed-output count exact."
            ),
            LimitViolation::MemoRetentionBudgetExceeded {
                section,
                index,
                max,
            } => write!(
                f,
                "{section} {index}'s memo does not fit what is left of the device's {max}-byte \
                 memo retention budget, which the earlier displayed outputs' memos have used up; \
                 the device refuses it, mid-stream or, on an app from v3.11.1, by answering the \
                 review Deny. Send fewer or shorter memos in one transaction"
            ),
            LimitViolation::HashedMemoUnsupported { section, index } => write!(
                f,
                "{section} {index}'s memo would be shown on the device as a hash, and apps before \
                 v3.9.4 compute that hash with an uninitialized context, so the review would not \
                 show the memo's digest. Update the Ledger Zcash app to v3.9.4 or later, or send \
                 the memo as printable ASCII"
            ),
            LimitViolation::BranchIdUnsupportedByDevice { got } => write!(
                f,
                "consensus branch id {got:#010x} is not one the connected Ledger Zcash app \
                 accepts; it refuses the transaction at the header"
            ),
            LimitViolation::UnmarkedChangeOutput { change, index } => write!(
                f,
                "transparent output {index} pays the same address as change output {change} \
                 without being marked as change; the device would show the wallet's own change \
                 as a third-party recipient. Rebuild the transaction with a single change output"
            ),
            LimitViolation::TooManyChangeOutputs { got, max, shielded } => {
                match shielded {
                    None => write!(
                        f,
                        "this transaction has {got} transparent change output(s); shielded change \
                         was not counted, since no viewing keys were supplied"
                    )?,
                    Some(0) => {
                        write!(f, "this transaction has {got} transparent change output(s)")?
                    }
                    Some(shielded) if shielded == got => {
                        write!(f, "this transaction has {got} shielded change output(s)")?
                    }
                    Some(shielded) => write!(
                        f,
                        "this transaction has {got} change output(s), {shielded} of them shielded"
                    )?,
                }
                write!(
                    f,
                    ", and at most {max} are allowed for the connected app. An app before v3.10.0 \
                     accepts one change output across all pools, and an app from v3.10.0 one \
                     transparent change output, refusing the next one mid-stream with \"Multiple \
                     change outputs detected\"; shielded change split across notes on an app from \
                     v3.10.0 is held to this crate's limit, below what the app's retained-output \
                     budget holds. Build the transaction with at most {max} such change output(s)."
                )
            }
            LimitViolation::TransparentAndShieldedChange { shielded } => write!(
                f,
                "this transaction has a transparent change output beside {shielded} shielded \
                 change note(s), and the connected app refuses the two kinds together. Build \
                 the transaction with its change in one pool"
            ),
            LimitViolation::TooManyRetainedShieldedOutputs { got, max } => write!(
                f,
                "this transaction has {got} shielded outputs to hold for the review, displayed \
                 outputs and change notes together, and the connected app holds at most {max}. \
                 Split change into fewer notes or pay fewer shielded recipients"
            ),
            LimitViolation::TooManyDeclaredAccounts { got, max } => write!(
                f,
                "{got} other accounts of the seed are declared as destinations, and the app \
                 derives keys for at most {max}"
            ),
            LimitViolation::DeclaredOutputUnreadable { section, index } => write!(
                f,
                "{section} {index} pays another account of the seed, opens under none of the \
                 keys this app is given, and would be refused as undecryptable"
            ),
            LimitViolation::TooManyRevealedChangeOutputs { got, max } => write!(
                f,
                "this transaction pays only the wallet itself, so the device shows its {got} \
                 change notes on the review, and it can show at most {max}. Shield or \
                 rebalance into fewer notes"
            ),
            LimitViolation::NegativeFee => write!(
                f,
                "the transaction's transparent inputs plus its shielded value balances are less \
                 than its transparent outputs, so its fee is negative, which the device refuses \
                 at the review"
            ),
            LimitViolation::OrchardPoolClosedToDeposits { branch } => write!(
                f,
                "the Orchard outputs are worth more than the Orchard spends, so value would enter \
                 the Orchard pool, which consensus branch {:#010x} closes to deposits; the device \
                 refuses it mid-stream and the network would not mine it. Send the value to the \
                 Ironwood pool instead",
                u32::from(*branch)
            ),
            LimitViolation::NoReviewableOutputs => write!(
                f,
                "the transaction has no output the device could review: no transparent output, \
                 and every shielded output is padding the account's keys do not open, so its whole \
                 value would go to the fee; the device refuses it after the whole transaction has \
                 been streamed"
            ),
            LimitViolation::ZeroValuedOutputNotReviewed { section, index } => write!(
                f,
                "{section} {index} sends 0 ZEC to an address the account's keys open, and the \
                 connected app does not show zero-valued outputs, so the output and any memo it \
                 carries would be signed without being reviewed"
            ),
            LimitViolation::IronwoodUnsupported { version, required } => write!(
                f,
                "the connected app is v{}.{}.{}, and the Ironwood pool first appears in \
                 v{}.{}.{}",
                version.0, version.1, version.2, required.0, required.1, required.2,
            ),
            LimitViolation::OutputExtensionUnsupported {
                section,
                index,
                tag,
                version,
            } => write!(
                f,
                "{section} {index} carries output extension {tag:#04x}, which the connected app \
                 v{}.{}.{} does not read",
                version.0, version.1, version.2,
            ),
            LimitViolation::AccountWithUserAddressUnsupported { section, index } => write!(
                f,
                "{section} {index} carries a user address beside its destination account, which \
                 the device accepts only from v{}.{}.{}",
                MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS.0,
                MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS.1,
                MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS.2,
            ),
            LimitViolation::UserAddressOnInternalDeclaredOutput { section, index } => write!(
                f,
                "{section} {index} carries a user address beside its destination account but does \
                 not pay an external address of that account, which the device refuses"
            ),
        }
    }
}

impl core::error::Error for LimitViolation {}

/// `HASH160(x) = RIPEMD160(SHA256(x))`.
///
/// `zcash_transparent`'s own composition, the one its P2PKH addresses are
/// built from; the function lives here because it is what a P2PKH
/// `scriptPubKey` commits to, and this module is where scripts are checked.
pub fn hash160(bytes: &[u8]) -> [u8; 20] {
    zcash_transparent::util::hash160::hash(bytes)
}

/// The length of the `HASH160` a standard script commits to.
const HASH160_LEN: usize = 20;

/// `REGULAR_OUTPUT_SCRIPT_LEN` in `ledger_zcash_crypto::transparent_script`.
const P2PKH_SCRIPT_LEN: usize = 3 + HASH160_LEN + 2;

/// `REGULAR_OUTPUT_PREFIX`: `OP_DUP OP_HASH160 OP_PUSHBYTES_20`.
const P2PKH_PREFIX: [u8; 3] = [0x76, 0xA9, 0x14];

/// `REGULAR_OUTPUT_POSTFIX`: `OP_EQUALVERIFY OP_CHECKSIG`.
const P2PKH_POSTFIX: [u8; 2] = [0x88, 0xAC];

/// `P2SH_OUTPUT_SCRIPT_LEN` in `ledger_zcash_crypto::transparent_script`.
const P2SH_SCRIPT_LEN: usize = 2 + HASH160_LEN + 1;

/// `P2SH_OUTPUT_PREFIX`: `OP_HASH160 OP_PUSHBYTES_20`.
const P2SH_PREFIX: [u8; 2] = [0xA9, 0x14];

/// `P2SH_OUTPUT_POSTFIX`: `OP_EQUAL`.
const P2SH_POSTFIX: u8 = 0x87;

/// The 20-byte hash of a standard P2PKH `scriptPubKey`, or `None`.
///
/// `OP_DUP OP_HASH160 <20> … OP_EQUALVERIFY OP_CHECKSIG`. Shares its shape test
/// with [`is_p2pkh_script`], which is the same predicate the device applies.
pub fn p2pkh_hash(script: &[u8]) -> Option<[u8; 20]> {
    if is_p2pkh_script(script) {
        let mut hash = [0u8; HASH160_LEN];
        hash.copy_from_slice(&script[P2PKH_PREFIX.len()..P2PKH_PREFIX.len() + HASH160_LEN]);
        Some(hash)
    } else {
        None
    }
}

/// Whether a `bip32_derivation` pubkey pays a P2PKH script: the script has
/// that shape and its hash is `HASH160(pubkey)`.
fn derivation_pays_script(pubkey: &[u8], script: &[u8]) -> bool {
    p2pkh_hash(script).is_some_and(|hash| hash == hash160(pubkey))
}

/// Whether a script is the 25-byte P2PKH `scriptPubKey`
/// `76 a9 14 <hash160> 88 ac`.
///
/// `output_script_is_regular` in `ledger_zcash_crypto::transparent_script`, the
/// predicate the device applies to every transparent input from `22dc385`
/// (`docs/PCZT_APDU.md`: "An **input**'s `script_pubkey` must additionally be
/// the 25-byte P2PKH shape").
///
/// Byte-exact rather than a call into a general standard-script solver: what
/// the host has to reproduce is the device's refusal, and a predicate that
/// accepted a wider set would let a script through here that the device
/// rejects mid-stream, after the user has begun approving.
pub fn is_p2pkh_script(script: &[u8]) -> bool {
    script.len() == P2PKH_SCRIPT_LEN
        && script[..P2PKH_PREFIX.len()] == P2PKH_PREFIX
        && script[P2PKH_SCRIPT_LEN - P2PKH_POSTFIX.len()..] == P2PKH_POSTFIX
}

/// Whether a script is a standard P2PKH or P2SH `scriptPubKey`.
///
/// - P2PKH: `OP_DUP OP_HASH160 <20> … OP_EQUALVERIFY OP_CHECKSIG` — 25 bytes.
/// - P2SH: `OP_HASH160 <20> … OP_EQUAL` — 23 bytes.
///
/// This is the *output* rule, and it stayed as it was: `docs/PCZT_APDU.md` @
/// `22dc385`, "Output scripts keep accepting P2PKH and P2SH."
pub fn is_standard_output_script(script: &[u8]) -> bool {
    let p2sh = script.len() == P2SH_SCRIPT_LEN
        && script[..P2SH_PREFIX.len()] == P2SH_PREFIX
        && script[P2SH_SCRIPT_LEN - 1] == P2SH_POSTFIX;
    is_p2pkh_script(script) || p2sh
}

fn check_transparent_input(
    index: usize,
    input: &TransparentInputRecord,
    out: &mut Vec<LimitViolation>,
) {
    if input.script_pubkey.len() > MAX_SCRIPT_SIZE {
        out.push(LimitViolation::ScriptTooLong {
            section: Section::TransparentInput,
            index,
            got: input.script_pubkey.len(),
        });
    }
    if !is_p2pkh_script(&input.script_pubkey) {
        out.push(LimitViolation::NonP2pkhInputScript { index });
    } else if !derivation_pays_script(&input.derivation.pubkey, &input.script_pubkey) {
        // Only for a script of the right shape: a non-P2PKH input is already
        // refused above, and cannot be paid by any derivation.
        out.push(LimitViolation::DerivationPubkeyMismatch {
            section: Section::TransparentInput,
            index,
        });
    }
    if input.sighash_type != SIGHASH_ALL {
        out.push(LimitViolation::UnsupportedSighashType {
            index,
            got: input.sighash_type,
        });
    }
    if input.derivation.path.0.len() > MAX_PATH_COMPONENTS {
        out.push(LimitViolation::PathTooLong {
            section: Section::TransparentInput,
            index,
            got: input.derivation.path.0.len(),
        });
    }
}

fn check_transparent_output(
    index: usize,
    output: &TransparentOutputRecord,
    out: &mut Vec<LimitViolation>,
) {
    if output.script_pubkey.len() > MAX_SCRIPT_SIZE {
        out.push(LimitViolation::ScriptTooLong {
            section: Section::TransparentOutput,
            index,
            got: output.script_pubkey.len(),
        });
    }
    if !is_standard_output_script(&output.script_pubkey) {
        out.push(LimitViolation::NonStandardOutputScript { index });
    }
    if output.value == 0 {
        out.push(LimitViolation::ZeroValuedTransparentOutput { index });
    }
    if output.derivation.is_some() && output.user_address.is_some() {
        out.push(LimitViolation::UserAddressOnChangeOutput { index });
    }
    if output.user_address.as_ref().is_some_and(|receivers| {
        receivers.kind() != PaidOutputKind::Transparent || receivers.receivers().is_empty()
    }) {
        out.push(LimitViolation::UserAddressNotForOutput {
            section: Section::TransparentOutput,
            index,
        });
    }
    if let Some(d) = &output.derivation {
        if d.path.0.len() > MAX_PATH_COMPONENTS {
            out.push(LimitViolation::PathTooLong {
                section: Section::TransparentOutput,
                index,
                got: d.path.0.len(),
            });
        }
        // A derivation is a claim that this output is the wallet's own
        // change; the claim is only true of a P2PKH output paying that key.
        if !derivation_pays_script(&d.pubkey, &output.script_pubkey) {
            out.push(LimitViolation::DerivationPubkeyMismatch {
                section: Section::TransparentOutput,
                index,
            });
        }
    }
}

fn check_shielded_bundle(
    section: Section,
    actions: &[ShieldedActionRecord],
    trailer: Option<&BundleTrailerRecord>,
    bounds: &DeviceBounds,
    max: usize,
    out: &mut Vec<LimitViolation>,
) {
    if actions.len() > max {
        out.push(LimitViolation::TooManyRecords {
            section,
            got: actions.len(),
            max,
        });
    }

    if actions.is_empty() != trailer.is_none() {
        out.push(LimitViolation::TrailerMismatch {
            section,
            actions: actions.len(),
            has_trailer: trailer.is_some(),
        });
    }

    for (index, a) in actions.iter().enumerate() {
        if a.zip32_derivation.path.0.len() > MAX_PATH_COMPONENTS {
            out.push(LimitViolation::PathTooLong {
                section,
                index,
                got: a.zip32_derivation.path.0.len(),
            });
        }

        let note_version_ok = match (section, a.note_plaintext_version) {
            // `parse_orchard_output_metadata` reads the extension block
            // straight after `rcv`, so a version byte there would be read as
            // an extension tag and refused: an Orchard action must not carry
            // the byte.
            (Section::Orchard, v) => v.is_none(),
            // Ironwood accepts 115 (implying 0x03) or 116 with 0x03; an
            // extension block needs the byte before it, or its tag is read
            // as the version.
            (Section::Ironwood, None) => a.extension.is_none() && a.paired_user_address.is_none(),
            (Section::Ironwood, Some(v)) => v == NOTE_VERSION_IRONWOOD,
            // Not a shielded action; the field is never set.
            (Section::TransparentInput | Section::TransparentOutput, _) => true,
        };
        if !note_version_ok {
            out.push(LimitViolation::BadNotePlaintextVersion {
                section,
                index,
                got: a.note_plaintext_version,
            });
        }

        match &a.extension {
            Some(OutputExtension::DestinationAccount(account))
                if *account > MAX_DECLARED_ACCOUNT_INDEX =>
            {
                out.push(LimitViolation::DeclaredAccountIndexOutOfRange {
                    section,
                    index,
                    got: *account,
                });
            }
            Some(OutputExtension::UserAddress(receivers)) => {
                if receivers.kind() != PaidOutputKind::Shielded {
                    out.push(LimitViolation::UserAddressNotForOutput { section, index });
                }
                if a.value == 0 {
                    out.push(LimitViolation::UserAddressOnZeroValuedOutput { section, index });
                }
            }
            Some(OutputExtension::DestinationAccount(_)) | None => {}
        }

        if let Some(receivers) = &a.paired_user_address {
            if !bounds.account_with_user_address {
                out.push(LimitViolation::AccountWithUserAddressUnsupported { section, index });
            }
            let external_declaration = matches!(
                (&a.extension, a.declared_scope),
                (
                    Some(OutputExtension::DestinationAccount(_)),
                    Some(DeclaredScope(Scope::External))
                )
            );
            if !external_declaration {
                out.push(LimitViolation::UserAddressOnInternalDeclaredOutput { section, index });
            }
            if receivers.kind() != PaidOutputKind::Shielded {
                out.push(LimitViolation::UserAddressNotForOutput { section, index });
            }
        }
    }
}

/// Checks a plan against everything the device will check, before the first
/// APDU goes out.
///
/// `bounds` is the record-count set the connected app enforces; see
/// [`DeviceBounds`] for why it is a parameter and not a constant, and
/// [`DeviceBounds::MOST_RESTRICTIVE`] for the conservative choice when the
/// version is one this crate has not been checked against.
///
/// Returns every violation found rather than the first, so a caller can report
/// them all at once. An empty result means the plan is streamable as far as
/// this layer can tell. The shielded displayed-output budget is *not* checked
/// here: it is counted from the PCZT rather than from the wire records, so it
/// lives in [`crate::plan::validate_plan`].
///
/// # Errors
///
/// `Err` with every [`LimitViolation`] found, never only the first: the count
/// bounds, the script, sighash and derivation checks on each transparent
/// record, the ciphertext and note-version checks on each shielded action, the
/// output extension checks on both, the
/// trailer rule, the header's version, encoding and coin type, the sign of
/// the fee, and the sign of the Orchard balance where the branch closes the
/// pool to deposits ([`LimitViolation::OrchardPoolClosedToDeposits`]).
pub fn validate_records(
    plan: &StreamPlan,
    bounds: &DeviceBounds,
) -> Result<(), Vec<LimitViolation>> {
    let mut out = Vec::new();
    let h = &plan.header;

    // Version coherence, mirroring `parse_global`.
    let is_v5 = h.tx_version == V5_TX_VERSION && h.version_group_id == V5_VERSION_GROUP_ID;
    let is_v6 = h.tx_version == V6_TX_VERSION && h.version_group_id == V6_VERSION_GROUP_ID;
    if !is_v5 && !is_v6 {
        out.push(LimitViolation::UnsupportedTxVersion {
            tx_version: h.tx_version,
            version_group_id: h.version_group_id,
        });
    } else {
        let want = if is_v5 {
            PCZT_VERSION_V5
        } else {
            PCZT_VERSION_V6
        };
        if h.pczt_version != want {
            out.push(LimitViolation::PcztVersionMismatch {
                pczt_version: h.pczt_version,
                tx_version: h.tx_version,
            });
        }
        // A V6 transaction must send `PCZT_IRONWOOD_ACTION` — even with count
        // zero, since that is the command that triggers the review. A V5 one
        // must not send it at all.
        if is_v6 != plan.ironwood_actions.is_some() {
            out.push(LimitViolation::IronwoodBundleMismatch {
                tx_version: h.tx_version,
                has_ironwood: plan.ironwood_actions.is_some(),
            });
        }
    }

    if Network::from_coin_type(h.coin_type).is_none() {
        out.push(LimitViolation::UnknownCoinType { got: h.coin_type });
    }

    if plan.transparent_inputs.len() > bounds.transparent_inputs {
        out.push(LimitViolation::TooManyRecords {
            section: Section::TransparentInput,
            got: plan.transparent_inputs.len(),
            max: bounds.transparent_inputs,
        });
    }
    for (i, input) in plan.transparent_inputs.iter().enumerate() {
        check_transparent_input(i, input, &mut out);
    }

    if plan.transparent_outputs.len() > bounds.transparent_outputs {
        out.push(LimitViolation::TooManyRecords {
            section: Section::TransparentOutput,
            got: plan.transparent_outputs.len(),
            max: bounds.transparent_outputs,
        });
    }
    for (i, output) in plan.transparent_outputs.iter().enumerate() {
        check_transparent_output(i, output, &mut out);
    }

    check_shielded_bundle(
        Section::Orchard,
        &plan.orchard_actions,
        plan.orchard_trailer.as_ref(),
        bounds,
        bounds.orchard_actions,
        &mut out,
    );

    if let Some(ironwood) = &plan.ironwood_actions {
        check_shielded_bundle(
            Section::Ironwood,
            ironwood,
            plan.ironwood_trailer.as_ref(),
            bounds,
            bounds.ironwood_actions,
            &mut out,
        );
    } else if plan.ironwood_trailer.is_some() {
        // A trailer for a pool the plan does not stream at all: the same
        // violation `check_shielded_bundle` reports for a trailer on an empty
        // bundle, which does not run for a bundle the plan leaves `None`.
        out.push(LimitViolation::TrailerMismatch {
            section: Section::Ironwood,
            actions: 0,
            has_trailer: true,
        });
    }

    // `review_outputs` on the device computes the fee from the four totals it
    // read and refuses a negative one at the review, after the whole
    // transaction has been streamed; every term is in the plan, so the same
    // sum runs here first. A trailer's `value_sum` is checked against its own
    // actions only for a plan `crate::plan::build_plan` produced
    // (`PlanError::ValueSumMismatch`), so this takes each trailer at its word,
    // exactly as the device does.
    let transparent_in: i128 = plan
        .transparent_inputs
        .iter()
        .map(|input| i128::from(input.value))
        .sum();
    let transparent_out: i128 = plan
        .transparent_outputs
        .iter()
        .map(|output| i128::from(output.value))
        .sum();
    // Only the trailers the stream carries: `shielded_action_groups` sends a
    // bundle's trailer with its actions and omits it from an empty bundle, and
    // a V5 plan does not send the Ironwood command at all. A trailer the
    // device never reads pays for nothing on either side, and the shapes that
    // carry one are refused above rather than silently valued here.
    let orchard_trailer = plan
        .orchard_trailer
        .as_ref()
        .filter(|_| !plan.orchard_actions.is_empty());
    let ironwood_trailer = plan.ironwood_trailer.as_ref().filter(|_| {
        plan.ironwood_actions
            .as_deref()
            .is_some_and(|actions| !actions.is_empty())
    });
    let shielded: i128 = [orchard_trailer, ironwood_trailer]
        .into_iter()
        .flatten()
        .map(|trailer| i128::from(trailer.value_sum))
        .sum();
    if transparent_in + shielded - transparent_out < 0 {
        out.push(LimitViolation::NegativeFee);
    }

    // `finish_orchard_value_sum_sign` refuses value entering the Orchard pool
    // under a branch that closes it, at the trailer it reads; an unknown
    // branch is refused by the header check instead.
    if let (Some(trailer), Ok(branch)) = (
        orchard_trailer,
        BranchId::try_from(plan.header.consensus_branch_id),
    ) {
        if trailer.value_sum < 0 && orchard_pool_closed_to_deposits(branch) {
            out.push(LimitViolation::OrchardPoolClosedToDeposits { branch });
        }
    }

    if out.is_empty() {
        Ok(())
    } else {
        Err(out)
    }
}

/// Whether value may not enter the Orchard pool under `branch`: from NU6.3
/// ([ZIP 258]), as `orchard_pool_closed_to_deposits`
/// (`src/parser/pczt/orchard.rs`) decides it.
///
/// Spelled out per branch, without a catch-all, so that a branch a newer
/// `zcash_protocol` adds is a compile error here until someone decides
/// whether the pool is closed under it.
///
/// [ZIP 258]: https://zips.z.cash/zip-0258
const fn orchard_pool_closed_to_deposits(branch: BranchId) -> bool {
    match branch {
        BranchId::Sprout
        | BranchId::Overwinter
        | BranchId::Sapling
        | BranchId::Blossom
        | BranchId::Heartwood
        | BranchId::Canopy
        | BranchId::Nu5
        | BranchId::Nu6
        | BranchId::Nu6_1
        | BranchId::Nu6_2 => false,
        BranchId::Nu6_3 | BranchId::Nu7 | BranchId::Nu8 => true,
    }
}

/// Checks a plan against what the connected app version supports.
///
/// # Errors
///
/// `Err` with [`LimitViolation::PcztUnsupported`] when the app predates the
/// PCZT protocol, [`LimitViolation::IronwoodUnsupported`] for a V6 plan on
/// an app without the Ironwood pool,
/// [`LimitViolation::OutputExtensionUnsupported`] for each output extension
/// the app does not read, and
/// [`LimitViolation::AccountWithUserAddressUnsupported`] for each output
/// carrying both extensions on an app that refuses the pair;
/// [`fit_extensions_to_device`], run on the plan first, removes those.
pub fn validate_against_caps(
    plan: &StreamPlan,
    caps: &DeviceCaps,
) -> Result<(), Vec<LimitViolation>> {
    let mut out = Vec::new();
    if !caps.pczt {
        out.push(LimitViolation::PcztUnsupported {
            version: caps.version,
            required: MIN_VERSION_PCZT,
        });
    }
    if plan.format() == TxFormat::V6 && !caps.ironwood {
        out.push(LimitViolation::IronwoodUnsupported {
            version: caps.version,
            required: MIN_VERSION_IRONWOOD,
        });
    }
    out.extend(undelivered_extensions(plan, caps, |tag| {
        extension_supported(tag, caps)
    }));
    if !caps.account_with_user_address {
        out.extend(undelivered_pairs(plan));
    }
    if out.is_empty() {
        Ok(())
    } else {
        Err(out)
    }
}

/// Whether the connected app reads the output extension with this tag.
fn extension_supported(tag: u8, caps: &DeviceCaps) -> bool {
    match tag {
        OUTPUT_EXTENSION_ACCOUNT => caps.account_extension,
        OUTPUT_EXTENSION_USER_ADDRESS => caps.user_address_extension,
        _ => false,
    }
}

/// An [`LimitViolation::OutputExtensionUnsupported`] for every output
/// extension in the plan whose tag `delivered` rejects, in stream order; the
/// one refusal [`validate_against_caps`] and
/// [`validate_extensions_against_bounds`] both raise, each with its own
/// answer to which tags reach the app.
fn undelivered_extensions<'a>(
    plan: &'a StreamPlan,
    caps: &'a DeviceCaps,
    delivered: impl Fn(u8) -> bool + 'a,
) -> impl Iterator<Item = LimitViolation> + 'a {
    output_extensions(plan)
        .filter(move |(_, _, tag)| !delivered(*tag))
        .map(
            |(section, index, tag)| LimitViolation::OutputExtensionUnsupported {
                section,
                index,
                tag,
                version: caps.version,
            },
        )
}

/// Every output extension of a shielded bundle, as `(section, index, tag)`:
/// each action's first, then the user address after its declaration.
fn shielded_extensions(
    section: Section,
    actions: &[ShieldedActionRecord],
) -> impl Iterator<Item = (Section, usize, u8)> + '_ {
    actions.iter().enumerate().flat_map(move |(i, a)| {
        let first = a.extension.as_ref().map(|e| (section, i, e.tag()));
        let paired = a
            .paired_user_address
            .as_ref()
            .map(|_| (section, i, OUTPUT_EXTENSION_USER_ADDRESS));
        first.into_iter().chain(paired)
    })
}

/// A [`LimitViolation::AccountWithUserAddressUnsupported`] for every action
/// that carries a user address beside its declaration, in stream order.
fn undelivered_pairs(plan: &StreamPlan) -> impl Iterator<Item = LimitViolation> + '_ {
    undelivered_pairs_in(Section::Orchard, &plan.orchard_actions).chain(undelivered_pairs_in(
        Section::Ironwood,
        plan.ironwood_actions.as_deref().unwrap_or(&[]),
    ))
}

/// [`undelivered_pairs`] over one shielded bundle.
fn undelivered_pairs_in(
    section: Section,
    actions: &[ShieldedActionRecord],
) -> impl Iterator<Item = LimitViolation> + '_ {
    actions
        .iter()
        .enumerate()
        .filter(|(_, a)| a.paired_user_address.is_some())
        .map(move |(index, _)| LimitViolation::AccountWithUserAddressUnsupported { section, index })
}

/// Every output extension in the plan, as `(section, index, tag)`.
fn output_extensions(plan: &StreamPlan) -> impl Iterator<Item = (Section, usize, u8)> + '_ {
    let transparent = plan
        .transparent_outputs
        .iter()
        .enumerate()
        .filter(|(_, o)| o.user_address.is_some())
        .map(|(i, _)| (Section::TransparentOutput, i, OUTPUT_EXTENSION_USER_ADDRESS));
    transparent
        .chain(shielded_extensions(Section::Orchard, &plan.orchard_actions))
        .chain(shielded_extensions(
            Section::Ironwood,
            plan.ironwood_actions.as_deref().unwrap_or(&[]),
        ))
}

/// Removes every output extension the connected app does not read, the
/// destination-account extension under bounds that declare no account, and
/// the user address extension under bounds that send none
/// ([`DeviceBounds::user_address_extension`]), and sends a declared output's
/// user address after its declaration to an app that accepts both on one
/// output ([`DeviceBounds::account_with_user_address`]).
///
/// The plan keeps the checked user address of an output declared to an
/// external address of another account beside the declaration. To an app
/// that accepts the pair, it is sent after the declaration; to one that
/// does not, the declaration is sent alone. A declaration that is removed
/// gives its place to that user address when the user address extension
/// reaches the app. No named set reaches that branch: each either declares
/// accounts and sends the user address, or does neither, and held to an
/// app's caps it loses the declaration only where it loses the user address
/// too. The branch is defensive, for a set that declares no account but
/// sends the user address, should one be added. An output that pays an
/// internal address of the declared account has no user address to send.
///
/// An extension changes only what the device shows, never what it signs, so
/// an older app is sent the plain record and reviews the output as it always
/// did: by its paid receiver alone, or as an unrecognised recipient. A
/// declared output that only the declared account's keys open is then one
/// such an app cannot review; [`crate::plan::validate_plan`] refuses it
/// ([`LimitViolation::DeclaredOutputUnreadable`]).
///
/// A user address the fit removes is wiped as it is dropped
/// ([`UserAddressReceivers`](crate::apdu::encode::UserAddressReceivers) wipes
/// itself on drop).
pub fn fit_extensions_to_device(plan: &mut StreamPlan, caps: &DeviceCaps, bounds: &DeviceBounds) {
    let bounds = bounds.for_app(caps);
    if !bounds.delivers_extension(OUTPUT_EXTENSION_USER_ADDRESS) {
        for output in &mut plan.transparent_outputs {
            output.user_address = None;
        }
    }
    let pair = bounds.delivers_account_with_user_address();
    let fit = |actions: &mut [ShieldedActionRecord]| {
        for action in actions {
            // A pair the app does not take: the user address goes back beside
            // the declaration, off the wire.
            if !pair {
                if let Some(receivers) = action.paired_user_address.take() {
                    action.declared_user_address = Some(receivers);
                }
            }
            if let Some(extension) = &action.extension {
                if !bounds.delivers_extension(extension.tag()) {
                    let in_its_place = match extension {
                        OutputExtension::DestinationAccount(_) => {
                            action.declared_user_address.take()
                        }
                        OutputExtension::UserAddress(_) => None,
                    };
                    action.extension = in_its_place
                        .filter(|_| bounds.delivers_extension(OUTPUT_EXTENSION_USER_ADDRESS))
                        .map(OutputExtension::UserAddress);
                }
            }
            let declared_external = matches!(
                (&action.extension, action.declared_scope),
                (
                    Some(OutputExtension::DestinationAccount(_)),
                    Some(DeclaredScope(Scope::External))
                )
            );
            if pair && declared_external {
                if let Some(receivers) = action.declared_user_address.take() {
                    action.paired_user_address = Some(receivers);
                }
            }
        }
    };
    fit(&mut plan.orchard_actions);
    if let Some(actions) = plan.ironwood_actions.as_mut() {
        fit(actions);
    }
}

/// Refuses every output extension that `bounds`, held to the connected app,
/// do not deliver: what [`fit_extensions_to_device`] removes, checked again
/// after it ran.
///
/// [`validate_against_caps`] reads the caps alone, which for an app above the
/// pin report every tag; the bounds the caller chose for such an app may
/// deliver none. This is the refusal that holds the plan to those bounds, so
/// a fit that was skipped or left an extension behind stops the session
/// before the first APDU.
///
/// # Errors
///
/// `Err` with a [`LimitViolation::OutputExtensionUnsupported`] for each
/// output extension the bounds do not deliver, and a
/// [`LimitViolation::AccountWithUserAddressUnsupported`] for each output
/// carrying both extensions when the bounds do not deliver the pair.
pub(crate) fn validate_extensions_against_bounds(
    plan: &StreamPlan,
    caps: &DeviceCaps,
    bounds: &DeviceBounds,
) -> Result<(), Vec<LimitViolation>> {
    let bounds = bounds.for_app(caps);
    let mut out: Vec<LimitViolation> =
        undelivered_extensions(plan, caps, |tag| bounds.delivers_extension(tag)).collect();
    if !bounds.delivers_account_with_user_address() {
        out.extend(undelivered_pairs(plan));
    }
    if out.is_empty() {
        Ok(())
    } else {
        Err(out)
    }
}

#[cfg(test)]
mod tests;
