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
//! difference.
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
//! Choose a profile that covers the intended consensus branch.
//! [`DeviceBounds::MOST_RESTRICTIVE`] covers branches through NU6.2 only.
//! [`DeviceBounds::MOST_PERMISSIVE`] allows all known branches, subject to
//! their introductions on the reported version. A fallback does not establish
//! the newer app's actual limits.
//!
//! This module validates a [`StreamPlan`] — counts, script shapes, field
//! widths, version coherence. The *PCZT-level* checks (that the records agree
//! with the PCZT they came from) belong to the session layer.

use alloc::{collections::BTreeSet, vec::Vec};

use zcash_primitives::transaction::TxVersion;
use zcash_protocol::consensus::{BranchId, NetworkType};

use crate::apdu::encode::{
    BundleTrailerRecord, OutputExtension, ShieldedActionRecord, ShieldedPool, StreamPlan,
    TransparentInputRecord, TransparentOutputRecord, TxFormat, MAX_PATH_COMPONENTS,
    NOTE_VERSION_IRONWOOD, OUTPUT_EXTENSION_USER_ADDRESS, PCZT_VERSION_V5, PCZT_VERSION_V6,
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

/// The change output limit across all pools before v3.10.0, and for
/// transparent change on later versions.
pub const MAX_CHANGE_OUTPUTS: usize = 1;

/// `MAX_PCZT_SHIELDED_RETAINED_OUTPUTS_NUMBER` in `app-zcash`, since v3.10.0.
const MAX_RETAINED_SHIELDED_OUTPUTS: usize = 6;

/// `MEMO_HASH_DISPLAY_LEN` — what a memo rendered as its hash retains: 64
/// hex characters (`src/parser/pczt.rs` @ `22dc385`).
pub const MEMO_HASH_DISPLAY_LEN: usize = 64;

/// The standard-stream resource limits and semantic rules for an app version.
///
/// Record limits mirror the counts accepted by a standard firmware build
/// at each section's count packet. Review budgets and change rules also
/// depend on the firmware profile.
///
/// Callers can use the named sets and the profiles [`DeviceBounds::for_caps`]
/// derives; arbitrary limits cannot be built, so every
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
    /// `NotEnoughMemorySpace` mid-stream. A v3.9.2 app renders memos the same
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
    pub(crate) rules: DeviceRules,
}

/// Semantic rules used by the app's header parser and transaction review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeviceRules {
    hashed_memo_review: bool,
    latest_branch: BranchCeiling,
    shielded_output_policy: ShieldedOutputPolicy,
    pub(crate) change: ChangeRule,
    output_extension_support: OutputExtensionSupport,
}

/// The device's change and shielded-output retention limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChangeRule {
    /// One budget shared across all pools.
    Shared { max: usize },
    /// Shielded change shares the retention budget with displayed outputs.
    Split { transparent: usize, retained: usize },
}

impl ChangeRule {
    const fn transparent_limit(self) -> usize {
        match self {
            Self::Shared { max } => max,
            Self::Split { transparent, .. } => transparent,
        }
    }
}

/// The output extensions a firmware profile can carry, ordered by inclusion.
#[derive(Debug, Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
pub(crate) enum OutputExtensionSupport {
    /// No extensions.
    None,
    /// A destination-account declaration on a shielded output.
    DestinationAccount,
    /// Either extension, but not both on the same output.
    Separate,
    /// Both extensions may accompany the same shielded output.
    Combined,
}

impl OutputExtensionSupport {
    pub(crate) const fn supports_destination_account(self) -> bool {
        !matches!(self, Self::None)
    }

    pub(crate) const fn supports_user_address(self) -> bool {
        matches!(self, Self::Separate | Self::Combined)
    }

    pub(crate) const fn supports_combined(self) -> bool {
        matches!(self, Self::Combined)
    }

    fn supports(self, extension: &OutputExtension) -> bool {
        match extension {
            OutputExtension::DestinationAccount(_) => self.supports_destination_account(),
            OutputExtension::UserAddress(_) => self.supports_user_address(),
        }
    }
}

/// The newest consensus branch recognized by a standard-stream profile.
#[derive(Debug, Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
enum BranchCeiling {
    Nu6_2,
    Nu6_3,
    Nu7,
    Nu8,
}

/// Whether the firmware's header parser accepts a consensus branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchSupport {
    /// The branch is recognized by `parse_global`.
    Accepted,
    /// `parse_global` would reject the branch.
    RefusedAtHeader,
}

/// The device's recognition of undeclared shielded outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShieldedOutputPolicy {
    /// A compact IVK match establishes change, and trials precede the dummy check.
    Legacy,
    /// Full IVK decryption establishes change, and zero-valued outputs are dummies.
    AuthenticatedChange,
}

impl DeviceBounds {
    /// Maximum distinct destination accounts declared across Orchard and Ironwood.
    pub const fn declared_accounts(&self) -> usize {
        if self
            .output_extension_support()
            .supports_destination_account()
        {
            // `MAX_PCZT_OWN_ACCOUNTS` shares the firmware's display bound.
            self.displayed_shielded_outputs
        } else {
            0
        }
    }

    /// How the app recognizes undeclared shielded outputs.
    pub(crate) const fn shielded_output_policy(&self) -> ShieldedOutputPolicy {
        self.rules.shielded_output_policy
    }

    /// Which output extensions this profile permits.
    pub(crate) const fn output_extension_support(&self) -> OutputExtensionSupport {
        self.rules.output_extension_support
    }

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
        self.rules.hashed_memo_review
    }

    /// An upper bound on the number of change outputs. On split-change
    /// profiles this is the shared shielded retention budget: displayed
    /// shielded payments leave fewer slots for change, and a self-transfer's
    /// revealed change must fit the display budget. Transparent change is
    /// limited to one output and cannot be mixed with shielded change.
    pub const fn change_outputs(&self) -> usize {
        match self.retained_shielded_outputs() {
            Some(max) => max,
            None => self.rules.change.transparent_limit(),
        }
    }

    /// The nominal retention budget shared by both shielded pools, including
    /// displayed recipients and hidden change, or `None` for a single-change
    /// profile. This is not a guarantee of available device heap space.
    pub const fn retained_shielded_outputs(&self) -> Option<usize> {
        match self.rules.change {
            ChangeRule::Shared { .. } => None,
            ChangeRule::Split { retained, .. } => Some(retained),
        }
    }

    /// Whether the app's header parser accepts the NU7 consensus branch.
    pub const fn nu7_branch(&self) -> bool {
        matches!(self.branch_support(BranchId::Nu7), BranchSupport::Accepted)
    }

    /// Returns whether the app's header parser recognizes `branch`.
    ///
    /// This does not check whether the branch supports the transaction's format.
    pub const fn branch_support(&self, branch: BranchId) -> BranchSupport {
        let required = match branch {
            BranchId::Sprout
            | BranchId::Overwinter
            | BranchId::Sapling
            | BranchId::Blossom
            | BranchId::Heartwood
            | BranchId::Canopy
            | BranchId::Nu5
            | BranchId::Nu6
            | BranchId::Nu6_1
            | BranchId::Nu6_2 => BranchCeiling::Nu6_2,
            BranchId::Nu6_3 => BranchCeiling::Nu6_3,
            BranchId::Nu7 => BranchCeiling::Nu7,
            BranchId::Nu8 => BranchCeiling::Nu8,
        };
        if required as u8 <= self.rules.latest_branch as u8 {
            BranchSupport::Accepted
        } else {
            BranchSupport::RefusedAtHeader
        }
    }

    /// v3.9.2: ten of everything (`src/consts.rs` @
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
        rules: DeviceRules {
            hashed_memo_review: false,
            latest_branch: BranchCeiling::Nu6_3,
            shielded_output_policy: ShieldedOutputPolicy::Legacy,
            change: ChangeRule::Shared {
                max: MAX_CHANGE_OUTPUTS,
            },
            output_extension_support: OutputExtensionSupport::None,
        },
    };

    /// v3.6.0 (`d3628c1`) uses `zcash_protocol` 0.9.0, which recognizes
    /// branches through NU6.2, and accepts only V5 transactions.
    const V3_6_0: DeviceBounds = DeviceBounds {
        rules: DeviceRules {
            latest_branch: BranchCeiling::Nu6_2,
            ..Self::V3_9_2.rules
        },
        ..Self::V3_9_2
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
        orchard_actions: 32,
        ironwood_actions: 32,
        ..Self::V3_9_2
    };

    /// v3.9.4.
    ///
    /// v3.9.3's record bounds and review budgets, unchanged: between
    /// `22dc385` and `1a0f649` neither `src/consts.rs` nor any parser but
    /// `memo_display` moved. The one runtime change is that the memo hash is
    /// taken with an initialized context, so a hashed memo is reviewable; see
    /// [`DeviceBounds::hashed_memo_review`].
    pub const V3_9_4: DeviceBounds = DeviceBounds {
        rules: DeviceRules {
            hashed_memo_review: true,
            ..Self::V3_9_3.rules
        },
        ..Self::V3_9_3
    };

    /// The v3.10.0 profile.
    const NU7: DeviceBounds = DeviceBounds {
        rules: DeviceRules {
            latest_branch: BranchCeiling::Nu7,
            change: ChangeRule::Split {
                transparent: MAX_CHANGE_OUTPUTS,
                retained: MAX_RETAINED_SHIELDED_OUTPUTS,
            },
            output_extension_support: OutputExtensionSupport::DestinationAccount,
            ..Self::V3_9_4.rules
        },
        ..Self::V3_9_4
    };

    /// v3.11.0 introduces the user-address extension (`parse_user_address_receivers`).
    const V3_11_0: DeviceBounds = DeviceBounds {
        rules: DeviceRules {
            output_extension_support: OutputExtensionSupport::Separate,
            ..Self::NU7.rules
        },
        ..Self::NU7
    };

    /// Standard-stream profile for v3.11.1 and v3.11.2.
    const AUTHENTICATED_NU7: DeviceBounds = DeviceBounds {
        rules: DeviceRules {
            shielded_output_policy: ShieldedOutputPolicy::AuthenticatedChange,
            ..Self::V3_11_0.rules
        },
        ..Self::V3_11_0
    };

    /// v3.11.3 allows both output extensions on one shielded output.
    const COMBINED_NU7: DeviceBounds = DeviceBounds {
        rules: DeviceRules {
            output_extension_support: OutputExtensionSupport::Combined,
            ..Self::AUTHENTICATED_NU7.rules
        },
        ..Self::AUTHENTICATED_NU7
    };

    /// Standard-stream bounds for v3.12.0 (`3cabb654`).
    pub const V3_12_0: DeviceBounds = DeviceBounds {
        rules: DeviceRules {
            latest_branch: BranchCeiling::Nu8,
            ..Self::COMBINED_NU7.rules
        },
        ..Self::COMBINED_NU7
    };

    /// The strictest set any supported app is held to.
    ///
    /// The strictest combination of every known set, deliberately: the
    /// smallest count of each kind, the smallest of each budget, and no
    /// hashed memo on the review. It does not replace checks for the connected
    /// app's instructions or review semantics. An app this crate does not
    /// know may lower a bound below every known set and
    /// refuse a plan this set passes. The numbers are those of
    /// [`DeviceBounds::V3_9_2`], with the branch support of v3.6.0.
    ///
    /// This profile accepts branches through NU6.2 only. It refuses all V6
    /// transactions and V5 transactions on NU6.3 and later branches, even
    /// when used as fallback bounds for a newer app.
    pub const MOST_RESTRICTIVE: DeviceBounds = Self::V3_6_0;

    /// The largest resource, branch and change allowances of the known profiles.
    ///
    /// A pre-flight check run before `GET_FIRMWARE_VERSION` can use this set
    /// to check the transaction against the largest limits. Without a
    /// reported version, it uses the legacy shielded-output rules.
    /// [`crate::session::LedgerSignSession::new`] applies the reported
    /// version's review rules when checking the selected bounds.
    ///
    /// As fallback bounds, it permits known capabilities only if they had
    /// already been introduced on the reported app version.
    pub const MOST_PERMISSIVE: DeviceBounds = DeviceBounds {
        rules: DeviceRules {
            shielded_output_policy: ShieldedOutputPolicy::Legacy,
            ..Self::V3_12_0.rules
        },
        ..Self::V3_12_0
    };

    /// The bounds a reported app version enforces, or `None` for a version
    /// this crate has not been checked against.
    ///
    /// Versions from v3.6.0 up to but excluding v3.9.2 share the legacy
    /// profile. From v3.9.2 onward bounds are derived for exact releases
    /// only; version gaps and versions after v3.12.0 have no set of their own.
    ///
    /// For a signing session, the caller can explicitly select fallback
    /// bounds that cover the intended consensus branch. See
    /// [`crate::session::SessionParams::with_unknown_version_bounds`].
    #[must_use]
    pub const fn for_caps(caps: &DeviceCaps) -> Option<DeviceBounds> {
        if caps.pczt() && !caps.ironwood() {
            return Some(Self::V3_6_0);
        }
        match caps.version {
            MIN_VERSION_IRONWOOD => Some(Self::V3_9_2),
            MIN_VERSION_RAISED_BOUNDS => Some(Self::V3_9_3),
            MIN_VERSION_MEMO_HASH_FIX => Some(Self::V3_9_4),
            MIN_VERSION_NU7 => Some(Self::NU7),
            MIN_VERSION_USER_ADDRESS => Some(Self::V3_11_0),
            MIN_VERSION_AUTHENTICATED_REVIEW | V3_11_2 => Some(Self::AUTHENTICATED_NU7),
            MIN_VERSION_COMBINED_OUTPUT_EXTENSIONS => Some(Self::COMBINED_NU7),
            MIN_VERSION_NU8 => Some(Self::V3_12_0),
            _ => None,
        }
    }

    /// The latest known profile at or below the reported version.
    fn historical_profile(version: (u8, u8, u8)) -> Self {
        if version >= MIN_VERSION_NU8 {
            Self::V3_12_0
        } else if version >= MIN_VERSION_COMBINED_OUTPUT_EXTENSIONS {
            Self::COMBINED_NU7
        } else if version >= MIN_VERSION_AUTHENTICATED_REVIEW {
            Self::AUTHENTICATED_NU7
        } else if version >= MIN_VERSION_USER_ADDRESS {
            Self::V3_11_0
        } else if version >= MIN_VERSION_NU7 {
            Self::NU7
        } else if version >= MIN_VERSION_MEMO_HASH_FIX {
            Self::V3_9_4
        } else if version >= MIN_VERSION_RAISED_BOUNDS {
            Self::V3_9_3
        } else if version >= MIN_VERSION_IRONWOOD {
            Self::V3_9_2
        } else {
            Self::V3_6_0
        }
    }

    /// Intersects caller-selected fallback bounds with historical introductions.
    pub(crate) fn for_unknown_version(self, version: (u8, u8, u8)) -> Self {
        let introduced = Self::historical_profile(version);
        let transparent = self
            .rules
            .change
            .transparent_limit()
            .min(introduced.rules.change.transparent_limit());
        let change = match (self.rules.change, introduced.rules.change) {
            (
                ChangeRule::Split { retained, .. },
                ChangeRule::Split {
                    retained: supported,
                    ..
                },
            ) => ChangeRule::Split {
                transparent,
                retained: retained.min(supported),
            },
            _ => ChangeRule::Shared { max: transparent },
        };
        Self {
            transparent_inputs: self.transparent_inputs.min(introduced.transparent_inputs),
            orchard_actions: self.orchard_actions.min(introduced.orchard_actions),
            ironwood_actions: self.ironwood_actions.min(introduced.ironwood_actions),
            rules: DeviceRules {
                hashed_memo_review: self.rules.hashed_memo_review
                    && introduced.rules.hashed_memo_review,
                latest_branch: self.rules.latest_branch.min(introduced.rules.latest_branch),
                // Review accounting must match how the device interprets the
                // records, independently of the caller's resource limits.
                shielded_output_policy: introduced.rules.shielded_output_policy,
                change,
                output_extension_support: self
                    .output_extension_support()
                    .min(introduced.output_extension_support()),
            },
            ..self
        }
    }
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

/// `MAX_BIP44_ACCOUNT_RECOMMENDED` — the largest account index a transparent
/// change output's derivation path may name.
///
/// `check_bip44_compliance` in `Bip44CheckMode::Full` (`src/utils.rs` @
/// `22dc385`, the same at `0e048bb`), which every transparent *output*
/// derivation is put through (`finish_transparent_output_bip32_derivation`,
/// `src/parser/pczt/transparent.rs`). Signing paths do not have this account
/// bound, so a shielded-only transaction
/// from a higher account is fine; one with transparent change is refused
/// mid-stream unless it is refused here first.
pub const MAX_BIP44_ACCOUNT: u32 = crate::apdu::encode::MAX_DECLARED_ACCOUNT_INDEX;

/// `MAX_BIP44_ADDRESS_INDEX_RECOMMENDED` — the largest address index a
/// transparent change output's derivation path may name, under the same rule
/// as [`MAX_BIP44_ACCOUNT`]. Read unmasked by the firmware, so a hardened
/// index exceeds it on its own.
pub const MAX_BIP44_ADDRESS_INDEX: u32 = 50_000;

/// The BIP 32 hardened-index bit.
pub(crate) const HARDENED: u32 = 0x8000_0000;
/// ZIP 32 purpose for the shielded tree.
pub(crate) const ZIP32_PURPOSE: u32 = 32;
/// BIP 44 purpose for the transparent tree.
pub(crate) const BIP44_PURPOSE: u32 = 44;
/// BIP 44 internal (change) scope.
pub(crate) const TRANSPARENT_INTERNAL_SCOPE: u32 = 1;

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
    ///
    /// Planning and signature application interpret coin type 1 as Testnet
    /// for address validation. A PCZT used against a regtest chain cannot
    /// carry Regtest-encoded Unified Addresses in `user_address`.
    Test,
}

impl Network {
    pub(crate) const fn from_coin_type(coin_type: u32) -> Option<Self> {
        match coin_type {
            COIN_TYPE_MAINNET => Some(Self::Main),
            COIN_TYPE_TESTNET => Some(Self::Test),
            _ => None,
        }
    }

    /// The SLIP 44 coin type.
    pub const fn coin_type(self) -> u32 {
        match self {
            Network::Main => COIN_TYPE_MAINNET,
            Network::Test => COIN_TYPE_TESTNET,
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
/// say [`Network::Test`] itself, with the address-validation restriction
/// documented on that variant.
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
/// v3.9.2 (`0e048bb`) is the first release with the instruction.
pub const MIN_VERSION_IRONWOOD: (u8, u8, u8) = (3, 9, 2);
/// First app version with the raised record bounds and the shielded
/// displayed-output budget (`src/consts.rs` @ `22dc385`).
pub const MIN_VERSION_RAISED_BOUNDS: (u8, u8, u8) = (3, 9, 3);
/// First app version whose review shows a hashed memo as its correct digest
/// (`c07c46e`, released as `1a0f649`); see
/// [`DeviceBounds::hashed_memo_review`].
pub const MIN_VERSION_MEMO_HASH_FIX: (u8, u8, u8) = (3, 9, 4);
/// First app release whose `parse_global` recognizes the NU7 branch (`2db9d5a`).
pub const MIN_VERSION_NU7: (u8, u8, u8) = (3, 10, 0);
/// First app release whose `parse_global` recognizes the NU8 branch (`3cabb654`).
pub const MIN_VERSION_NU8: (u8, u8, u8) = (3, 12, 0);

/// The app release whose standard PCZT stream this crate implements.
pub const FIRMWARE_PIN: (u8, u8, u8) = (3, 12, 0);

/// First app release with split shielded change and the destination-account
/// output extension (`2db9d5a`).
pub const MIN_VERSION_SPLIT_CHANGE: (u8, u8, u8) = (3, 10, 0);
/// First app release that reads the user address output extension (`e2f212f`).
pub const MIN_VERSION_USER_ADDRESS: (u8, u8, u8) = (3, 11, 0);

/// First release with authenticated change, zero-output review rules and `Deny`
/// on a device-refused review (`631cbec`, `review_outputs`).
const MIN_VERSION_AUTHENTICATED_REVIEW: (u8, u8, u8) = (3, 11, 1);
/// v3.11.2 (`c2d4ac3`).
const V3_11_2: (u8, u8, u8) = (3, 11, 2);
/// First release that accepts both tags in `parse_output_extensions` (`613551e`).
const MIN_VERSION_COMBINED_OUTPUT_EXTENSIONS: (u8, u8, u8) = (3, 11, 3);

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
    output_extension_support: OutputExtensionSupport,
}

impl DeviceCaps {
    /// Derives capabilities from a reported app version.
    pub fn from_version(major: u8, minor: u8, patch: u8) -> Self {
        let v = (major, minor, patch);
        DeviceCaps {
            version: v,
            pczt: v >= MIN_VERSION_PCZT,
            ironwood: v >= MIN_VERSION_IRONWOOD,
            output_extension_support: DeviceBounds::historical_profile(v)
                .output_extension_support(),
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

    /// Whether this firmware version is at or beyond the introduction of
    /// the destination-account output extension (tag `0x01`).
    ///
    /// Per-output use of the extension depends on the effective
    /// [`DeviceBounds`] and the output's classification.
    pub const fn account_extension(&self) -> bool {
        self.output_extension_support.supports_destination_account()
    }

    /// Whether this firmware version is at or beyond the introduction of
    /// the user address output extension (tag `0x02`).
    ///
    /// The stream selects the extension using the effective [`DeviceBounds`].
    pub const fn user_address_extension(&self) -> bool {
        self.output_extension_support.supports_user_address()
    }

    /// The record bounds this app version enforces, or `None` for a version
    /// with no known profile; see [`DeviceBounds::for_caps`] for the
    /// choice `None` leaves to the caller.
    #[must_use]
    pub const fn bounds(&self) -> Option<DeviceBounds> {
        DeviceBounds::for_caps(self)
    }
}

/// A way a plan cannot be streamed to the device.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LimitViolation {
    /// More distinct destination accounts than the device can check in one
    /// transaction, across Orchard and Ironwood.
    TooManyDeclaredAccounts {
        /// Distinct accounts declared.
        got: usize,
        /// Maximum distinct accounts.
        max: usize,
    },
    /// No usable destination-account declaration was selected, and the
    /// spending account's external OVK does not open the output.
    DeclaredOutputUnreadable {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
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
    /// `check_output_displayable` (`ledger_zcash_crypto/src/transparent_script.rs`)
    /// answers `CheckDispOutput::None` for `amount == 0` before it
    /// looks at the script, and `finish_transparent_output` turns that into
    /// `"Unsupported transparent output script cannot be safely reviewed"` —
    /// `IncorrectData`, mid-stream, after the inputs have gone out. The rule
    /// is the same class as the script-shape rule above, and is mirrored here
    /// for the same reason.
    ZeroValuedTransparentOutput {
        /// Index of the output.
        index: usize,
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
    /// A derivation does not satisfy its section's path rule from firmware 3.10.0.
    NonCompliantPath {
        /// Which section.
        section: Section,
        /// Index of the record.
        index: usize,
        /// The rule the path failed.
        reason: &'static str,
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
    /// The header's consensus branch ID is unknown to the protocol crate.
    UnknownBranchId {
        /// The unrecognized value in the wire header.
        got: u32,
    },
    /// The transaction version is not valid in the header's consensus branch.
    BranchIdVersionMismatch {
        /// The consensus branch in the wire header.
        branch: BranchId,
        /// The transaction version in the wire header.
        tx_version: u32,
    },
    /// A shielded action's valid ZIP 32 path differs from the first valid
    /// shielded path in the transaction.
    ShieldedPathMismatch {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// A shielded trailer's value balance differs from its action totals.
    ShieldedValueSumMismatch {
        /// Which pool.
        section: Section,
    },
    /// A negative Orchard value balance moves value into a pool closed to
    /// deposits by ZIP 258. This applies to both V5 and V6; Ironwood is open.
    OrchardPoolClosedToDeposits {
        /// The transaction's consensus branch.
        branch: BranchId,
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
    /// An Orchard action carries a `notePlaintextVersion` byte, an Ironwood
    /// action carries one that is not `0x03`, or tagged Ironwood metadata
    /// omits the explicit version byte required before its extensions.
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
    /// An output extension or combination is absent from the app's protocol.
    OutputExtensionUnsupported {
        /// Which output bundle.
        section: Section,
        /// Index of the output or action.
        index: usize,
        /// The wire tag of the extension.
        tag: u8,
        /// The version reported by the device.
        version: (u8, u8, u8),
    },
    /// The selected device bounds do not permit an output extension.
    OutputExtensionUnsupportedByBounds {
        /// Which output bundle.
        section: Section,
        /// Index of the output or action.
        index: usize,
        /// The wire tag of the extension.
        tag: u8,
    },
    /// More shielded outputs would reach the device's review screen than the
    /// `MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER` budget allows.
    ///
    /// `claim_displayed_shielded_output` (`src/parser/pczt.rs` @ `22dc385`)
    /// refuses the one past the budget with `NotEnoughMemorySpace`
    /// (`0x6A84`) — mid-stream, at whichever action packet happens to cross
    /// it, taking the transaction context with it. An app before v3.9.3 has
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
        /// zero-valued output the account's OVK opens takes a slot on the
        /// device and none here. See
        /// [`crate::plan::Plan::displayed_shielded_outputs`].
        exact: bool,
    },
    /// The displayed outputs' memos would exhaust the memo retention budget,
    /// [`MAX_RETAINED_MEMO_BYTES`], which a v3.9.3 app refuses mid-stream
    /// with `NotEnoughMemorySpace` (`0x6A84`) at the offending action and an
    /// older app does not bound at all.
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
    /// app does not. The app
    /// refuses it at the header APDU (`BranchId::try_from` in `parse_global`,
    /// `src/parser/pczt/common.rs`), so nothing would be signed; this pulls
    /// the refusal before the first APDU. See [`DeviceBounds::branch_support`].
    BranchIdUnsupportedByDevice {
        /// The value in the PCZT.
        got: u32,
    },
    /// The transaction carries more change outputs than a single-change
    /// profile allows, counted together across the transparent and both
    /// shielded pools. See [`DeviceBounds::change_outputs`].
    ///
    /// The transparent half needs no key: an output is change to the device
    /// exactly when it carries a `bip32_derivation`, which is in the plan
    /// (`change_pk_hash` is cleared as every output's script starts, in
    /// `parse_transparent_output_script_start`, so no output is
    /// classified from another's derivation). The
    /// shielded half is counted only for a plan built with the account's
    /// viewing keys — without them the host cannot tell a shielded change
    /// output from a payment — so `shielded` is `None` for a plan built
    /// without them, and `got` then counts transparent change alone. A refusal
    /// raised without keys is one the device would make too; the keys only
    /// let it be raised for shielded change as well. See
    /// [`crate::plan::Plan::shielded_change_outputs`].
    TooManyChangeOutputs {
        /// Change outputs found, across every pool that could be counted.
        got: usize,
        /// The connected app's limit.
        max: usize,
        /// How many of those are shielded, or `None` when the plan was built
        /// without viewing keys and shielded change could not be counted.
        shielded: Option<usize>,
    },
    /// The transaction marks more than one transparent output as change on
    /// an app that supports split shielded change.
    TooManyTransparentChangeOutputs {
        /// Transparent outputs carrying a change derivation.
        got: usize,
        /// The connected app's limit.
        max: usize,
    },
    /// The transaction has both a marked transparent change output and a
    /// shielded output that the account's viewing keys recognise as change.
    ///
    /// Transparent change sets `is_change_found` before the shielded bundles
    /// are parsed. Neither `push_deciphered_orchard_output` nor
    /// `push_deciphered_ironwood_output` accepts shielded change when that
    /// flag is set.
    MixedTransparentAndShieldedChange,
    /// The transaction exceeds the retained shielded output budget, shared
    /// by displayed outputs and change in both shielded pools.
    ///
    /// This is the nominal slot limit in `claim_retained_shielded_output`;
    /// the app can still run out of heap space below that limit.
    TooManyRetainedShieldedOutputs {
        /// Shielded outputs that would claim a retention slot.
        got: usize,
        /// The connected app's retained shielded output limit.
        max: usize,
    },
    /// Every output is change, so `review_outputs` reveals it. The shielded
    /// change alone does not fit the displayed shielded output budget.
    TooManyRevealedChangeOutputs {
        /// Shielded change outputs that would be revealed.
        got: usize,
        /// The connected app's displayed shielded output limit.
        max: usize,
    },
    /// A transparent output with no `bip32_derivation` pays the same P2PKH
    /// hash as one that carries one: the wallet's own change address, paid
    /// twice, with only one of the two marked.
    ///
    /// The device classifies an output as change from that output's own
    /// derivation alone (`change_pk_hash` is cleared as every output's script
    /// starts, in `parse_transparent_output_script_start`), so
    /// the unmarked one is displayed as a payment to a third
    /// party — at the wallet's own change address. Marking both is not an
    /// option either: the device refuses the second change output it meets
    /// ([`LimitViolation::TooManyChangeOutputs`] or
    /// [`LimitViolation::TooManyTransparentChangeOutputs`]). The host cannot tell such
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
    /// The device would have no output to put on the review, including change.
    ///
    /// `review_outputs` refuses an empty review at `P2_PCZT_FINISHED`.
    ///
    /// Firmware that skips undeclared zero-valued shielded notes has an empty
    /// review if every shielded output is zero and there are no transparent
    /// outputs, even without viewing keys. On legacy firmware, the host
    /// needs the keys to distinguish a reviewable zero-valued note from padding.
    NoReviewableOutputs,
    /// A zero-valued shielded payment would be skipped by the device,
    /// including any memo. The host identified it by outgoing recovery, an
    /// authenticated nonempty memo, a sibling external incoming key, or a
    /// validated `user_address`.
    ZeroValuedOutputNotReviewed {
        /// Which pool.
        section: Section,
        /// Index of the action.
        index: usize,
    },
    /// The compact incoming trial matched, but neither full incoming
    /// decryption nor outgoing recovery succeeded on an app that requires
    /// full authentication.
    ShieldedOutputAuthenticationRequired {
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
            LimitViolation::NonCompliantPath {
                section,
                index,
                reason,
            } => {
                write!(
                    f,
                    "{section} {index} carries a noncompliant derivation path: {reason}"
                )
            }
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
            LimitViolation::UnknownBranchId { got } => {
                write!(
                    f,
                    "the wire header names unknown consensus branch id {got:#010x}"
                )
            }
            LimitViolation::BranchIdVersionMismatch { branch, tx_version } => write!(
                f,
                "V{tx_version} is not valid in consensus branch {:#010x}",
                u32::from(*branch)
            ),
            LimitViolation::ShieldedPathMismatch { section, index } => write!(
                f,
                "{section} {index}'s ZIP 32 path differs from the transaction's shielded path"
            ),
            LimitViolation::ShieldedValueSumMismatch { section } => write!(
                f,
                "the {section} trailer's value balance does not match its spends less its outputs"
            ),
            LimitViolation::OrchardPoolClosedToDeposits { branch } => write!(
                f,
                "the Orchard value balance is negative, but consensus branch {:#010x} closes \
                 the Orchard pool to deposits",
                u32::from(*branch)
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
            LimitViolation::OutputExtensionUnsupported {
                section,
                index,
                tag,
                version: (major, minor, patch),
            } => write!(
                f,
                "{section} {index} uses output extension {tag:#04x}, unsupported in this \
                 metadata block on app v{major}.{minor}.{patch}"
            ),
            LimitViolation::OutputExtensionUnsupportedByBounds {
                section,
                index,
                tag,
            } => write!(
                f,
                "{section} {index} uses output extension {tag:#04x}, which the selected \
                 device bounds do not permit in this metadata block"
            ),
            LimitViolation::TooManyDeclaredAccounts { got, max } => write!(
                f,
                "{got} distinct destination accounts are declared, but the app checks at most {max}"
            ),
            LimitViolation::DeclaredOutputUnreadable { section, index } => write!(
                f,
                "{section} {index} needs a usable destination-account declaration or sender recovery"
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
                 the device refuses it mid-stream. Send fewer or shorter memos in one transaction"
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
                write!(f, "this transaction has {got} change output(s) (")?;
                match shielded {
                    Some(shielded) => write!(f, "{shielded} shielded")?,
                    None => write!(
                        f,
                        "all transparent; shielded change was not counted, since no viewing \
                         keys were supplied"
                    )?,
                }
                write!(
                    f,
                     "), and the Ledger standard stream allows at most {max} across all pools. Build the \
                     transaction with at most {max} change output(s)."
                )
            }
            LimitViolation::TooManyTransparentChangeOutputs { got, max } => write!(
                f,
                "the transaction has {got} transparent change outputs; the connected app \
                 accepts at most {max}"
            ),
            LimitViolation::MixedTransparentAndShieldedChange => write!(
                f,
                "the connected app cannot sign a transaction with both transparent and \
                 shielded change"
            ),
            LimitViolation::TooManyRetainedShieldedOutputs { got, max } => write!(
                f,
                "the transaction would retain {got} shielded outputs, including change, \
                 but the connected app accepts at most {max} across both shielded pools"
            ),
            LimitViolation::TooManyRevealedChangeOutputs { got, max } => write!(
                f,
                "this all-change transaction would reveal {got} shielded change outputs, \
                 but the connected app displays at most {max} across both shielded pools"
            ),
            LimitViolation::NegativeFee => write!(
                f,
                "the transaction's transparent inputs plus its shielded value balances are less \
                 than its transparent outputs, so its fee is negative, which the device refuses \
                 at the review"
            ),
            LimitViolation::ZeroValuedOutputNotReviewed { section, index } => write!(
                f,
                "{section} {index} is a zero-valued payment that the app would skip"
            ),
            LimitViolation::ShieldedOutputAuthenticationRequired { section, index } => write!(
                f,
                "{section} {index} does not open under the app's authenticated output review"
            ),
            LimitViolation::NoReviewableOutputs => write!(
                f,
                "the transaction has no output the device could review: no transparent output, \
                 and every shielded output is padding the account's keys do not open, so its whole \
                 value would go to the fee; the device refuses it after the whole transaction has \
                 been streamed"
            ),
            LimitViolation::IronwoodUnsupported { version, required } => write!(
                f,
                "the connected app is v{}.{}.{}, and the Ironwood pool first appears in \
                 v{}.{}.{}",
                version.0, version.1, version.2, required.0, required.1, required.2,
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

/// Mirrors the section-specific rules from firmware 3.10.0 in
/// `check_bip44_compliance` as called by
/// `finish_transparent_input_bip32_derivation` (`TransparentSigning`),
/// `finish_transparent_output_bip32_derivation` (`Full` change), and
/// `finish_orchard_zip32_derivation` / `finish_ironwood_zip32_derivation`
/// (`Zip32Only`).
pub(crate) fn path_compliance_error(
    section: Section,
    path: &[u32],
    coin_type: u32,
) -> Option<&'static str> {
    let purpose = match (section, path) {
        (Section::TransparentInput | Section::TransparentOutput, [_, _, _, _, _]) => BIP44_PURPOSE,
        (Section::Orchard | Section::Ironwood, [_, _, _]) => ZIP32_PURPOSE,
        (Section::TransparentInput | Section::TransparentOutput, _) => {
            return Some("a transparent path must have five BIP 44 components");
        }
        (Section::Orchard | Section::Ironwood, _) => {
            return Some("a shielded path must have three ZIP 32 components");
        }
    };
    if path[0] != purpose | HARDENED {
        return Some("the purpose must be hardened and match the path's section");
    }
    if path[1] != coin_type | HARDENED {
        return Some("the coin type must be hardened and match the transaction network");
    }
    if path[2] & HARDENED == 0 {
        return Some("the account component must be hardened");
    }

    // The firmware even leaves scope and index unconstrained by its
    // TransparentSigning check. The session separately binds the key they name.
    if section == Section::TransparentOutput {
        if path[2] & !HARDENED > MAX_BIP44_ACCOUNT {
            return Some("the change account index exceeds the device bound");
        }
        if path[3] != TRANSPARENT_INTERNAL_SCOPE {
            return Some("a change path must use the internal scope");
        }
        if path[4] > MAX_BIP44_ADDRESS_INDEX {
            return Some("the change address index exceeds the device bound");
        }
    }
    None
}

fn check_path(
    section: Section,
    index: usize,
    path: &[u32],
    coin_type: u32,
    out: &mut Vec<LimitViolation>,
) {
    if path.len() > MAX_PATH_COMPONENTS {
        out.push(LimitViolation::PathTooLong {
            section,
            index,
            got: path.len(),
        });
    } else if let Some(reason) = path_compliance_error(section, path, coin_type) {
        out.push(LimitViolation::NonCompliantPath {
            section,
            index,
            reason,
        });
    }
}

fn check_transparent_input(
    index: usize,
    input: &TransparentInputRecord,
    coin_type: u32,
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
    check_path(
        Section::TransparentInput,
        index,
        input.derivation.path.components(),
        coin_type,
        out,
    );
}

fn check_transparent_output(
    index: usize,
    output: &TransparentOutputRecord,
    coin_type: u32,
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
    if let Some(d) = &output.derivation {
        check_path(
            Section::TransparentOutput,
            index,
            d.path.components(),
            coin_type,
            out,
        );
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
    pool: ShieldedPool,
    actions: &[ShieldedActionRecord],
    trailer: Option<&BundleTrailerRecord>,
    bounds: &DeviceBounds,
    coin_type: u32,
    missing_zip32: &[(Section, usize)],
    out: &mut Vec<LimitViolation>,
) -> i128 {
    let (section, max) = match pool {
        ShieldedPool::Orchard => (Section::Orchard, bounds.orchard_actions),
        ShieldedPool::Ironwood => (Section::Ironwood, bounds.ironwood_actions),
    };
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

    let mut value_sum = 0i128;
    for (index, a) in actions.iter().enumerate() {
        value_sum += i128::from(a.spend_value) - i128::from(a.value);
        if !missing_zip32.contains(&(section, index)) {
            check_path(
                section,
                index,
                a.zip32_derivation.path.components(),
                coin_type,
                out,
            );
        }

        let note_version_ok = match (pool, a.note_plaintext_version) {
            // `parse_orchard_output_metadata` reads extensions immediately
            // after the fixed fields, with no version byte.
            (ShieldedPool::Orchard, v) => v.is_none(),
            // `parse_ironwood_output_metadata` requires 0x03 before extensions.
            (ShieldedPool::Ironwood, None) => a.extension().is_none(),
            (ShieldedPool::Ironwood, Some(v)) => v == NOTE_VERSION_IRONWOOD,
        };
        if !note_version_ok {
            out.push(LimitViolation::BadNotePlaintextVersion {
                section,
                index,
                got: a.note_plaintext_version,
            });
        }
        if a.value == 0
            && a.extension().is_some_and(|extension| {
                !matches!(
                    (bounds.shielded_output_policy(), extension),
                    (
                        ShieldedOutputPolicy::Legacy,
                        OutputExtension::UserAddress(_)
                    )
                )
            })
        {
            out.push(LimitViolation::ZeroValuedOutputNotReviewed { section, index });
        }
    }
    match trailer.filter(|_| !actions.is_empty()) {
        Some(trailer) => {
            if i128::from(trailer.value_sum) != value_sum {
                out.push(LimitViolation::ShieldedValueSumMismatch { section });
            }
            value_sum
        }
        None => 0,
    }
}

/// Apply the branch/version check added to `parse_global` in firmware 3.10.0.
pub(crate) fn valid_in_branch(format: TxFormat, branch: BranchId) -> bool {
    let version = match format {
        TxFormat::V5 => TxVersion::V5,
        TxFormat::V6 => TxVersion::V6,
    };
    version.valid_in_branch(branch)
}

/// ZIP 258 branch table from `orchard_pool_closed_to_deposits` in `orchard.rs`,
/// enforced by firmware 3.10.0 and later.
fn orchard_pool_closed_to_deposits(branch: BranchId) -> bool {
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

/// Checks wire-record counts, header fields, derivations and balances before
/// the first APDU. Every shielded action must carry the same valid ZIP 32
/// path. Invalid paths report their own violation and do not take part in
/// the matching check.
///
/// `bounds` is the record-count set the connected app enforces; see
/// [`DeviceBounds`] for the limits and consensus branches each profile covers.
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
/// bounds, record shapes and derivations, header version and branch
/// compatibility, trailer presence and balance consistency, a negative fee,
/// and Orchard deposits under branches that close that pool.
/// An extension the bounds do not permit
/// yields [`LimitViolation::OutputExtensionUnsupportedByBounds`].
pub fn validate_records(
    plan: &StreamPlan,
    bounds: &DeviceBounds,
) -> Result<(), Vec<LimitViolation>> {
    validate_record_shapes(plan, bounds, None)
}

/// Like `validate_records`, except for known placeholders that shaping will fill.
pub(crate) fn validate_pczt_records(
    plan: &StreamPlan,
    bounds: &DeviceBounds,
    missing_zip32: &[(Section, usize)],
) -> Result<(), Vec<LimitViolation>> {
    validate_record_shapes(plan, bounds, Some(missing_zip32))
}

fn validate_record_shapes(
    plan: &StreamPlan,
    bounds: &DeviceBounds,
    missing_zip32: Option<&[(Section, usize)]>,
) -> Result<(), Vec<LimitViolation>> {
    let mut out = Vec::new();
    let h = &plan.header;

    let branch = match BranchId::try_from(h.consensus_branch_id) {
        Ok(branch) => {
            if bounds.branch_support(branch) == BranchSupport::RefusedAtHeader {
                out.push(LimitViolation::BranchIdUnsupportedByDevice {
                    got: h.consensus_branch_id,
                });
            }
            Some(branch)
        }
        Err(_) => {
            out.push(LimitViolation::UnknownBranchId {
                got: h.consensus_branch_id,
            });
            None
        }
    };

    // Version coherence, mirroring `parse_global`.
    let is_v5 = h.tx_version == V5_TX_VERSION && h.version_group_id == V5_VERSION_GROUP_ID;
    let is_v6 = h.tx_version == V6_TX_VERSION && h.version_group_id == V6_VERSION_GROUP_ID;
    if !is_v5 && !is_v6 {
        out.push(LimitViolation::UnsupportedTxVersion {
            tx_version: h.tx_version,
            version_group_id: h.version_group_id,
        });
    } else {
        let format = if is_v5 { TxFormat::V5 } else { TxFormat::V6 };
        if let Some(branch) = branch {
            if !valid_in_branch(format, branch) {
                out.push(LimitViolation::BranchIdVersionMismatch {
                    branch,
                    tx_version: h.tx_version,
                });
            }
        }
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

    if h.coin_type != COIN_TYPE_MAINNET && h.coin_type != COIN_TYPE_TESTNET {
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
        check_transparent_input(i, input, h.coin_type, &mut out);
    }

    if plan.transparent_outputs.len() > bounds.transparent_outputs {
        out.push(LimitViolation::TooManyRecords {
            section: Section::TransparentOutput,
            got: plan.transparent_outputs.len(),
            max: bounds.transparent_outputs,
        });
    }
    for (i, output) in plan.transparent_outputs.iter().enumerate() {
        check_transparent_output(i, output, h.coin_type, &mut out);
    }

    let orchard_balance = check_shielded_bundle(
        ShieldedPool::Orchard,
        &plan.orchard_actions,
        plan.orchard_trailer.as_ref(),
        bounds,
        h.coin_type,
        missing_zip32.unwrap_or_default(),
        &mut out,
    );

    let ironwood_balance = if let Some(ironwood) = &plan.ironwood_actions {
        check_shielded_bundle(
            ShieldedPool::Ironwood,
            ironwood,
            plan.ironwood_trailer.as_ref(),
            bounds,
            h.coin_type,
            missing_zip32.unwrap_or_default(),
            &mut out,
        )
    } else {
        if plan.ironwood_trailer.is_some() {
            out.push(LimitViolation::TrailerMismatch {
                section: Section::Ironwood,
                actions: 0,
                has_trailer: true,
            });
        }
        0
    };

    // Sessions bind every stamped path to the requested account themselves.
    // Raw wire plans have no separate spending-account binding.
    if missing_zip32.is_none() {
        let mut first_path = None;
        for (section, actions) in [
            (Section::Orchard, plan.orchard_actions()),
            (
                Section::Ironwood,
                plan.ironwood_actions().unwrap_or_default(),
            ),
        ] {
            for (index, action) in actions.iter().enumerate() {
                let path = action.zip32_derivation.path.components();
                if path_compliance_error(section, path, h.coin_type).is_none()
                    && *first_path.get_or_insert(path) != path
                {
                    out.push(LimitViolation::ShieldedPathMismatch { section, index });
                }
            }
        }
    }

    let declared_accounts = plan
        .orchard_actions()
        .iter()
        .chain(plan.ironwood_actions().unwrap_or_default())
        .filter_map(|action| action.extension()?.destination_account())
        .collect::<BTreeSet<_>>()
        .len();
    let max = bounds.declared_accounts();
    if max != 0 && declared_accounts > max {
        out.push(LimitViolation::TooManyDeclaredAccounts {
            got: declared_accounts,
            max,
        });
    }

    // `review_outputs` on the device computes the fee from the four totals it
    // read and refuses a negative one at the review, after the whole
    // transaction has been streamed; every term is in the plan, so the same
    // sum runs here first, using action totals checked against the trailers.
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
    if let Some(branch) = branch {
        if orchard_balance < 0 && orchard_pool_closed_to_deposits(branch) {
            out.push(LimitViolation::OrchardPoolClosedToDeposits { branch });
        }
    }
    if transparent_in + orchard_balance + ironwood_balance - transparent_out < 0 {
        out.push(LimitViolation::NegativeFee);
    }

    out.extend(
        unsupported_output_extensions(plan, bounds.output_extension_support()).map(
            |(section, index, tag)| LimitViolation::OutputExtensionUnsupportedByBounds {
                section,
                index,
                tag,
            },
        ),
    );

    if out.is_empty() {
        Ok(())
    } else {
        Err(out)
    }
}

/// Checks a plan against what the connected app version supports.
///
/// # Errors
///
/// `Err` with [`LimitViolation::PcztUnsupported`] when the app predates the
/// PCZT protocol, and [`LimitViolation::IronwoodUnsupported`] for a V6 plan on
/// an app without the Ironwood pool. An extension the app does not support
/// yields [`LimitViolation::OutputExtensionUnsupported`].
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
    let support = DeviceBounds::historical_profile(caps.version).output_extension_support();
    out.extend(
        unsupported_output_extensions(plan, support).map(|(section, index, tag)| {
            LimitViolation::OutputExtensionUnsupported {
                section,
                index,
                tag,
                version: caps.version,
            }
        }),
    );
    if out.is_empty() {
        Ok(())
    } else {
        Err(out)
    }
}

fn unsupported_output_extensions(
    plan: &StreamPlan,
    support: OutputExtensionSupport,
) -> impl Iterator<Item = (Section, usize, u8)> + '_ {
    let transparent =
        plan.transparent_outputs()
            .iter()
            .enumerate()
            .filter_map(|(index, output)| {
                output
                    .extension()
                    .map(|extension| (Section::TransparentOutput, index, extension, false))
            });
    let shielded = [
        (Section::Orchard, plan.orchard_actions()),
        (
            Section::Ironwood,
            plan.ironwood_actions().unwrap_or_default(),
        ),
    ]
    .into_iter()
    .flat_map(|(section, actions)| {
        actions
            .iter()
            .enumerate()
            .filter_map(move |(index, action)| {
                action
                    .extension()
                    .map(|extension| (section, index, extension, action.has_combined_extensions()))
            })
    });
    transparent
        .chain(shielded)
        .filter_map(move |(section, index, extension, combined)| {
            if !support.supports(extension) {
                Some((section, index, extension.tag()))
            } else if combined && !support.supports_combined() {
                Some((section, index, OUTPUT_EXTENSION_USER_ADDRESS))
            } else {
                None
            }
        })
}

#[cfg(test)]
mod tests;
