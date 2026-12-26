//! The account's shielded viewing keys, as the device derives them.
//!
//! # Why the host wants them
//!
//! The device classifies every shielded output by trial decryption
//! (`try_decipher_current_orchard_output`, `src/parser/pczt/orchard.rs` @
//! `22dc385`, and its Ironwood twin): an output that opens under the account's
//! **internal IVK** is change and is kept off the review screen; one that then
//! opens under the account's **external OVK** is displayed and claims a slot of
//! the `MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER` budget.
//!
//! Without the key the host can only count nonzero outputs, which over-counts
//! change — a wallet that splits change across several notes produces a bundle
//! a value-only count refuses even though the device would display a single
//! output — and under-counts a zero-valued output the account's OVK opens,
//! which the device displays. With the key the host reaches the device's own
//! answer. See [`crate::plan::Plan::displayed_shielded_outputs`].
//!
//! Undeclared non-change outputs need `OvkPolicy::Sender` so the device can
//! review them under the external OVK. Apps from v3.10.0 can also review a
//! nonzero output declared for a sibling account of the same seed, using that
//! account's incoming keys. With viewing keys, the host checks both paths
//! before the first APDU.
//!
//! # One key, both pools
//!
//! Ironwood has no viewing keys of its own. The device derives the same
//! [`FullViewingKey`] for both pools — `parse_orchard_action_metadata` and
//! `parse_ironwood_action_metadata` both call `derive_orchard_fvk_from_sk` on
//! the account's Orchard spending key and hand the result to
//! `OrchardDecipherKeys::from_fvk` — and the two decryption paths differ only in
//! the note-plaintext version constant they demand (`NOTE_VERSION_ORCHARD` vs
//! `NOTE_VERSION_IRONWOOD`). Hence a single Orchard FVK here, applied to both
//! bundles by [`crate::plan`]. The export path matches: the UFVK the device
//! returns over `GET_VK` carries Orchard and P2PKH items and no Ironwood item.
//!
//! This is a *viewing* key: it identifies and decrypts the account's own notes
//! and authorizes nothing.

use alloc::{collections::BTreeSet, vec::Vec};

use orchard::{
    bundle::BundleVersion,
    keys::{FullViewingKey, PreparedIncomingViewingKey, Scope},
    pczt::UnsupportedBundleVersion,
};
use subtle::ConstantTimeEq;
use zcash_keys::keys::transparent::{AccountPubKey, NonHardenedChildIndex, TransparentKeyScope};
use zip32::AccountId;

use crate::apdu::encode::COMPRESSED_PUBKEY_SIZE;
pub use crate::apdu::encode::MAX_DECLARED_ACCOUNT_INDEX;

/// Size of a shielded note's memo field, in bytes (ZIP 302).
pub const MEMO_SIZE: usize = 512;

/// The account's transparent full viewing key: the BIP 44 account-level public
/// key (`m/44'/coin'/account'`) the account's UFVK carries as its P2PKH item.
///
/// # Why the host wants it
///
/// A transparent `bip32_derivation` is a path *and* a pubkey, and the device
/// uses only the path: it signs an input with the key it derives there
/// (`append_signature`, `src/handlers/sign_tx.rs` @ `22dc385`) and reads the
/// supplied pubkey for a log line and nothing else. The host's return path
/// verifies the device's signature against the supplied pubkey. A derivation
/// whose path derives a different key than its pubkey is therefore signed by
/// the device, reviewed and approved by the user, and refused by the `pczt`
/// Signer afterwards. Re-deriving each path's pubkey from this key beforehand
/// closes that gap, and it needs no secret: it is the derivation
/// [`crate::shape::ChangeInfo::derive`] already runs for the change output,
/// applied to every transparent input and output the plan carries. See
/// [`crate::session::SessionParams::transparent_account_key`].
///
/// This is a *viewing* key: it derives the account's transparent addresses and
/// authorizes nothing. `Debug` shows none of it, since it links every
/// transparent address the account has ever used.
#[derive(Clone)]
pub struct TransparentAccountKey {
    key: AccountPubKey,
}

impl core::fmt::Debug for TransparentAccountKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TransparentAccountKey([redacted])")
    }
}

impl PartialEq for TransparentAccountKey {
    fn eq(&self, other: &Self) -> bool {
        self.key.serialize() == other.key.serialize()
    }
}

impl Eq for TransparentAccountKey {}

impl TransparentAccountKey {
    /// Wraps the account-level key.
    pub fn from_account_pubkey(key: AccountPubKey) -> Self {
        Self { key }
    }

    /// The account-level key, for a caller that needs it directly — to build
    /// a [`crate::shape::ChangeInfo`], for instance.
    pub fn account_pubkey(&self) -> &AccountPubKey {
        &self.key
    }

    /// The compressed pubkey at `<account>/scope/index` under this key, or
    /// `None` when `scope` carries the hardening bit — a value BIP 44 does not
    /// use at that depth and the derivation does not accept.
    ///
    /// The derivation is `zcash_transparent`'s own
    /// (`AccountPubKey::derive_address_pubkey`), never a hand-rolled one.
    pub fn address_pubkey(
        &self,
        scope: u32,
        index: NonHardenedChildIndex,
    ) -> Option<[u8; COMPRESSED_PUBKEY_SIZE]> {
        let scope = TransparentKeyScope::custom(scope)?;
        self.key
            .derive_address_pubkey(scope, index)
            .ok()
            .map(|pubkey| pubkey.serialize())
    }
}

/// The account's shielded viewing keys, in the form the display count needs.
///
/// Built by the caller from the Orchard item of the account's UFVK
/// (`zcash_keys::keys::UnifiedFullViewingKey::decode(…).orchard()`).
///
/// This wrapper's `Debug` shows nothing of the key: it identifies and decrypts
/// every note the account has ever received. The `orchard::keys::FullViewingKey`
/// it wraps is not so careful — its own `Debug` prints `ak`, `nk` and `rivk` —
/// so a caller that holds the key it passed in must not log it.
#[derive(Clone)]
pub struct AccountViewingKeys {
    fvk: FullViewingKey,
    /// The internal incoming viewing key, precomputed for trial decryption.
    ///
    /// Derived from `fvk` at construction rather than per action: the
    /// precomputation is the expensive half of a trial, and a plan runs one
    /// trial per action of both shielded bundles.
    internal_ivk: PreparedIncomingViewingKey,
    other_accounts: Vec<OtherAccount>,
}

/// Another ZIP 32 account of the device's seed, by its Orchard full viewing
/// key. The same key covers Ironwood.
///
/// `Debug` does not expose the viewing key.
#[derive(Clone)]
pub struct OtherAccount {
    account: AccountId,
    fvk: FullViewingKey,
    ivks: [(Scope, PreparedIncomingViewingKey); DECLARED_ACCOUNT_SCOPES.len()],
}

/// Incoming scopes in the order `recognize_own_account_output` tries them.
const DECLARED_ACCOUNT_SCOPES: [Scope; 2] = [Scope::Internal, Scope::External];

impl core::fmt::Debug for OtherAccount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtherAccount")
            .field("account", &self.account)
            .field("keys", &"[redacted]")
            .finish()
    }
}

impl PartialEq for OtherAccount {
    fn eq(&self, other: &Self) -> bool {
        self.account == other.account && self.fvk == other.fvk
    }
}

impl Eq for OtherAccount {}

/// A supplied account cannot be used in a destination declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OtherAccountError {
    /// The index exceeds [`MAX_DECLARED_ACCOUNT_INDEX`].
    IndexAboveMaximum {
        /// The refused account.
        account: AccountId,
    },
    /// The index and key do not identify a unique destination account.
    ConflictingMapping {
        /// The account whose mapping conflicts with an earlier entry.
        account: AccountId,
    },
}

impl core::fmt::Display for OtherAccountError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IndexAboveMaximum { account } => write!(
                f,
                "destination account {} exceeds the maximum index {MAX_DECLARED_ACCOUNT_INDEX}",
                u32::from(*account)
            ),
            Self::ConflictingMapping { account } => write!(
                f,
                "destination account {} has a conflicting index or viewing key",
                u32::from(*account)
            ),
        }
    }
}

impl core::error::Error for OtherAccountError {}

impl OtherAccount {
    /// Associates an unhardened ZIP 32 account index with its Orchard full
    /// viewing key.
    ///
    /// # Errors
    ///
    /// Returns [`OtherAccountError::IndexAboveMaximum`] if `account` exceeds
    /// [`MAX_DECLARED_ACCOUNT_INDEX`].
    pub fn new(account: AccountId, fvk: FullViewingKey) -> Result<Self, OtherAccountError> {
        if u32::from(account) > MAX_DECLARED_ACCOUNT_INDEX {
            return Err(OtherAccountError::IndexAboveMaximum { account });
        }
        let ivks = DECLARED_ACCOUNT_SCOPES
            .map(|scope| (scope, PreparedIncomingViewingKey::new(&fvk.to_ivk(scope))));
        Ok(Self { account, fvk, ivks })
    }

    /// The ZIP 32 account index.
    pub fn account(&self) -> AccountId {
        self.account
    }

    fn open_output(
        &self,
        action: &orchard::pczt::Action,
        bundle_version: BundleVersion,
    ) -> Result<Option<(Scope, [u8; MEMO_SIZE])>, UnsupportedBundleVersion> {
        for (scope, ivk) in &self.ivks {
            if let Some((note, recipient, memo)) =
                action.decrypt_output_with_ivk(ivk, bundle_version)?
            {
                return Ok(matches_declaration(action, &note, &recipient).then_some((*scope, memo)));
            }
        }
        Ok(None)
    }
}

impl core::fmt::Debug for AccountViewingKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AccountViewingKeys([redacted])")
    }
}

impl PartialEq for AccountViewingKeys {
    fn eq(&self, other: &Self) -> bool {
        self.fvk == other.fvk && self.other_accounts == other.other_accounts
    }
}

impl Eq for AccountViewingKeys {}

impl AccountViewingKeys {
    /// Wraps the account's Orchard full viewing key.
    ///
    /// The same key covers the Ironwood pool; see the module docs.
    pub fn from_orchard_fvk(fvk: FullViewingKey) -> Self {
        let internal_ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal));
        Self {
            fvk,
            internal_ivk,
            other_accounts: Vec::new(),
        }
    }

    /// Sets the accounts that a shielded destination declaration may name.
    /// Supply mappings paired with this device, with each Orchard viewing
    /// key bound to its ZIP 32 account index on that device. Exact duplicates
    /// are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`OtherAccountError::ConflictingMapping`] if an index maps to
    /// more than one key or a key maps to more than one index.
    pub fn with_other_accounts(
        mut self,
        mut other_accounts: Vec<OtherAccount>,
    ) -> Result<Self, OtherAccountError> {
        let mut seen = BTreeSet::new();
        other_accounts.retain(|other| seen.insert((other.account(), other.fvk.to_bytes())));
        let mut indices = BTreeSet::new();
        let mut keys = BTreeSet::new();
        if let Some(other) = other_accounts
            .iter()
            .find(|other| !indices.insert(other.account()) || !keys.insert(other.fvk.to_bytes()))
        {
            return Err(OtherAccountError::ConflictingMapping {
                account: other.account(),
            });
        }
        self.other_accounts = other_accounts;
        Ok(self)
    }

    /// Trial opens under each supplied sibling key until one authenticates the
    /// output. The full viewing key is kept only in the account wrapper.
    pub(crate) fn open_other_account_output(
        &self,
        action: &orchard::pczt::Action,
        bundle_version: BundleVersion,
    ) -> Result<Option<OpenedAccountOutput>, UnsupportedBundleVersion> {
        for other in &self.other_accounts {
            if let Some((scope, memo)) = other.open_output(action, bundle_version)? {
                return Ok(Some(OpenedAccountOutput {
                    account: other.account(),
                    scope,
                    memo,
                    source_key_alias: other.fvk == self.fvk,
                }));
            }
        }
        Ok(None)
    }

    /// The Orchard full viewing key, for a caller that needs it directly.
    pub(crate) fn orchard_fvk(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// Whether the device would keep an action's output off the review as
    /// **change**: its first decryption trial, run here with the same key on
    /// the same bytes.
    ///
    /// `try_decipher_current_orchard_output` (`src/parser/pczt/orchard.rs` @
    /// `22dc385`, and its Ironwood twin) opens the *compact* note ciphertext
    /// — the prefix of the full one — under the account's internal IVK, in the
    /// pool's note encryption domain, and then requires the recovered note's
    /// value and recipient to equal the ones the host streamed
    /// (`validate_deciphered_orchard_output`). Both halves are reproduced here:
    /// the trial is `orchard`'s own
    /// ([`Action::decrypt_compact_output_with_ivk`]); the comparison against
    /// the action's declared `recipient` and `value` is this crate's, because a
    /// successful compact decryption binds the note to the action's `cmx` and
    /// says nothing about those two separately-transmitted fields. An output
    /// addressed to one of the account's internal addresses whose ciphertext
    /// does not open under the internal IVK is therefore *not* change: the
    /// device goes on to its OVK trial and displays it, or refuses it, and so
    /// does the host ([`crate::plan::Plan::displayed_shielded_outputs`]).
    ///
    /// Only the **internal** scope is change. An output to one of the
    /// account's own *external* addresses — a deliberate send to self, or a
    /// note-management split a wallet addresses externally — does not open
    /// under the internal IVK, so the device shows it as a payment like any
    /// other, with its address and no mark that it is the account's own: the
    /// review's only classification is by pool (`TransferType::classify`,
    /// `src/tx.rs` @ `22dc385`). The user has to recognise the address. The
    /// one exception is a transaction with no non-change output at all, whose
    /// change outputs the device reveals instead (`review_outputs`,
    /// `src/parser/pczt/common.rs`).
    ///
    /// `bundle_version` is the version of the bundle `action` belongs to
    /// ([`Bundle::bundle_version`]): its value pool and protocol version
    /// together select the note encryption domain. A version that is not this
    /// bundle's, but has a domain, selects one the output was not encrypted
    /// under, and the trial then simply does not match — `Ok(false)`, not an
    /// error. A version that has *no* domain is the third outcome and a
    /// different one: no trial ran, so nothing was learned about the output,
    /// and answering `Ok(false)` would classify it as not-change on no
    /// evidence. Thread it from the bundle being walked; never rebuild one
    /// from a pool.
    ///
    /// The comparisons are constant-time: one side of each derives from the
    /// account key.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedBundleVersion`] when `orchard` defines no note
    /// encryption domain for `bundle_version`.
    ///
    /// [`Action::decrypt_compact_output_with_ivk`]: orchard::pczt::Action::decrypt_compact_output_with_ivk
    /// [`Bundle::bundle_version`]: orchard::pczt::Bundle::bundle_version
    pub fn opens_as_change(
        &self,
        action: &orchard::pczt::Action,
        bundle_version: BundleVersion,
    ) -> Result<bool, UnsupportedBundleVersion> {
        Ok(action
            .decrypt_compact_output_with_ivk(&self.internal_ivk, bundle_version)?
            .is_some_and(|(note, recipient)| matches_declaration(action, &note, &recipient)))
    }

    /// Recovers the authenticated memo of an internal note matching the wire declaration.
    pub(crate) fn decrypt_change_memo(
        &self,
        action: &orchard::pczt::Action,
        bundle_version: BundleVersion,
    ) -> Result<Option<[u8; MEMO_SIZE]>, UnsupportedBundleVersion> {
        Ok(action
            .decrypt_output_with_ivk(&self.internal_ivk, bundle_version)?
            .filter(|(note, recipient, _)| matches_declaration(action, note, recipient))
            .map(|(_, _, memo)| memo))
    }

    /// Recovers the memo of an outgoing note matching the wire declaration.
    pub(crate) fn recover_declared_output(
        &self,
        action: &orchard::pczt::Action,
        bundle_version: BundleVersion,
    ) -> Result<Option<[u8; MEMO_SIZE]>, UnsupportedBundleVersion> {
        Ok(self
            .recover_note(action, bundle_version)?
            .filter(|(note, recipient, _)| matches_declaration(action, note, recipient))
            .map(|(_, _, memo)| memo))
    }

    /// Opens an action's output under this account's **external** outgoing
    /// viewing key — the device's second decryption trial, the one that puts
    /// an output on the review screen — and returns its memo, or `Ok(None)`
    /// when the key does not open it.
    ///
    /// This is the sender-side recovery of [Zcash Protocol Specification
    /// §4.20.3][decryptovk] ([`Action::recover_output_with_ovk`]), run in the
    /// pool's note encryption domain against the one FVK the device derives
    /// for both pools. The recovered note is discarded; the memo is what the
    /// device's retention budget is counted over
    /// ([`crate::plan::MemoDisplay`]).
    ///
    /// `bundle_version` is the version of the bundle `action` belongs to
    /// ([`Bundle::bundle_version`]): its value pool and protocol version
    /// together select the note encryption domain — the Orchard domain for an
    /// Orchard bundle, the Ironwood domain for an Ironwood one. A version that
    /// is not this bundle's, but has a domain, selects one the output was not
    /// encrypted under, and the recovery then simply does not match —
    /// `Ok(None)`, not an error. A version that has *no* domain is the third
    /// outcome and a different one: no recovery ran, so nothing was learned
    /// about the output, and answering `Ok(None)` would report "this account
    /// did not create it" on no evidence. Thread it from the bundle being
    /// walked; never rebuild one from a pool.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedBundleVersion`] when `orchard` defines no note
    /// encryption domain for `bundle_version`.
    ///
    /// [decryptovk]: https://zips.z.cash/protocol/protocol.pdf#decryptovk
    /// [`Action::recover_output_with_ovk`]: orchard::pczt::Action::recover_output_with_ovk
    /// [`Bundle::bundle_version`]: orchard::pczt::Bundle::bundle_version
    pub fn recover_output(
        &self,
        action: &orchard::pczt::Action,
        bundle_version: BundleVersion,
    ) -> Result<Option<[u8; MEMO_SIZE]>, UnsupportedBundleVersion> {
        Ok(self
            .recover_note(action, bundle_version)?
            .map(|(_note, _recipient, memo)| memo))
    }

    fn recover_note(
        &self,
        action: &orchard::pczt::Action,
        bundle_version: BundleVersion,
    ) -> Result<Option<(orchard::Note, orchard::Address, [u8; MEMO_SIZE])>, UnsupportedBundleVersion>
    {
        action.recover_output_with_ovk(&self.fvk.to_ovk(Scope::External), bundle_version)
    }
}

/// Whether the decrypted note matches the fields streamed separately.
fn matches_declaration(
    action: &orchard::pczt::Action,
    note: &orchard::Note,
    recipient: &orchard::Address,
) -> bool {
    let output = action.output();
    let (Some(declared_recipient), Some(declared_value)) = (output.recipient(), output.value())
    else {
        return false;
    };
    let same_value = note.value().inner().ct_eq(&declared_value.inner());
    let same_recipient =
        recipient.to_raw_address_bytes()[..].ct_eq(&declared_recipient.to_raw_address_bytes()[..]);
    bool::from(same_value & same_recipient)
}

/// The authenticated opening of a note under a supplied sibling viewing key.
pub(crate) struct OpenedAccountOutput {
    pub(crate) account: AccountId,
    pub(crate) scope: Scope,
    pub(crate) memo: [u8; MEMO_SIZE],
    pub(crate) source_key_alias: bool,
}

#[cfg(test)]
mod tests;
