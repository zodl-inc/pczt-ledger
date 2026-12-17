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
//! which an app up to v3.11.0 displays. With the key the host reaches the device's own
//! answer. See [`crate::plan::Plan::displayed_shielded_outputs`].
//!
//! The same trials are why a Ledger account can only build shielded outputs
//! with `OvkPolicy::Sender`. The device has no other way to review a
//! non-change output than to open it under the external OVK, so a nonzero
//! output built with `OvkPolicy::Discard` (no recoverable `out_ciphertext`) or
//! under another key is refused, "PCZT orchard output could not be
//! decrypted": mid-stream by an app up to v3.11.0, and by an app from v3.11.1
//! at the review packet, which it answers `Deny`. With these keys the host
//! runs the device's two trials first and refuses such an output before the
//! first APDU ([`crate::plan::PlanError::UndecryptableOutput`]); without them
//! it cannot tell, and the device refuses it once it has been streamed.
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

use alloc::vec::Vec;

use orchard::{
    bundle::BundleVersion,
    keys::{FullViewingKey, PreparedIncomingViewingKey, Scope},
    pczt::UnsupportedBundleVersion,
};
use subtle::ConstantTimeEq;
use zcash_keys::keys::transparent::{AccountPubKey, NonHardenedChildIndex, TransparentKeyScope};

use crate::apdu::encode::{COMPRESSED_PUBKEY_SIZE, MAX_DECLARED_ACCOUNT_INDEX};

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
/// (`zcash_keys::keys::UnifiedFullViewingKey::decode(…).orchard()`); this crate
/// deliberately does not depend on `zcash_keys`, so the decode happens above
/// it.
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
    /// The seed's other accounts an output may pay, declared to the device by
    /// the destination-account extension.
    other_accounts: Vec<OtherAccount>,
}

/// Another ZIP 32 account of the seed being spent, which an output may pay.
///
/// An output that opens under its keys is declared to the device as paying
/// that account; the device derives the same keys, proves the output opens
/// under them, and shows it as the account rather than as an address.
///
/// `Debug` shows the account index only.
#[derive(Clone)]
pub struct OtherAccount {
    account: zip32::AccountId,
    fvk: FullViewingKey,
    /// The internal and external incoming viewing keys, each with its scope,
    /// in the order the device tries them ([`DECLARED_ACCOUNT_SCOPES`]).
    ivks: [(Scope, PreparedIncomingViewingKey); 2],
}

/// The scopes of a declared account's incoming viewing keys, in the order
/// the device tries them (`recognize_own_account_output`): internal, then
/// external.
const DECLARED_ACCOUNT_SCOPES: [Scope; 2] = [Scope::Internal, Scope::External];

/// What `Debug` shows in place of a value it must not reveal.
const REDACTED: &str = "[redacted]";

/// A note one of the seed's other accounts opens: which of the account's
/// incoming viewing keys opened it, and its memo. See [`OtherAccount::opens`].
///
/// `Debug` shows neither the scope nor the memo.
#[derive(Clone, PartialEq, Eq)]
pub struct OtherAccountNote {
    /// The scope of the incoming viewing key that opened the note.
    pub(crate) scope: Scope,
    /// The note's memo field.
    pub(crate) memo: [u8; MEMO_SIZE],
}

impl core::fmt::Debug for OtherAccountNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtherAccountNote")
            .field("scope", &REDACTED)
            .field("memo", &REDACTED)
            .finish()
    }
}

impl OtherAccountNote {
    /// The scope of the incoming viewing key that opened the note:
    /// [`Scope::External`] for an address the account gives out,
    /// [`Scope::Internal`] for one of its internal addresses, which no user
    /// enters.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// The note's memo field.
    pub fn memo(&self) -> &[u8; MEMO_SIZE] {
        &self.memo
    }
}

impl core::fmt::Debug for OtherAccount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtherAccount")
            .field("account", &u32::from(self.account))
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

/// Why an account cannot be declared to the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OtherAccountError {
    /// The index is above [`MAX_DECLARED_ACCOUNT_INDEX`], which the app refuses
    /// in a destination-account extension.
    IndexAboveMaximum {
        /// The refused account.
        account: zip32::AccountId,
    },
}

impl core::fmt::Display for OtherAccountError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OtherAccountError::IndexAboveMaximum { account } => write!(
                f,
                "account {} is above {MAX_DECLARED_ACCOUNT_INDEX}, the highest account the device \
                 accepts as an output's destination",
                u32::from(*account)
            ),
        }
    }
}

impl core::error::Error for OtherAccountError {}

impl OtherAccount {
    /// The account `account` of the seed, by its Orchard full viewing key.
    ///
    /// # Errors
    ///
    /// [`OtherAccountError::IndexAboveMaximum`] for an index above
    /// [`MAX_DECLARED_ACCOUNT_INDEX`].
    pub fn new(account: zip32::AccountId, fvk: FullViewingKey) -> Result<Self, OtherAccountError> {
        if u32::from(account) > MAX_DECLARED_ACCOUNT_INDEX {
            return Err(OtherAccountError::IndexAboveMaximum { account });
        }
        let ivks = DECLARED_ACCOUNT_SCOPES
            .map(|scope| (scope, PreparedIncomingViewingKey::new(&fvk.to_ivk(scope))));
        Ok(OtherAccount { account, fvk, ivks })
    }

    /// The ZIP 32 account index.
    pub fn account(&self) -> zip32::AccountId {
        self.account
    }

    /// Opens an action's output under this account's internal, then external,
    /// incoming viewing key, as the device does for a declared output, and
    /// returns the scope of the key that opened it with its memo; `Ok(None)`
    /// when neither opens it, or when the note opened is not the action's
    /// declared recipient and value, which the device then refuses
    /// (`validate_deciphered_orchard_output`).
    ///
    /// `bundle_version` is the version of the bundle `action` belongs to; see
    /// [`AccountViewingKeys::opens_as_change`].
    ///
    /// # Errors
    ///
    /// [`UnsupportedBundleVersion`] when `orchard` defines no note encryption
    /// domain for `bundle_version`.
    pub fn opens(
        &self,
        action: &orchard::pczt::Action,
        bundle_version: BundleVersion,
    ) -> Result<Option<OtherAccountNote>, UnsupportedBundleVersion> {
        let output = action.output();
        if output.recipient().is_none() || output.value().is_none() {
            return Ok(None);
        }
        for (scope, ivk) in &self.ivks {
            if let Some((note, recipient, memo)) =
                action.decrypt_output_with_ivk(ivk, bundle_version)?
            {
                return Ok(is_declared_note(output, &note, &recipient).then_some(
                    OtherAccountNote {
                        scope: *scope,
                        memo,
                    },
                ));
            }
        }
        Ok(None)
    }
}

/// Whether a decrypted note carries the value and recipient the output
/// declares, which the device requires of every output it opens
/// (`validate_deciphered_orchard_output`); `false` when the output declares
/// either one not at all.
///
/// A successful decryption binds the note to the action's `cmx` and says
/// nothing about those two separately transmitted fields. The comparisons are
/// constant-time: the note comes from a key of the account's.
fn is_declared_note(
    output: &orchard::pczt::Output,
    note: &orchard::Note,
    recipient: &orchard::Address,
) -> bool {
    let (Some(declared_recipient), Some(declared_value)) = (output.recipient(), output.value())
    else {
        return false;
    };
    let same_value = note.value().inner().ct_eq(&declared_value.inner());
    let same_recipient =
        recipient.to_raw_address_bytes()[..].ct_eq(&declared_recipient.to_raw_address_bytes()[..]);
    bool::from(same_value & same_recipient)
}

impl core::fmt::Debug for AccountViewingKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AccountViewingKeys([redacted])")
    }
}

/// Two wrappers are equal exactly when they wrap the same full viewing key and
/// the same other accounts in the same order; the prepared incoming viewing
/// key is derived from the full viewing key.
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

    /// These keys with the seed's other accounts an output may pay.
    ///
    /// A nonzero output that is not change and opens under one of them is sent
    /// to an app from v3.10.0 with the destination-account extension: the
    /// device then shows it as that account. An account listed twice is
    /// declared under its first entry.
    pub fn with_other_accounts(self, other_accounts: Vec<OtherAccount>) -> Self {
        Self {
            other_accounts,
            ..self
        }
    }

    /// The seed's other accounts an output may pay.
    pub fn other_accounts(&self) -> &[OtherAccount] {
        &self.other_accounts
    }

    /// The Orchard full viewing key, for a caller that needs it directly.
    pub(crate) fn orchard_fvk(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// Whether the device would keep an action's output off the review as
    /// **change**: its first decryption trial, run here with the same key.
    ///
    /// The trial here opens the compact prefix of the note ciphertext, as the
    /// app did up to v3.10.0. At the pin, v3.12.0, the app authenticates the
    /// whole change ciphertext instead (`decipher_change_with_ivk_tracked`,
    /// "Change is hidden from the review, so its whole ciphertext is
    /// authenticated"). The two agree on every well-formed note; a nonzero
    /// note intact only in its compact prefix is change here and refused by
    /// that app, which holds the refusal back to the review packet and answers
    /// it `Deny`, so nothing is signed. A zero-valued one is not refused: an
    /// app from v3.11.1 settles a zero-valued output by its commitment alone,
    /// as a dummy, before any decryption, and signs the transaction.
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
        let Some((note, recipient)) =
            action.decrypt_compact_output_with_ivk(&self.internal_ivk, bundle_version)?
        else {
            return Ok(false);
        };
        Ok(is_declared_note(action.output(), &note, &recipient))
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
        Ok(action
            .recover_output_with_ovk(&self.fvk.to_ovk(Scope::External), bundle_version)?
            .map(|(_note, _recipient, memo)| memo))
    }
}

#[cfg(test)]
mod tests;
