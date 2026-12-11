//! The output extension block (`docs/PCZT_APDU.md`, "Output extension block"
//! and "Transparent output extension block", `LedgerHQ/app-zcash` v3.12.0).
//!
//! An output metadata packet may end with a sequence of entries
//! `tag u8 · len u8 · value[len]`. The block is signer metadata only: no
//! extension enters any digest the device signs, so it changes what the device
//! shows and checks, never what it signs.
//!
//! Two tags exist:
//!
//! - [`OutputExtension::DestinationAccount`] (`0x01`, from v3.10.0, shielded
//!   outputs only): the output pays another ZIP 32 account of the same seed,
//!   which the device proves by decrypting the output under that account's
//!   keys before showing it as that account, named by its ordinal from 1
//!   (`1st Account` for account 0; `Account index <n + 1>` before v3.11.3);
//! - [`OutputExtension::UserAddress`] (`0x02`, from v3.11.0, both output
//!   kinds): the receivers of the unified address the user entered, other than
//!   the one the output pays, from which the device rebuilds that address and
//!   shows it in full.
//!
//! From v3.11.3 one shielded output may carry both, in either order
//! (`parse_output_extensions`): the device then shows the declared account
//! and the unified address the user entered for it. It refuses the user
//! address beside a declaration on an output that pays an internal address
//! of the declared account (`recognize_own_account_output`), and an older
//! app refuses the pair outright. This crate sends the declaration first
//! (see [`ShieldedActionRecord::paired_user_address`](super::ShieldedActionRecord::paired_user_address)).
//!
//! The app refuses a user address on a change or dummy output. A declared
//! account it checks before any change or dummy classification: it refuses
//! the declaration when it names the account being spent
//! (`own_account_path`) or when the output does not open under the declared
//! account's keys, and accepts a zero-valued output that does. Declaring only
//! nonzero outputs that are not change is this crate's rule, not the app's.
//!
//! An app that predates a tag refuses the longer packet; which tags a
//! connected app reads is [`crate::limits::DeviceCaps::account_extension`]
//! and [`crate::limits::DeviceCaps::user_address_extension`].

use alloc::vec::Vec;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// `PCZT_OUTPUT_EXTENSION_ACCOUNT`: the tag of the destination-account
/// extension.
pub const OUTPUT_EXTENSION_ACCOUNT: u8 = 0x01;
/// `PCZT_OUTPUT_EXTENSION_USER_ADDRESS`: the tag of the user address extension.
pub const OUTPUT_EXTENSION_USER_ADDRESS: u8 = 0x02;
/// The length of the destination-account value: a `u32`, little-endian.
pub const OUTPUT_EXTENSION_ACCOUNT_LEN: u8 = 4;
/// `MAX_ACCOUNT_INDEX` (`src/consts.rs`): the highest ZIP 32 account index a
/// declared output may name, the same bound the app holds a change path's
/// account to ([`MAX_BIP44_ACCOUNT`](crate::limits::MAX_BIP44_ACCOUNT), which
/// is defined from this one).
pub const MAX_DECLARED_ACCOUNT_INDEX: u32 = 100;

/// The bytes ahead of an extension entry's value: its `tag u8` and `len u8`.
const ENTRY_HEADER_LEN: usize = 2;

/// `UA_TYPECODE_P2PKH` (ZIP 316).
pub const UA_TYPECODE_P2PKH: u8 = 0x00;
/// `UA_TYPECODE_P2SH` (ZIP 316).
pub const UA_TYPECODE_P2SH: u8 = 0x01;
/// `UA_TYPECODE_SAPLING` (ZIP 316).
pub const UA_TYPECODE_SAPLING: u8 = 0x02;
/// `UA_TYPECODE_ORCHARD` (ZIP 316).
pub const UA_TYPECODE_ORCHARD: u8 = 0x03;
/// `UA_TRANSPARENT_RECEIVER_LEN`: a P2PKH or P2SH hash.
pub const UA_TRANSPARENT_RECEIVER_LEN: usize = 20;
/// `UA_SHIELDED_RECEIVER_LEN`: a raw Sapling or Orchard payment address.
pub const UA_SHIELDED_RECEIVER_LEN: usize = 43;
/// `UA_MAX_TRANSPORTED_RECEIVERS`: the most receivers one user address value
/// carries beside the paid one.
pub const UA_MAX_TRANSPORTED_RECEIVERS: usize = 2;

/// One receiver of a unified address, as the user address extension carries
/// it: its ZIP 316 typecode, then its fixed-length bytes.
///
/// `Debug` shows the typecode only.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub enum UserAddressReceiver {
    /// A P2PKH receiver, typecode `0x00`.
    P2pkh([u8; UA_TRANSPARENT_RECEIVER_LEN]),
    /// A P2SH receiver, typecode `0x01`.
    P2sh([u8; UA_TRANSPARENT_RECEIVER_LEN]),
    /// A Sapling receiver, typecode `0x02`.
    Sapling([u8; UA_SHIELDED_RECEIVER_LEN]),
    /// An Orchard receiver, typecode `0x03`.
    Orchard([u8; UA_SHIELDED_RECEIVER_LEN]),
}

impl core::fmt::Debug for UserAddressReceiver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "UserAddressReceiver({:#04x})", self.typecode())
    }
}

impl UserAddressReceiver {
    /// The ZIP 316 typecode.
    pub const fn typecode(&self) -> u8 {
        match self {
            UserAddressReceiver::P2pkh(_) => UA_TYPECODE_P2PKH,
            UserAddressReceiver::P2sh(_) => UA_TYPECODE_P2SH,
            UserAddressReceiver::Sapling(_) => UA_TYPECODE_SAPLING,
            UserAddressReceiver::Orchard(_) => UA_TYPECODE_ORCHARD,
        }
    }

    /// The receiver bytes.
    pub fn bytes(&self) -> &[u8] {
        match self {
            UserAddressReceiver::P2pkh(b) | UserAddressReceiver::P2sh(b) => b,
            UserAddressReceiver::Sapling(b) | UserAddressReceiver::Orchard(b) => b,
        }
    }

    const fn is_transparent(&self) -> bool {
        matches!(
            self,
            UserAddressReceiver::P2pkh(_) | UserAddressReceiver::P2sh(_)
        )
    }
}

/// The kind of output a user address value is for, which decides the receivers
/// it may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Zeroize)]
pub enum PaidOutputKind {
    /// An Orchard or Ironwood output: it pays the Orchard receiver, so the
    /// value may carry P2PKH, P2SH and Sapling, and may be empty (an
    /// Orchard-only address).
    Shielded,
    /// A transparent output: it pays the P2PKH or P2SH hash of its script, so
    /// the value may carry Sapling and Orchard, and must not be empty.
    Transparent,
}

/// The receivers of the address the user entered, other than the paid one, in
/// the form the app accepts: strictly ascending typecode, at most one
/// transparent receiver, none of the paid receiver's kind, and not empty for a
/// transparent output.
///
/// The only constructor, [`UserAddressReceivers::new`], enforces those rules,
/// so a value the app would refuse with `IncorrectData` cannot be built.
///
/// The receivers are an address the user entered, so the value is wiped when
/// dropped, wherever that happens. [`Zeroize`] wipes it by emptying it, which
/// leaves a value `new` never builds for a transparent output: a wiped value
/// is to be dropped, not attached or encoded, and
/// [`TransparentOutputRecord::with_user_address`](super::TransparentOutputRecord::with_user_address)
/// refuses it.
///
/// `Debug` shows the receivers' typecodes only.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct UserAddressReceivers {
    /// The output kind the value is for.
    pub(crate) kind: PaidOutputKind,
    /// The receivers, in ascending typecode order.
    pub(crate) receivers: Vec<UserAddressReceiver>,
}

/// Why a receiver list cannot be carried as a user address value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserAddressReceiversError {
    /// The receivers are not in strictly ascending typecode order, or one is
    /// repeated.
    NotAscending,
    /// A receiver the output kind does not allow: Orchard beside a shielded
    /// output, P2PKH or P2SH beside a transparent one, or a second transparent
    /// receiver beside either.
    NotAllowedForOutput {
        /// The refused typecode.
        typecode: u8,
    },
    /// A transparent output with no other receiver: the value must not be
    /// empty there.
    EmptyForTransparentOutput,
}

impl core::fmt::Display for UserAddressReceiversError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            UserAddressReceiversError::NotAscending => write!(
                f,
                "the receivers are not in strictly ascending typecode order"
            ),
            UserAddressReceiversError::NotAllowedForOutput { typecode } => write!(
                f,
                "a receiver of typecode {typecode:#04x} is not allowed beside this kind of output"
            ),
            UserAddressReceiversError::EmptyForTransparentOutput => write!(
                f,
                "a transparent output's user address value must carry at least one receiver"
            ),
        }
    }
}

impl core::error::Error for UserAddressReceiversError {}

impl core::fmt::Debug for UserAddressReceivers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserAddressReceivers")
            .field("kind", &self.kind)
            .field("receivers", &self.receivers)
            .finish()
    }
}

impl UserAddressReceivers {
    /// The receivers other than the paid one, checked against the rules the
    /// app applies to an output of `kind`.
    ///
    /// # Errors
    ///
    /// [`UserAddressReceiversError::NotAscending`],
    /// [`UserAddressReceiversError::NotAllowedForOutput`] and
    /// [`UserAddressReceiversError::EmptyForTransparentOutput`].
    pub fn new(
        kind: PaidOutputKind,
        receivers: Vec<UserAddressReceiver>,
    ) -> Result<Self, UserAddressReceiversError> {
        if receivers
            .windows(2)
            .any(|pair| pair[0].typecode() >= pair[1].typecode())
        {
            return Err(UserAddressReceiversError::NotAscending);
        }
        let mut transparent = 0usize;
        for receiver in &receivers {
            if receiver.is_transparent() {
                transparent += 1;
            }
            let allowed = match kind {
                PaidOutputKind::Shielded => !matches!(receiver, UserAddressReceiver::Orchard(_)),
                PaidOutputKind::Transparent => !receiver.is_transparent(),
            };
            if !allowed || transparent > 1 {
                return Err(UserAddressReceiversError::NotAllowedForOutput {
                    typecode: receiver.typecode(),
                });
            }
        }
        if kind == PaidOutputKind::Transparent && receivers.is_empty() {
            return Err(UserAddressReceiversError::EmptyForTransparentOutput);
        }
        Ok(UserAddressReceivers { kind, receivers })
    }

    /// The output kind the value is for.
    pub fn kind(&self) -> PaidOutputKind {
        self.kind
    }

    /// The receivers, in ascending typecode order.
    pub fn receivers(&self) -> &[UserAddressReceiver] {
        &self.receivers
    }

    /// The length of the encoded value: each receiver as `typecode · bytes`.
    fn value_len(&self) -> usize {
        self.receivers
            .iter()
            .map(|receiver| core::mem::size_of_val(&receiver.typecode()) + receiver.bytes().len())
            .sum()
    }

    /// The number of bytes [`UserAddressReceivers::write_extension`] appends.
    pub(crate) fn extension_len(&self) -> usize {
        ENTRY_HEADER_LEN + self.value_len()
    }

    /// Appends the user address entry, `tag · len · value`, to an output
    /// metadata packet, writing each receiver straight into `out` so that no
    /// other buffer ever holds the receiver bytes.
    pub(crate) fn write_extension(&self, out: &mut Vec<u8>) {
        out.push(OUTPUT_EXTENSION_USER_ADDRESS);
        out.push(
            u8::try_from(self.value_len()).expect("at most two receivers of at most 44 bytes each"),
        );
        for receiver in &self.receivers {
            out.push(receiver.typecode());
            out.extend_from_slice(receiver.bytes());
        }
    }
}

/// One entry of an output's extension block.
///
/// `Debug` shows the receivers' typecodes, never their bytes, which are an
/// address.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub enum OutputExtension {
    /// Tag `0x01`: the output pays the ZIP 32 account with this index, another
    /// account of the seed being spent, at most [`MAX_DECLARED_ACCOUNT_INDEX`].
    DestinationAccount(u32),
    /// Tag `0x02`: the receivers of the address the user entered, other than
    /// the one the output pays.
    UserAddress(UserAddressReceivers),
}

impl core::fmt::Debug for OutputExtension {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OutputExtension::DestinationAccount(index) => {
                f.debug_tuple("DestinationAccount").field(index).finish()
            }
            OutputExtension::UserAddress(receivers) => {
                f.debug_tuple("UserAddress").field(receivers).finish()
            }
        }
    }
}

impl OutputExtension {
    /// The extension's tag.
    pub const fn tag(&self) -> u8 {
        match self {
            OutputExtension::DestinationAccount(_) => OUTPUT_EXTENSION_ACCOUNT,
            OutputExtension::UserAddress(_) => OUTPUT_EXTENSION_USER_ADDRESS,
        }
    }

    /// The number of bytes [`OutputExtension::write`] appends: the tag, the
    /// length byte and the value.
    pub(crate) fn encoded_len(&self) -> usize {
        match self {
            OutputExtension::DestinationAccount(_) => {
                ENTRY_HEADER_LEN + usize::from(OUTPUT_EXTENSION_ACCOUNT_LEN)
            }
            OutputExtension::UserAddress(receivers) => receivers.extension_len(),
        }
    }

    /// Appends the entry, `tag · len · value`, to an output metadata packet.
    ///
    /// A caller that has written secrets into `out` reserves
    /// [`OutputExtension::encoded_len`] first: a `Vec` that grows here would
    /// free its old allocation, secrets included, without wiping it.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match self {
            OutputExtension::DestinationAccount(index) => {
                out.push(OUTPUT_EXTENSION_ACCOUNT);
                out.push(OUTPUT_EXTENSION_ACCOUNT_LEN);
                out.extend_from_slice(&index.to_le_bytes());
            }
            OutputExtension::UserAddress(receivers) => receivers.write_extension(out),
        }
    }
}

#[cfg(test)]
mod tests;
