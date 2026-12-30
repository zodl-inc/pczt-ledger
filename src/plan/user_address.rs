//! An output's ZIP 374 `user_address`, checked against the receiver the output
//! pays and turned into the user address extension the app rebuilds it from.
//!
//! The app (`user_unified_address` in `src/parser/pczt.rs`, v3.12.0) inserts
//! the paid receiver, taken from the output itself, among the receivers the
//! host sends and encodes the result as a Revision 0 unified address on the
//! device's own network. The host sends the extension only when that rebuild
//! reproduces the address the user entered.

use alloc::{string::String, vec::Vec};

use zcash_address::{
    unified::{self, Container, Encoding, Receiver, Revision},
    ConversionError, TryFromAddress, ZcashAddress,
};
use zcash_protocol::consensus::NetworkType;
use zcash_transparent::address::TransparentAddress;

use crate::apdu::encode::{
    PaidOutputKind, UserAddressReceiver, UserAddressReceivers, ORCHARD_RAW_ADDRESS_SIZE,
    UA_SHIELDED_RECEIVER_LEN, UA_TRANSPARENT_RECEIVER_LEN,
};

/// The receiver an output pays, which its `user_address` must contain.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum PaidReceiver {
    /// A shielded output's raw Orchard payment address.
    Orchard([u8; ORCHARD_RAW_ADDRESS_SIZE]),
    /// A transparent output's P2PKH or P2SH address.
    Transparent(TransparentAddress),
}

impl PaidReceiver {
    fn as_receiver(&self) -> Receiver {
        match self {
            PaidReceiver::Orchard(bytes) => Receiver::Orchard(*bytes),
            PaidReceiver::Transparent(TransparentAddress::PublicKeyHash(hash)) => {
                Receiver::P2pkh(*hash)
            }
            PaidReceiver::Transparent(TransparentAddress::ScriptHash(hash)) => {
                Receiver::P2sh(*hash)
            }
        }
    }

    fn kind(&self) -> PaidOutputKind {
        match self {
            PaidReceiver::Orchard(_) => PaidOutputKind::Shielded,
            PaidReceiver::Transparent(_) => PaidOutputKind::Transparent,
        }
    }
}

/// Why an output's `user_address` is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserAddressRefusal {
    /// The string is not a Zcash address.
    NotAnAddress,
    /// The address is for another network than the transaction.
    WrongNetwork {
        /// The transaction's network.
        expected: NetworkType,
        /// The address's network.
        actual: NetworkType,
    },
    /// The address does not contain the receiver the output pays: the address
    /// the wallet says the user entered is not the one being paid.
    MissingPaidReceiver,
    /// The transaction's coin type names no network the address could be
    /// checked against.
    UnknownNetwork,
}

impl core::fmt::Display for UserAddressRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            UserAddressRefusal::NotAnAddress => write!(f, "it is not a Zcash address"),
            UserAddressRefusal::WrongNetwork { expected, actual } => write!(
                f,
                "it is a {} address on a {} transaction",
                network_name(*actual),
                network_name(*expected)
            ),
            UserAddressRefusal::MissingPaidReceiver => {
                write!(f, "it does not contain the receiver the output pays")
            }
            UserAddressRefusal::UnknownNetwork => write!(
                f,
                "the transaction's coin type names no network to check it against"
            ),
        }
    }
}

/// The network's name, as a refusal shows it to the user.
fn network_name(network: NetworkType) -> &'static str {
    match network {
        NetworkType::Main => "mainnet",
        NetworkType::Test => "testnet",
        NetworkType::Regtest => "regtest",
    }
}

/// The parsed address, reduced to what the extension needs.
enum UserAddressKind {
    /// A unified address, which may yield an extension.
    Unified(unified::Address),
    /// Any other encoding, which never does.
    Other,
}

impl TryFromAddress for UserAddressKind {
    type Error = core::convert::Infallible;

    fn try_from_sapling(
        _net: NetworkType,
        _data: [u8; UA_SHIELDED_RECEIVER_LEN],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(UserAddressKind::Other)
    }

    fn try_from_unified(
        _net: NetworkType,
        data: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(UserAddressKind::Unified(data))
    }

    fn try_from_transparent_p2pkh(
        _net: NetworkType,
        _data: [u8; UA_TRANSPARENT_RECEIVER_LEN],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(UserAddressKind::Other)
    }

    fn try_from_transparent_p2sh(
        _net: NetworkType,
        _data: [u8; UA_TRANSPARENT_RECEIVER_LEN],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(UserAddressKind::Other)
    }

    fn try_from_tex(
        _net: NetworkType,
        _data: [u8; UA_TRANSPARENT_RECEIVER_LEN],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(UserAddressKind::Other)
    }
}

/// Checks `user_address` against the receiver the output pays, and returns the
/// extension that lets the app rebuild it.
///
/// `Ok(None)` when the address is valid but the app cannot reproduce it: any
/// encoding but a unified address, a unified address of a revision other than
/// 0, or one holding a metadata item or a receiver of a type the extension
/// cannot carry. The same holds for a unified address that does not encode back
/// to the entered string, letter case and surrounding whitespace aside, since a
/// decoder may drop an item it ignores. The device then shows the paid receiver
/// alone.
///
/// # Errors
///
/// A [`UserAddressRefusal`] for an address that is unparseable, on another
/// network, or that does not contain the paid receiver.
pub(crate) fn user_address_receivers(
    user_address: &str,
    paid: &PaidReceiver,
    network: NetworkType,
) -> Result<Option<UserAddressReceivers>, UserAddressRefusal> {
    let address = ZcashAddress::try_from_encoded(user_address)
        .map_err(|_| UserAddressRefusal::NotAnAddress)?;
    if !address.matches_receiver(&paid.as_receiver()) {
        return Err(UserAddressRefusal::MissingPaidReceiver);
    }
    let unified = match address.convert_if_network::<UserAddressKind>(network) {
        Ok(UserAddressKind::Unified(unified)) => unified,
        Ok(UserAddressKind::Other) => return Ok(None),
        Err(ConversionError::IncorrectNetwork { expected, actual }) => {
            return Err(UserAddressRefusal::WrongNetwork { expected, actual })
        }
        // Sprout, the one encoding left, holds no receiver an output can pay,
        // so `matches_receiver` has already refused it.
        Err(_) => return Err(UserAddressRefusal::MissingPaidReceiver),
    };

    if unified.revision() != Revision::R0 || !unified.metadata_items().is_empty() {
        return Ok(None);
    }
    // Some librustzcash revisions drop an ignored item, such as a birthday
    // height, so an empty list does not show that the address held none.
    // `ZcashAddress` trims the string before decoding it, hence the trim here.
    if !unified
        .encode(&network)
        .eq_ignore_ascii_case(user_address.trim())
    {
        return Ok(None);
    }
    let paid_receiver = paid.as_receiver();
    let mut others = Vec::new();
    for receiver in unified.items() {
        if receiver == paid_receiver {
            continue;
        }
        others.push(match receiver {
            Receiver::P2pkh(hash) => UserAddressReceiver::P2pkh(hash),
            Receiver::P2sh(hash) => UserAddressReceiver::P2sh(hash),
            Receiver::Sapling(bytes) => UserAddressReceiver::Sapling(bytes),
            Receiver::Orchard(bytes) => UserAddressReceiver::Orchard(bytes),
            // Neither a post-quantum P2SH receiver nor an unknown one is a
            // receiver the extension can carry, and a type added later
            // leaves the extension off too. Keep the wildcard and do not name
            // the post-quantum variant: librustzcash revisions name it
            // differently, and only a wildcard builds with all of them.
            _ => return Ok(None),
        });
    }
    others.sort_by_key(UserAddressReceiver::typecode);
    // A Revision 0 address that passed ZIP 316's checks always fits the app's
    // rules; one that does not is shown by its paid receiver alone rather than
    // refused, since leaving the extension off changes nothing signed.
    Ok(UserAddressReceivers::new(paid.kind(), others).ok())
}

/// Turns the `user_address` of an output, if it has one, into the extension.
///
/// # Errors
///
/// As [`user_address_receivers`].
pub(crate) fn output_user_address(
    user_address: Option<&String>,
    paid: &PaidReceiver,
    network: NetworkType,
) -> Result<Option<UserAddressReceivers>, UserAddressRefusal> {
    match user_address {
        Some(address) => user_address_receivers(address, paid, network),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests;
