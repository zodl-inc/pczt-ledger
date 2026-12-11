use alloc::{vec, vec::Vec};

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    OutputExtension, PaidOutputKind, UserAddressReceiver, UserAddressReceivers,
    UserAddressReceiversError, OUTPUT_EXTENSION_ACCOUNT, OUTPUT_EXTENSION_ACCOUNT_LEN,
    OUTPUT_EXTENSION_USER_ADDRESS, UA_SHIELDED_RECEIVER_LEN, UA_TRANSPARENT_RECEIVER_LEN,
    UA_TYPECODE_ORCHARD, UA_TYPECODE_P2PKH, UA_TYPECODE_P2SH, UA_TYPECODE_SAPLING,
};

/// Filler for a P2PKH hash.
const P2PKH_FILL: u8 = 0x11;
/// Filler for a P2SH hash.
const P2SH_FILL: u8 = 0x22;
/// Filler for a Sapling receiver.
const SAPLING_FILL: u8 = 0x33;
/// Filler for an Orchard receiver.
const ORCHARD_FILL: u8 = 0x44;
/// An account index the app accepts in a destination-account extension.
const SOME_ACCOUNT: u32 = 7;

fn p2pkh() -> UserAddressReceiver {
    UserAddressReceiver::P2pkh([P2PKH_FILL; UA_TRANSPARENT_RECEIVER_LEN])
}

fn p2sh() -> UserAddressReceiver {
    UserAddressReceiver::P2sh([P2SH_FILL; UA_TRANSPARENT_RECEIVER_LEN])
}

fn sapling() -> UserAddressReceiver {
    UserAddressReceiver::Sapling([SAPLING_FILL; UA_SHIELDED_RECEIVER_LEN])
}

fn orchard() -> UserAddressReceiver {
    UserAddressReceiver::Orchard([ORCHARD_FILL; UA_SHIELDED_RECEIVER_LEN])
}

/// The length of a user address value holding receivers of these lengths,
/// each behind its typecode byte.
fn item_len(receivers: &[usize]) -> u8 {
    u8::try_from(receivers.iter().map(|len| 1 + len).sum::<usize>()).expect("fits")
}

fn encoded(extension: &OutputExtension) -> Vec<u8> {
    let mut out = Vec::new();
    extension.write(&mut out);
    out
}

#[test]
fn the_typecodes_are_zip_316s() {
    assert_eq!(p2pkh().typecode(), UA_TYPECODE_P2PKH);
    assert_eq!(p2sh().typecode(), UA_TYPECODE_P2SH);
    assert_eq!(sapling().typecode(), UA_TYPECODE_SAPLING);
    assert_eq!(orchard().typecode(), UA_TYPECODE_ORCHARD);
    assert_eq!(
        (
            UA_TYPECODE_P2PKH,
            UA_TYPECODE_P2SH,
            UA_TYPECODE_SAPLING,
            UA_TYPECODE_ORCHARD
        ),
        (0x00, 0x01, 0x02, 0x03)
    );
    assert_eq!(
        (OUTPUT_EXTENSION_ACCOUNT, OUTPUT_EXTENSION_USER_ADDRESS),
        (0x01, 0x02)
    );
}

/// The layout the app's `parse_user_address_receivers` reads: tag, length,
/// then each receiver as typecode and bytes, ascending.
#[test]
fn a_shielded_output_value_is_its_other_receivers_in_typecode_order() {
    let receivers = UserAddressReceivers::new(PaidOutputKind::Shielded, vec![p2pkh(), sapling()])
        .expect("allowed");
    let mut expected = vec![
        OUTPUT_EXTENSION_USER_ADDRESS,
        item_len(&[UA_TRANSPARENT_RECEIVER_LEN, UA_SHIELDED_RECEIVER_LEN]),
    ];
    expected.push(UA_TYPECODE_P2PKH);
    expected.extend_from_slice(&[P2PKH_FILL; UA_TRANSPARENT_RECEIVER_LEN]);
    expected.push(UA_TYPECODE_SAPLING);
    expected.extend_from_slice(&[SAPLING_FILL; UA_SHIELDED_RECEIVER_LEN]);
    assert_eq!(encoded(&OutputExtension::UserAddress(receivers)), expected);
}

#[test]
fn an_orchard_only_address_is_an_empty_value() {
    let receivers =
        UserAddressReceivers::new(PaidOutputKind::Shielded, Vec::new()).expect("allowed");
    assert_eq!(
        encoded(&OutputExtension::UserAddress(receivers)),
        vec![OUTPUT_EXTENSION_USER_ADDRESS, 0]
    );
}

#[test]
fn a_transparent_output_value_carries_its_shielded_receivers() {
    let receivers =
        UserAddressReceivers::new(PaidOutputKind::Transparent, vec![sapling(), orchard()])
            .expect("allowed");
    let bytes = encoded(&OutputExtension::UserAddress(receivers));
    assert_eq!(
        &bytes[..3],
        &[
            OUTPUT_EXTENSION_USER_ADDRESS,
            item_len(&[UA_SHIELDED_RECEIVER_LEN, UA_SHIELDED_RECEIVER_LEN]),
            UA_TYPECODE_SAPLING
        ]
    );
    assert_eq!(bytes[3 + UA_SHIELDED_RECEIVER_LEN], UA_TYPECODE_ORCHARD);
}

#[test]
fn the_destination_account_is_a_little_endian_u32() {
    assert_eq!(
        encoded(&OutputExtension::DestinationAccount(SOME_ACCOUNT)),
        [
            &[OUTPUT_EXTENSION_ACCOUNT, OUTPUT_EXTENSION_ACCOUNT_LEN][..],
            &SOME_ACCOUNT.to_le_bytes()[..]
        ]
        .concat()
    );
}

/// Every list the app's parser refuses is refused at construction.
#[test]
fn a_value_the_app_refuses_cannot_be_built() {
    use PaidOutputKind::{Shielded, Transparent};
    use UserAddressReceiversError::{EmptyForTransparentOutput, NotAllowedForOutput, NotAscending};

    let cases: Vec<(
        PaidOutputKind,
        Vec<UserAddressReceiver>,
        UserAddressReceiversError,
    )> = vec![
        (Shielded, vec![sapling(), p2pkh()], NotAscending),
        (Shielded, vec![sapling(), sapling()], NotAscending),
        (
            Shielded,
            vec![orchard()],
            NotAllowedForOutput {
                typecode: UA_TYPECODE_ORCHARD,
            },
        ),
        (
            Shielded,
            vec![p2pkh(), p2sh()],
            NotAllowedForOutput {
                typecode: UA_TYPECODE_P2SH,
            },
        ),
        (
            Transparent,
            vec![p2pkh()],
            NotAllowedForOutput {
                typecode: UA_TYPECODE_P2PKH,
            },
        ),
        (
            Transparent,
            vec![p2sh(), sapling()],
            NotAllowedForOutput {
                typecode: UA_TYPECODE_P2SH,
            },
        ),
        (Transparent, Vec::new(), EmptyForTransparentOutput),
    ];
    for (kind, receivers, error) in cases {
        assert_eq!(
            UserAddressReceivers::new(kind, receivers.clone()).err(),
            Some(error),
            "{kind:?} with {:?}",
            receivers.iter().map(|r| r.typecode()).collect::<Vec<_>>()
        );
    }
}

#[test]
fn debug_does_not_print_the_receivers() {
    let receivers =
        UserAddressReceivers::new(PaidOutputKind::Shielded, vec![sapling()]).expect("allowed");
    let shown = alloc::format!("{:?}", OutputExtension::UserAddress(receivers));
    assert!(
        !shown.contains(&alloc::format!("{SAPLING_FILL}, {SAPLING_FILL}")),
        "{shown}"
    );
    assert!(shown.contains("UserAddressReceiver(0x02)"), "{shown}");
}

/// Compiles only for a type that wipes itself when dropped.
fn assert_wiped_on_drop<T: ZeroizeOnDrop>() {}

/// The receivers wipe themselves when dropped, so a value that is replaced or
/// discarded leaves no address behind; an explicit wipe empties the value.
#[test]
fn user_address_receivers_are_wiped_on_drop_and_by_zeroize() {
    assert_wiped_on_drop::<UserAddressReceivers>();

    let mut receivers =
        UserAddressReceivers::new(PaidOutputKind::Transparent, vec![orchard()]).expect("allowed");
    receivers.zeroize();
    assert!(receivers.receivers().is_empty());
}
