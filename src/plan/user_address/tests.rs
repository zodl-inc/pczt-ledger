use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use zcash_address::{
    unified::{self, Container, Encoding, MetadataItem, Receiver, Revision, Uitem},
    ToAddress, ZcashAddress,
};
use zcash_protocol::consensus::NetworkType;
use zcash_transparent::address::TransparentAddress;

use super::{user_address_receivers, PaidReceiver, UserAddressRefusal};
use crate::apdu::encode::{
    PaidOutputKind, UserAddressReceiver, UA_SHIELDED_RECEIVER_LEN, UA_TRANSPARENT_RECEIVER_LEN,
};

/// The network the fixtures are encoded for.
const NET: NetworkType = NetworkType::Test;
/// Filler for the paid Orchard receiver.
const PAID_ORCHARD: [u8; UA_SHIELDED_RECEIVER_LEN] = [0x44; UA_SHIELDED_RECEIVER_LEN];
/// Filler for an Orchard receiver the output does not pay.
const OTHER_ORCHARD: [u8; UA_SHIELDED_RECEIVER_LEN] = [0x55; UA_SHIELDED_RECEIVER_LEN];
/// Filler for a Sapling receiver.
const SAPLING: [u8; UA_SHIELDED_RECEIVER_LEN] = [0x33; UA_SHIELDED_RECEIVER_LEN];
/// Filler for a P2PKH hash.
const P2PKH: [u8; UA_TRANSPARENT_RECEIVER_LEN] = [0x11; UA_TRANSPARENT_RECEIVER_LEN];
/// A data typecode ZIP 316 reserves and no receiver here understands.
const UNKNOWN_TYPECODE: u32 = 0x1f;
/// An expiry height for a metadata item.
const EXPIRY_HEIGHT: u32 = 1_000_000;
/// A Revision 0 testnet address holding [`PAID_ORCHARD`] and a post-quantum
/// P2SH receiver (typecode `0x04`, scheme `0x01`, commitment `0x22` repeated).
/// It is written out because `zcash_address` decodes such an address but
/// refuses to build one.
const R0_WITH_POST_QUANTUM: &str = "utest1sqe6xu0ff89787x7dxngejkzu47wxrqdpyfr7p5wt6ha4j23dxh52gghh5sjkd0mcvd3fzw3zpmr9p8slfc6ngazhmuceqnnlmqwrutktjwx8exq35nxtplxyxx7yxglzavusl303e4244uvptevjxn5sgl923d6";
/// A Revision 0 testnet address holding [`PAID_ORCHARD`] and a birthday item
/// (typecode `0xC0`, height 1,000,000). It is written out since a decoder that
/// ignores the item cannot encode it again.
const R0_WITH_BIRTHDAY: &str = "utest12rs58ukhaglz2rflkqrwa03zwk84kyu5xtes6z27a6jjn8fd3yl662r4euhgysjky267ft6h0y93pnr7cj0cfmpqacz38knnezg7vk89h2ns6x9ssl";

fn unified(revision: Revision, items: Vec<Uitem<Receiver>>, net: NetworkType) -> String {
    unified::Address::try_from_items(revision, items)
        .expect("a valid unified address")
        .encode(&net)
}

fn data(receivers: Vec<Receiver>) -> Vec<Uitem<Receiver>> {
    receivers.into_iter().map(Uitem::Data).collect()
}

fn paid_orchard() -> PaidReceiver {
    PaidReceiver::Orchard(PAID_ORCHARD)
}

fn paid_p2pkh() -> PaidReceiver {
    PaidReceiver::Transparent(TransparentAddress::PublicKeyHash(P2PKH))
}

#[test]
fn a_shielded_output_carries_the_other_receivers_in_typecode_order() {
    let address = unified(
        Revision::R0,
        data(vec![
            Receiver::Orchard(PAID_ORCHARD),
            Receiver::Sapling(SAPLING),
            Receiver::P2pkh(P2PKH),
        ]),
        NET,
    );
    let receivers = user_address_receivers(&address, &paid_orchard(), NET)
        .expect("accepted")
        .expect("rebuildable");
    assert_eq!(receivers.kind(), PaidOutputKind::Shielded);
    assert_eq!(
        receivers.receivers(),
        &[
            UserAddressReceiver::P2pkh(P2PKH),
            UserAddressReceiver::Sapling(SAPLING)
        ]
    );
}

#[test]
fn an_orchard_only_address_carries_no_receiver() {
    let address = unified(
        Revision::R0,
        data(vec![Receiver::Orchard(PAID_ORCHARD)]),
        NET,
    );
    let receivers = user_address_receivers(&address, &paid_orchard(), NET)
        .expect("accepted")
        .expect("rebuildable");
    assert!(receivers.receivers().is_empty());
}

#[test]
fn a_transparent_output_carries_the_shielded_receivers() {
    let address = unified(
        Revision::R0,
        data(vec![
            Receiver::P2pkh(P2PKH),
            Receiver::Orchard(OTHER_ORCHARD),
            Receiver::Sapling(SAPLING),
        ]),
        NET,
    );
    let receivers = user_address_receivers(&address, &paid_p2pkh(), NET)
        .expect("accepted")
        .expect("rebuildable");
    assert_eq!(receivers.kind(), PaidOutputKind::Transparent);
    assert_eq!(
        receivers.receivers(),
        &[
            UserAddressReceiver::Sapling(SAPLING),
            UserAddressReceiver::Orchard(OTHER_ORCHARD)
        ]
    );
}

/// ZIP 374: the Signer confirms the address contains the paid receiver.
#[test]
fn an_address_without_the_paid_receiver_is_refused() {
    let address = unified(
        Revision::R0,
        data(vec![
            Receiver::Orchard(OTHER_ORCHARD),
            Receiver::Sapling(SAPLING),
        ]),
        NET,
    );
    assert_eq!(
        user_address_receivers(&address, &paid_orchard(), NET).err(),
        Some(UserAddressRefusal::MissingPaidReceiver)
    );
    let plain = ZcashAddress::from_sapling(NET, SAPLING).encode();
    assert_eq!(
        user_address_receivers(&plain, &paid_orchard(), NET).err(),
        Some(UserAddressRefusal::MissingPaidReceiver)
    );
}

#[test]
fn an_address_on_another_network_is_refused() {
    let address = unified(
        Revision::R0,
        data(vec![Receiver::Orchard(PAID_ORCHARD)]),
        NetworkType::Main,
    );
    assert_eq!(
        user_address_receivers(&address, &paid_orchard(), NET).err(),
        Some(UserAddressRefusal::WrongNetwork {
            expected: NET,
            actual: NetworkType::Main
        })
    );
}

/// The refusal names each network in words, whichever side it is on.
#[test]
fn a_wrong_network_refusal_names_both_networks() {
    let refusal = |expected, actual| UserAddressRefusal::WrongNetwork { expected, actual };
    assert_eq!(
        refusal(NetworkType::Test, NetworkType::Main).to_string(),
        "it is a mainnet address on a testnet transaction"
    );
    assert_eq!(
        refusal(NetworkType::Main, NetworkType::Test).to_string(),
        "it is a testnet address on a mainnet transaction"
    );
    assert_eq!(
        refusal(NetworkType::Main, NetworkType::Regtest).to_string(),
        "it is a regtest address on a mainnet transaction"
    );
}

#[test]
fn a_string_that_is_no_address_is_refused() {
    assert_eq!(
        user_address_receivers("not an address", &paid_orchard(), NET).err(),
        Some(UserAddressRefusal::NotAnAddress)
    );
}

/// The app rebuilds a Revision 0 address from known receivers; anything else
/// it would show as a different string, so no extension is sent.
#[test]
fn an_address_the_app_cannot_rebuild_gets_no_extension() {
    let unknown = unified(
        Revision::R0,
        data(vec![
            Receiver::Orchard(PAID_ORCHARD),
            Receiver::Unknown {
                typecode: UNKNOWN_TYPECODE,
                data: vec![0; UA_SHIELDED_RECEIVER_LEN],
            },
        ]),
        NET,
    );
    let revision_2 = unified(
        Revision::R2,
        data(vec![Receiver::Orchard(PAID_ORCHARD)]),
        NET,
    );
    let mut with_metadata = data(vec![Receiver::Orchard(PAID_ORCHARD)]);
    with_metadata.push(Uitem::Metadata(MetadataItem::ExpiryHeight(EXPIRY_HEIGHT)));
    let with_metadata = unified(Revision::R2, with_metadata, NET);
    for address in [unknown, revision_2, with_metadata] {
        assert_eq!(
            user_address_receivers(&address, &paid_orchard(), NET),
            Ok(None),
            "{address}"
        );
    }
}

/// The receiver's variant is not named, since librustzcash revisions name it
/// differently.
#[test]
fn a_post_quantum_receiver_leaves_the_extension_off() {
    let (_, revision, decoded) = unified::Address::decode(R0_WITH_POST_QUANTUM).expect("decodes");
    assert_eq!(revision, Revision::R0);
    let receivers = decoded.items();
    assert_eq!(receivers.len(), 2);
    assert!(!receivers
        .iter()
        .any(|receiver| matches!(receiver, Receiver::Unknown { .. })));
    assert_eq!(
        user_address_receivers(R0_WITH_POST_QUANTUM, &paid_orchard(), NET),
        Ok(None)
    );
}

/// Some librustzcash revisions drop the item while decoding, so the address
/// shows no metadata; the app would rebuild it without the item.
#[test]
fn an_address_with_a_birthday_item_gets_no_extension() {
    let (_, revision, decoded) = unified::Address::decode(R0_WITH_BIRTHDAY).expect("decodes");
    assert_eq!(revision, Revision::R0);
    assert_eq!(decoded.items(), vec![Receiver::Orchard(PAID_ORCHARD)]);
    assert_eq!(
        user_address_receivers(R0_WITH_BIRTHDAY, &paid_orchard(), NET),
        Ok(None)
    );
}

/// Neither changes which address was entered.
#[test]
fn letter_case_and_surrounding_whitespace_keep_the_extension() {
    let address = unified(
        Revision::R0,
        data(vec![
            Receiver::Orchard(PAID_ORCHARD),
            Receiver::Sapling(SAPLING),
        ]),
        NET,
    );
    let expected = user_address_receivers(&address, &paid_orchard(), NET);
    assert!(matches!(expected, Ok(Some(_))), "{expected:?}");
    let upper = address.to_uppercase();
    for written in [format!(" {address}\n"), format!("\t{upper} "), upper] {
        assert_eq!(
            user_address_receivers(&written, &paid_orchard(), NET),
            expected,
            "{written:?}"
        );
    }
}

/// ZIP 374 allows any encoding; a plain address that is the paid one is
/// valid and carries nothing.
#[test]
fn the_paid_plain_transparent_address_is_accepted_without_an_extension() {
    let plain = ZcashAddress::from_transparent_p2pkh(NET, P2PKH).encode();
    assert_eq!(user_address_receivers(&plain, &paid_p2pkh(), NET), Ok(None));
    let tex = ZcashAddress::from_tex(NET, P2PKH).encode();
    assert_eq!(user_address_receivers(&tex, &paid_p2pkh(), NET), Ok(None));
}
