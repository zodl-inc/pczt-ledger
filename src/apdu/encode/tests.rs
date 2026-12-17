//! Unit tests.
//!
//! The golden vectors are constructed here rather than captured from a device:
//! each one is derived field by field from `docs/PCZT_APDU.md` and
//! `docs/APDU.md` at `LedgerHQ/app-zcash` `22dc385`, and the derivation is
//! spelled out in the test that uses it. The framing vectors are the ones in
//! `DefaultApduSenderService.test.ts` in `LedgerHQ/device-sdk-ts`.

use proptest::prelude::*;
use zeroize::Zeroize;

use crate::apdu::encode::*;
use crate::apdu::*;
use crate::limits::*;
use crate::test_support::{
    header_vector, orchard_action_vector, orchard_trailer_vector, p2pkh_script,
    testnet_identity_path, transparent_derivation, TEST_PUBKEY, VERSION_APDU,
};

// ---------------------------------------------------------------------------
// CompactSize
// ---------------------------------------------------------------------------

/// The version constants are re-exports from `zcash_protocol`; the values the
/// firmware compares against (`src/consts.rs` @ `22dc385`) are pinned here so
/// that a protocol-crate change cannot silently move the wire contract.
#[test]
fn version_constants_match_the_firmware() {
    assert_eq!(V5_TX_VERSION, 5);
    assert_eq!(V5_VERSION_GROUP_ID, 0x26A7_270A);
    assert_eq!(V6_TX_VERSION, 6);
    assert_eq!(V6_VERSION_GROUP_ID, 0xD884_B698);
}

#[test]
fn compact_size_boundaries() {
    let enc = |n| {
        let mut v = Vec::new();
        write_compact_size(&mut v, n);
        v
    };
    assert_eq!(enc(0), vec![0x00]);
    assert_eq!(enc(1), vec![0x01]);
    // 252 is the largest single-byte CompactSize, which is exactly why the
    // device caps `script_pubkey` there (`MAX_PCZT_SCRIPT_SIZE`).
    assert_eq!(enc(252), vec![0xFC]);
    assert_eq!(enc(253), vec![0xFD, 0xFD, 0x00]);
    // 580 = `ORCHARD_ENC_CIPHERTEXT_SIZE` = 0x0244.
    assert_eq!(enc(580), vec![0xFD, 0x44, 0x02]);
    assert_eq!(enc(0x1_0000), vec![0xFE, 0x00, 0x00, 0x01, 0x00]);
}

#[test]
fn optional_u32_tagging() {
    let mut v = Vec::new();
    write_optional_u32(&mut v, None);
    assert_eq!(v, vec![0x00]);

    let mut v = Vec::new();
    write_optional_u32(&mut v, Some(0xDEAD_BEEF));
    // Tag 1, then little-endian.
    assert_eq!(v, vec![0x01, 0xEF, 0xBE, 0xAD, 0xDE]);
}

#[test]
fn derivation_path_components_are_big_endian() {
    // `docs/APDU.md`: "`m/32'/133'/0'` is encoded as one length byte `0x03`,
    // followed by three big-endian `u32` components." Confirmed by
    // `Bip32Path::from_dpath`, which uses `u32::from_be_bytes`.
    let path = DerivationPath(vec![0x8000_0020, 0x8000_0085, 0x8000_0000]);
    assert_eq!(
        hex::encode(path.to_bytes().unwrap()),
        "03800000208000008580000000"
    );
}

#[test]
fn derivation_path_longer_than_ten_is_rejected() {
    let path = DerivationPath(vec![0; 11]);
    assert_eq!(path.to_bytes(), Err(EncodeError::PathTooLong(11)));
}

// ---------------------------------------------------------------------------
// Golden: PCZT_HEADER
// ---------------------------------------------------------------------------

#[test]
fn golden_header_payload() {
    let payload = header_vector().payload();
    assert_eq!(payload.len(), 30);
    assert_eq!(
        hex::encode(&payload),
        "50435a5401000000050000000a27a726b4d0d6c200a02526008500000000"
    );
}

#[test]
fn golden_header_apdu_bytes() {
    // `docs/APDU.md`: INS 0x52, P1 0x00, P2 0x00, single packet. Lc = 30 = 0x1e.
    let apdu = header_apdu(&header_vector());
    assert_eq!(apdu.cla(), 0xE0);
    assert_eq!(apdu.ins(), 0x52);
    assert_eq!(apdu.p1(), 0x00);
    assert_eq!(apdu.p2(), 0x00);

    let wire = apdu.to_bytes();
    assert_eq!(&wire[..5], &[0xE0, 0x52, 0x00, 0x00, 0x1E]);
    assert_eq!(wire.len(), 35);
}

#[test]
fn header_with_lock_time_is_four_bytes_longer() {
    let mut h = header_vector();
    h.fallback_lock_time = Some(0);
    assert_eq!(h.payload().len(), 34);
    // Tag byte flips from 0 to 1, at offset 4+4+4+4+4 = 20.
    assert_eq!(h.payload()[20], 0x01);
}

// ---------------------------------------------------------------------------
// Golden: PCZT_ORCHARD_ACTION
// ---------------------------------------------------------------------------

#[test]
fn golden_orchard_action_group_layout() {
    let groups =
        shielded_action_groups(&[orchard_action_vector()], Some(&orchard_trailer_vector()))
            .unwrap();

    // count, spend, zip32, output, enc, out_ct, metadata, trailer
    assert_eq!(
        groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
        vec![1, 243, 45, 64, 583, 81, 115, 42]
    );
}

#[test]
fn golden_orchard_spend_packet_bytes() {
    let groups =
        shielded_action_groups(&[orchard_action_vector()], Some(&orchard_trailer_vector()))
            .unwrap();

    let expected = format!(
        "{}{}{}{}{}{}{}{}",
        "01".repeat(32), // cv_net
        "02".repeat(32), // nullifier
        "03".repeat(32), // rk
        "04".repeat(43), // spend_recipient
        // spend_value 100_000_000 = 0x05F5E100, little-endian.
        "00e1f50500000000",
        "05".repeat(32), // spend_rho
        "06".repeat(32), // spend_rseed
        "07".repeat(32), // alpha
    );
    assert_eq!(hex::encode(&groups[1]), expected);
}

#[test]
fn golden_orchard_zip32_packet_bytes() {
    let groups =
        shielded_action_groups(&[orchard_action_vector()], Some(&orchard_trailer_vector()))
            .unwrap();

    // seed fingerprint, then `path_len` and three big-endian components:
    // m/32'/133'/0' = 0x80000020, 0x80000085, 0x80000000.
    let expected = format!("{}03800000208000008580000000", "08".repeat(32));
    assert_eq!(hex::encode(&groups[2]), expected);
}

#[test]
fn golden_orchard_ciphertext_groups_carry_their_compact_size() {
    let groups =
        shielded_action_groups(&[orchard_action_vector()], Some(&orchard_trailer_vector()))
            .unwrap();

    assert_eq!(&groups[4][..3], &[0xFD, 0x44, 0x02]); // CompactSize(580)
    assert!(groups[4][3..].iter().all(|b| *b == 0x0B));
    assert_eq!(groups[5][0], 0x50); // CompactSize(80)
    assert!(groups[5][1..].iter().all(|b| *b == 0x0C));
}

#[test]
fn golden_orchard_metadata_packet_bytes() {
    let groups =
        shielded_action_groups(&[orchard_action_vector()], Some(&orchard_trailer_vector()))
            .unwrap();

    let expected = format!(
        "{}{}{}{}",
        "0d".repeat(43),
        // value 90_000_000 = 0x055D4A80, little-endian.
        "804a5d0500000000",
        "0e".repeat(32),
        "0f".repeat(32),
    );
    assert_eq!(hex::encode(&groups[6]), expected);
    assert_eq!(groups[6].len(), 115);
}

#[test]
fn golden_orchard_trailer_packet_bytes() {
    let groups =
        shielded_action_groups(&[orchard_action_vector()], Some(&orchard_trailer_vector()))
            .unwrap();

    let expected = format!(
        "{}{}{}{}",
        "03",               // flags
        "8096980000000000", // magnitude 10_000_000 = 0x00989680, LE
        "00",               // sign: 0 = positive
        "10".repeat(32),    // anchor
    );
    assert_eq!(hex::encode(&groups[7]), expected);
}

#[test]
fn value_sum_sign_byte_is_one_when_negative() {
    // `finish_orchard_value_sum_sign`: byte 0 is `+magnitude`, byte 1 is
    // `-magnitude`.
    let t = BundleTrailerRecord {
        flags: 0x00,
        value_sum: -10_000_000,
        anchor: [0x00; 32],
    };
    let p = t.payload().unwrap();
    assert_eq!(&p[1..9], &10_000_000u64.to_le_bytes());
    assert_eq!(p[9], 0x01);
}

#[test]
fn value_sum_of_i64_min_is_rejected() {
    // The device converts the magnitude back with `i64::try_from`, so
    // `-(i64::MIN)` has no representable magnitude.
    let t = BundleTrailerRecord {
        flags: 0x00,
        value_sum: i64::MIN,
        anchor: [0x00; 32],
    };
    assert!(matches!(
        t.payload(),
        Err(EncodeError::ValueSumOutOfRange(_))
    ));
}

#[test]
fn golden_orchard_command_packet_sequence() {
    let apdus = shielded_action_apdus(
        ShieldedPool::Orchard,
        &[orchard_action_vector()],
        Some(&orchard_trailer_vector()),
        Finish::Finished,
    )
    .unwrap();

    // Groups [1, 243, 45, 64, 583, 81, 115, 42]; only the 583-byte
    // `enc_ciphertext` group spans packets, as 255 + 255 + 73.
    assert_eq!(
        apdus.iter().map(|a| a.data().len()).collect::<Vec<_>>(),
        vec![1, 243, 45, 64, 255, 255, 73, 81, 115, 42]
    );
    assert_eq!(
        apdus.iter().map(|a| a.p1()).collect::<Vec<_>>(),
        vec![
            p1::FIRST,
            p1::NEXT,
            p1::NEXT,
            p1::NEXT,
            p1::NEXT,
            p1::NEXT,
            p1::NEXT,
            p1::NEXT,
            p1::NEXT,
            p1::LAST
        ]
    );
    let p2s: Vec<u8> = apdus.iter().map(|a| a.p2()).collect();
    assert!(p2s[..9].iter().all(|p| *p == p2::PCZT_CONTINUE));
    assert_eq!(p2s[9], p2::PCZT_FINISHED);
    assert!(apdus.iter().all(|a| a.ins() == 0x56));
}

/// Every packet that declares a destination account is reported at its
/// position in the whole stream, across both bundles, and only those: the
/// session marks the account check on exactly that packet.
#[test]
fn the_stream_reports_each_packet_that_declares_an_account() {
    /// The account the first Orchard action declares.
    const ORCHARD_DECLARED_ACCOUNT: u32 = 3;
    /// The account the Ironwood action declares.
    const IRONWOOD_DECLARED_ACCOUNT: u32 = 7;

    let mut declaring = orchard_action_vector();
    declaring.extension = Some(OutputExtension::DestinationAccount(
        ORCHARD_DECLARED_ACCOUNT,
    ));
    let mut ironwood = orchard_action_vector();
    ironwood.note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
    ironwood.extension = Some(OutputExtension::DestinationAccount(
        IRONWOOD_DECLARED_ACCOUNT,
    ));
    let plan = StreamPlan::new(
        header_vector(),
        Vec::new(),
        Vec::new(),
        vec![declaring, orchard_action_vector()],
        Some(orchard_trailer_vector()),
        Some(vec![ironwood]),
        Some(orchard_trailer_vector()),
    );

    let (apdus, declarations) = plan.to_apdus_declaring().unwrap();
    assert_eq!(apdus, plan.to_apdus().unwrap());
    assert_eq!(
        declarations.iter().map(|d| d.account).collect::<Vec<_>>(),
        vec![ORCHARD_DECLARED_ACCOUNT, IRONWOOD_DECLARED_ACCOUNT]
    );
    for declaration in &declarations {
        let mut entry = vec![OUTPUT_EXTENSION_ACCOUNT, OUTPUT_EXTENSION_ACCOUNT_LEN];
        entry.extend_from_slice(&declaration.account.to_le_bytes());
        assert!(
            apdus[declaration.packet].data().ends_with(&entry),
            "{declaration:?}"
        );
    }
    assert_eq!(
        apdus[declarations[0].packet].ins(),
        Ins::PcztOrchardAction.code()
    );
    assert_eq!(
        apdus[declarations[1].packet].ins(),
        Ins::PcztIronwoodAction.code()
    );

    // A plan that declares nothing reports nothing.
    let plain = StreamPlan::new(
        header_vector(),
        Vec::new(),
        Vec::new(),
        vec![orchard_action_vector()],
        Some(orchard_trailer_vector()),
        None,
        None,
    );
    assert!(plain.to_apdus_declaring().unwrap().1.is_empty());
}

#[test]
fn empty_orchard_bundle_is_a_single_count_packet() {
    // "This command is still sent when a transaction has no Orchard actions.
    // In that case its payload is only the CompactSize action count `0`."
    let apdus = shielded_action_apdus(ShieldedPool::Orchard, &[], None, Finish::Finished).unwrap();
    assert_eq!(apdus.len(), 1);
    assert_eq!(apdus[0].data(), [0x00]);
}

#[test]
fn ironwood_note_plaintext_version_makes_metadata_116_bytes() {
    let mut action = orchard_action_vector();
    action.note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
    let groups = shielded_action_groups(&[action], Some(&orchard_trailer_vector())).unwrap();
    assert_eq!(groups[6].len(), 116);
    assert_eq!(*groups[6].last().unwrap(), 0x03);
}

/// The account an Ironwood action is declared to in the golden tail below.
const GOLDEN_DECLARED_ACCOUNT: u32 = 3;
/// Filler for the Sapling receiver in the golden user address tail below.
const GOLDEN_SAPLING_FILL: u8 = 0x33;

/// On an Ironwood action the extension block follows the
/// `notePlaintextVersion` byte: `parse_ironwood_output_metadata` reads the
/// version byte from a packet longer than 115 bytes, then hands the rest to
/// `parse_output_extensions` as `tag u8 · len u8 · value[len]`.
#[test]
fn an_ironwood_extension_follows_the_note_plaintext_version_byte() {
    let plain = {
        let mut action = orchard_action_vector();
        action.note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
        shielded_action_groups(&[action], Some(&orchard_trailer_vector())).unwrap()[6].clone()
    };
    let metadata = |extension: OutputExtension| {
        let mut action = orchard_action_vector();
        action.note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
        action.extension = Some(extension);
        shielded_action_groups(&[action], Some(&orchard_trailer_vector())).unwrap()[6].clone()
    };
    // The version byte is the 116th; the tail starts with it.
    let tail_at = plain.len() - 1;

    // Tag 0x01: version 0x03, tag 0x01, length 4, the account index LE.
    let declared = metadata(OutputExtension::DestinationAccount(GOLDEN_DECLARED_ACCOUNT));
    assert_eq!(declared[..tail_at], plain[..tail_at]);
    assert_eq!(
        declared[tail_at..],
        [0x03, 0x01, 0x04, 0x03, 0x00, 0x00, 0x00]
    );

    // Tag 0x02: version 0x03, tag 0x02, length 44, then the Sapling receiver
    // as typecode 0x02 and its 43 bytes.
    let receivers = UserAddressReceivers::new(
        PaidOutputKind::Shielded,
        vec![UserAddressReceiver::Sapling(
            [GOLDEN_SAPLING_FILL; UA_SHIELDED_RECEIVER_LEN],
        )],
    )
    .expect("allowed");
    let user_address = metadata(OutputExtension::UserAddress(receivers));
    assert_eq!(user_address[..tail_at], plain[..tail_at]);
    assert_eq!(
        user_address[tail_at..],
        [&[0x03, 0x02, 0x2C, 0x02][..], &[0x33; 43][..]].concat()
    );
}

/// The output metadata packet of an Orchard action, the 115 bytes of its
/// fields, is followed by the extension block: an output declared to
/// another account that also carries the user address the user entered sends
/// the declaration, then the user address. `parse_output_extensions` reads
/// both, in either order, from v3.11.3.
#[test]
fn a_user_address_follows_the_declaration_it_is_paired_with() {
    let plain = shielded_action_groups(&[orchard_action_vector()], Some(&orchard_trailer_vector()))
        .unwrap()[6]
        .clone();
    let receivers = UserAddressReceivers::new(
        PaidOutputKind::Shielded,
        vec![UserAddressReceiver::Sapling(
            [GOLDEN_SAPLING_FILL; UA_SHIELDED_RECEIVER_LEN],
        )],
    )
    .expect("allowed");
    let paired = |note_plaintext_version: Option<u8>| {
        let mut action = orchard_action_vector();
        action.note_plaintext_version = note_plaintext_version;
        action.extension = Some(OutputExtension::DestinationAccount(GOLDEN_DECLARED_ACCOUNT));
        action.paired_user_address = Some(receivers.clone());
        shielded_action_groups(&[action], Some(&orchard_trailer_vector())).unwrap()[6].clone()
    };
    // Tag 0x01, length 4, the account index LE; then tag 0x02, length 44,
    // the Sapling receiver as typecode 0x02 and its 43 bytes.
    let block = [
        &[0x01, 0x04, 0x03, 0x00, 0x00, 0x00][..],
        &[0x02, 0x2C, 0x02][..],
        &[0x33; 43][..],
    ]
    .concat();

    let orchard = paired(None);
    assert_eq!(orchard[..plain.len()], plain[..]);
    assert_eq!(orchard[plain.len()..], block[..]);

    // On Ironwood the block follows the version byte.
    let ironwood = paired(Some(NOTE_VERSION_IRONWOOD));
    assert_eq!(ironwood[..plain.len()], plain[..]);
    assert_eq!(
        ironwood[plain.len()..],
        [&[NOTE_VERSION_IRONWOOD][..], &block[..]].concat()[..]
    );
}

/// Filler for the transparent receiver of the largest shielded user address.
const LARGEST_P2PKH_FILL: u8 = 0x66;
/// An account index for the redaction test below.
const REDACTION_DECLARED_ACCOUNT: u32 = 7;

/// The largest user address value beside a shielded output: one transparent
/// receiver and the Sapling one.
fn largest_shielded_user_address() -> UserAddressReceivers {
    UserAddressReceivers::new(
        PaidOutputKind::Shielded,
        vec![
            UserAddressReceiver::P2pkh([LARGEST_P2PKH_FILL; UA_TRANSPARENT_RECEIVER_LEN]),
            UserAddressReceiver::Sapling([GOLDEN_SAPLING_FILL; UA_SHIELDED_RECEIVER_LEN]),
        ],
    )
    .expect("allowed")
}

/// The output metadata packet holds `rseed` and `rcv`, so it is allocated at
/// its final length and never grows: a `Vec` that regrows frees an allocation
/// holding both without wiping it. Growth at least doubles the capacity, so a
/// packet whose capacity equals its length was never regrown.
#[test]
fn the_output_metadata_packet_never_grows_past_its_allocation() {
    for note_plaintext_version in [None, Some(NOTE_VERSION_IRONWOOD)] {
        for extension in [
            None,
            Some(OutputExtension::DestinationAccount(
                MAX_DECLARED_ACCOUNT_INDEX,
            )),
            Some(OutputExtension::UserAddress(largest_shielded_user_address())),
        ] {
            let mut action = orchard_action_vector();
            action.note_plaintext_version = note_plaintext_version;
            action.extension = extension.clone();
            let meta = super::output_metadata(&action);
            assert_eq!(
                meta.capacity(),
                meta.len(),
                "{note_plaintext_version:?} {extension:?}"
            );
            let groups =
                shielded_action_groups(&[action], Some(&orchard_trailer_vector())).unwrap();
            assert_eq!(groups[6], meta);
            assert_eq!(groups[6].capacity(), groups[6].len());
        }

        // The largest block: a declaration, then the largest user address.
        let mut action = orchard_action_vector();
        action.note_plaintext_version = note_plaintext_version;
        action.extension = Some(OutputExtension::DestinationAccount(
            MAX_DECLARED_ACCOUNT_INDEX,
        ));
        action.paired_user_address = Some(largest_shielded_user_address());
        let meta = super::output_metadata(&action);
        assert_eq!(meta.capacity(), meta.len(), "{note_plaintext_version:?}");
    }
}

/// The transparent `bip32_derivation` packet is reserved for the user address
/// before the receivers are written, so it does not regrow with them in it.
#[test]
fn the_transparent_user_address_packet_never_grows_with_the_receivers_in_it() {
    let largest = UserAddressReceivers::new(
        PaidOutputKind::Transparent,
        vec![
            UserAddressReceiver::Sapling([GOLDEN_SAPLING_FILL; UA_SHIELDED_RECEIVER_LEN]),
            UserAddressReceiver::Orchard([USER_ADDRESS_RECEIVER_FILL; UA_SHIELDED_RECEIVER_LEN]),
        ],
    )
    .expect("allowed");
    let output = TransparentOutputRecord::new(USER_ADDRESS_OUTPUT_VALUE, p2pkh_script(), None)
        .with_user_address(largest)
        .expect("an external output");
    let groups = transparent_output_groups(&[output]).unwrap();
    let deriv = &groups[3];
    assert_eq!(deriv.capacity(), deriv.len());
}

/// The output extension and the kept user address are redacted in the
/// record's `Debug` form: the chain publishes neither, and their presence
/// alone tells a payment from change.
#[test]
fn a_shielded_action_record_redacts_its_output_extension_in_debug() {
    let mut declared = orchard_action_vector();
    declared.extension = Some(OutputExtension::DestinationAccount(
        REDACTION_DECLARED_ACCOUNT,
    ));
    declared.declared_user_address = Some(largest_shielded_user_address());
    let shown = format!("{declared:?}");
    assert!(shown.contains("extension: \"[redacted]\""), "{shown}");
    assert!(
        shown.contains("declared_user_address: \"[redacted]\""),
        "{shown}"
    );
    let mut paired = orchard_action_vector();
    paired.extension = Some(OutputExtension::DestinationAccount(
        REDACTION_DECLARED_ACCOUNT,
    ));
    paired.declared_scope = Some(DeclaredScope(orchard::keys::Scope::External));
    paired.paired_user_address = Some(largest_shielded_user_address());
    let shown_paired = format!("{paired:?}");
    assert!(
        shown_paired.contains("paired_user_address: \"[redacted]\""),
        "{shown_paired}"
    );
    assert!(
        shown_paired.contains("declared_scope: \"[redacted]\""),
        "{shown_paired}"
    );
    for leaked in ["DestinationAccount", "UserAddress"] {
        assert!(!shown.contains(leaked), "{leaked} leaked into {shown}");
    }

    // Presence is not shown either: each record reads as one without.
    let mut paying = orchard_action_vector();
    paying.extension = Some(OutputExtension::UserAddress(largest_shielded_user_address()));
    let plain = format!("{:?}", orchard_action_vector());
    assert_eq!(shown, plain);
    assert_eq!(shown_paired, plain);
    assert_eq!(format!("{paying:?}"), plain);
}

/// The action record's `Debug` form publishes what the chain publishes and
/// nothing that opens or links it: `alpha`, `rcv`, both `rseed`s, both
/// addresses and the ciphertexts are redacted.
#[test]
fn a_shielded_action_record_redacts_its_secrets_in_debug() {
    let shown = format!("{:?}", orchard_action_vector());

    // Shown: what the chain publishes — cv_net (1), nullifier (2), rk (3),
    // cmx (9), ephemeral_key (10) — and the derivation path.
    for public in [
        "[1, 1, 1",
        "[2, 2, 2",
        "[3, 3, 3",
        "[9, 9, 9",
        "[10, 10, 10",
    ] {
        assert!(
            shown.contains(public),
            "{public} should be shown in {shown}"
        );
    }
    assert!(shown.contains("2147483680"), "the derivation path is shown");

    // Redacted: spend_recipient (4), spend_rho (5), spend_rseed (6), alpha
    // (7), the seed fingerprint (8), the ciphertexts (11, 12), recipient
    // (13), rseed (14), rcv (15), and both values.
    for secret in [
        "[4, 4", "[5, 5", "[6, 6", "[7, 7", "[8, 8", "[11, 11", "[12, 12", "[13, 13", "[14, 14",
        "[15, 15",
    ] {
        assert!(!shown.contains(secret), "{secret} leaked into {shown}");
    }
    assert!(
        !shown.contains("100000000") && !shown.contains("90000000"),
        "the values are not published by the chain: {shown}"
    );
    assert!(shown.contains("alpha: \"[redacted]\""));
    assert!(shown.contains("spend_rho: \"[redacted]\""));
    assert!(shown.contains("spend_value: \"[redacted]\""));
    assert!(shown.contains("seed_fingerprint: \"[redacted]\""));
    assert!(shown.contains("enc_ciphertext: [redacted; 580 bytes]"));

    // And an APDU built from it shows only its data length.
    let apdus = shielded_action_apdus(
        ShieldedPool::Orchard,
        &[orchard_action_vector()],
        Some(&orchard_trailer_vector()),
        Finish::Finished,
    )
    .unwrap();
    let shown = format!("{:?}", apdus[1]);
    assert!(shown.contains("data: [243 bytes]"), "{shown}");
    assert!(!shown.contains("[7, 7"));

    // And so does the pump step that carries that APDU across the crate
    // boundary, which is the value a transport loop logs.
    let step = crate::session::PumpStep::Send(apdus[1].to_bytes());
    let shown = format!("{step:?}");
    assert_eq!(shown, "Send([248 bytes])");
    assert!(!shown.contains("[7, 7"));
    assert_eq!(
        format!("{:?}", crate::session::PumpStep::AwaitingReply),
        "AwaitingReply"
    );
    assert_eq!(format!("{:?}", crate::session::PumpStep::Done), "Done");
}

// ---------------------------------------------------------------------------
// Transparent records
// ---------------------------------------------------------------------------

#[test]
fn transparent_input_group_layout() {
    let input = TransparentInputRecord {
        prevout_txid: [0x31; 32],
        prevout_index: 1,
        sequence: None,
        value: 50_000,
        script_pubkey: p2pkh_script(),
        sighash_type: SIGHASH_ALL,
        derivation: transparent_derivation(),
    };
    let groups = transparent_input_groups(&[input]).unwrap();

    // count | prevout(36) + sequence tag(1) + value(8) = 45 | 1 + 25 script |
    // sighash(1) + count(1) + pubkey(33) + fingerprint(32) + path(21) = 88
    assert_eq!(
        groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
        vec![1, 45, 26, 88]
    );
    assert_eq!(groups[0], vec![0x01]);
    // prevout_index is little-endian.
    assert_eq!(&groups[1][32..36], &[0x01, 0x00, 0x00, 0x00]);
    // `None` sequence is the bare 0 tag.
    assert_eq!(groups[1][36], 0x00);
    assert_eq!(&groups[1][37..], &50_000u64.to_le_bytes());
    // The script group carries its own CompactSize.
    assert_eq!(groups[2][0], 25);
    // The signing packet, byte for byte: sighash type, entry count, pubkey,
    // fingerprint, then the `Bip32Path` as a count and big-endian components
    // (`docs/PCZT_APDU.md#pczt_transparent_input` @ `22dc385`).
    let mut expected = vec![SIGHASH_ALL, 0x01];
    expected.extend_from_slice(&TEST_PUBKEY);
    expected.extend_from_slice(&[0x22; 32]);
    expected.extend_from_slice(&[
        0x05, 0x80, 0x00, 0x00, 0x2C, 0x80, 0x00, 0x00, 0x85, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    assert_eq!(groups[3], expected);
}

#[test]
fn transparent_input_with_explicit_sequence_is_four_bytes_longer() {
    let input = TransparentInputRecord {
        prevout_txid: [0x31; 32],
        prevout_index: 0,
        sequence: Some(0xFFFF_FFFE),
        value: 1,
        script_pubkey: p2pkh_script(),
        sighash_type: SIGHASH_ALL,
        derivation: transparent_derivation(),
    };
    let groups = transparent_input_groups(&[input]).unwrap();
    assert_eq!(groups[1].len(), 49);
    assert_eq!(groups[1][36], 0x01);
    assert_eq!(&groups[1][37..41], &[0xFE, 0xFF, 0xFF, 0xFF]);
}

#[test]
fn transparent_output_without_derivation_ends_in_a_zero_count() {
    let output = TransparentOutputRecord {
        user_address: None,
        value: 42,
        script_pubkey: p2pkh_script(),
        derivation: None,
    };
    let groups = transparent_output_groups(&[output]).unwrap();
    assert_eq!(
        groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
        vec![1, 8, 26, 1]
    );
    assert_eq!(groups[1], 42u64.to_le_bytes().to_vec());
    assert_eq!(groups[3], vec![0x00]);
}

#[test]
fn transparent_output_with_change_derivation() {
    let output = TransparentOutputRecord {
        user_address: None,
        value: 42,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
    };
    let groups = transparent_output_groups(&[output]).unwrap();
    // 1 count + 33 pubkey + 32 fingerprint + 21 path, byte for byte
    // (`docs/PCZT_APDU.md#pczt_transparent_output` @ `22dc385`).
    let mut expected = vec![0x01];
    expected.extend_from_slice(&TEST_PUBKEY);
    expected.extend_from_slice(&[0x22; 32]);
    expected.extend_from_slice(&[
        0x05, 0x80, 0x00, 0x00, 0x2C, 0x80, 0x00, 0x00, 0x85, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    assert_eq!(groups[3].len(), 87);
    assert_eq!(groups[3], expected);
}

#[test]
fn empty_transparent_sections_are_still_sent() {
    // "`PCZT_TRANSPARENT_INPUT` and `PCZT_TRANSPARENT_OUTPUT` are always sent.
    // Use count `0` when either transparent section is empty."
    let inputs = transparent_input_apdus(&[]).unwrap();
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].data(), [0x00]);
    assert_eq!(inputs[0].p2(), p2::PCZT_CONTINUE);

    let outputs = transparent_output_apdus(&[]).unwrap();
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].data(), [0x00]);
}

#[test]
fn a_252_byte_script_still_uses_a_single_byte_compact_size() {
    let input = TransparentInputRecord {
        prevout_txid: [0; 32],
        prevout_index: 0,
        sequence: None,
        value: 0,
        script_pubkey: vec![0x51; MAX_SCRIPT_SIZE],
        sighash_type: SIGHASH_ALL,
        derivation: transparent_derivation(),
    };
    let groups = transparent_input_groups(std::slice::from_ref(&input)).unwrap();
    // 252 = 0xFC, the largest single-byte CompactSize.
    assert_eq!(groups[2][0], 0xFC);
    assert_eq!(groups[2].len(), 253);

    // 253 still fits one packet, which is the point of the 252-byte cap: no
    // transparent script ever spans APDUs, so the device's script state
    // machine only ever needs its single-packet path here.
    let apdus = transparent_input_apdus(&[input]).unwrap();
    assert_eq!(
        apdus.iter().map(|a| a.data().len()).collect::<Vec<_>>(),
        vec![1, 45, 253, 88]
    );
}

/// The transparent records redact the address-bearing fields the same way.
#[test]
fn transparent_records_redact_keys_and_scripts_in_debug() {
    let input = TransparentInputRecord {
        prevout_txid: [0x31; 32],
        prevout_index: 1,
        sequence: None,
        value: 50_000,
        script_pubkey: p2pkh_script(),
        sighash_type: SIGHASH_ALL,
        derivation: transparent_derivation(),
    };
    let shown = format!("{input:?}");
    assert!(
        shown.contains("script_pubkey: [redacted; 25 bytes]"),
        "{shown}"
    );
    assert!(shown.contains("pubkey: \"[redacted]\""), "{shown}");
    assert!(!shown.contains("[33, 33"), "TEST_PUBKEY leaked: {shown}");
    assert!(
        !shown.contains("118, 169, 20"),
        "the script leaked: {shown}"
    );
    assert!(
        !shown.contains("[34, 34") && shown.contains("seed_fingerprint: \"[redacted]\""),
        "the seed fingerprint identifies the wallet: {shown}"
    );
    assert!(
        !shown.contains("[49, 49") && shown.contains("prevout_txid: \"[redacted]\""),
        "the outpoint is one lookup from the address: {shown}"
    );
    assert!(shown.contains("prevout_index: 1"), "{shown}");

    // The user address extension is redacted, and so is whether there is one:
    // an output with it reads as one without.
    let plain = TransparentOutputRecord::new(USER_ADDRESS_OUTPUT_VALUE, p2pkh_script(), None);
    let paying = plain
        .clone()
        .with_user_address(transparent_user_address())
        .expect("an external output");
    let shown = format!("{paying:?}");
    assert!(shown.contains("user_address: \"[redacted]\""), "{shown}");
    for leaked in ["UserAddressReceiver", "Some("] {
        assert!(!shown.contains(leaked), "{leaked} leaked into {shown}");
    }
    assert_eq!(shown, format!("{plain:?}"));
}

/// The value of the transparent output a user address is attached to.
const USER_ADDRESS_OUTPUT_VALUE: u64 = 1;
/// Filler for a receiver of the address the user entered.
const USER_ADDRESS_RECEIVER_FILL: u8 = 0x55;

/// The receivers of a unified address beside a paid transparent receiver.
fn transparent_user_address() -> UserAddressReceivers {
    UserAddressReceivers::new(
        PaidOutputKind::Transparent,
        vec![UserAddressReceiver::Orchard(
            [USER_ADDRESS_RECEIVER_FILL; UA_SHIELDED_RECEIVER_LEN],
        )],
    )
    .expect("allowed")
}

#[test]
fn a_user_address_attaches_to_an_external_transparent_output() {
    let output = TransparentOutputRecord::new(USER_ADDRESS_OUTPUT_VALUE, p2pkh_script(), None)
        .with_user_address(transparent_user_address())
        .expect("an external output");
    assert_eq!(output.user_address(), Some(&transparent_user_address()));
}

/// The app reads no extension after a derivation, which marks change.
#[test]
fn a_change_output_takes_no_user_address() {
    let change = TransparentOutputRecord::new(
        USER_ADDRESS_OUTPUT_VALUE,
        p2pkh_script(),
        Some(transparent_derivation()),
    );
    assert_eq!(
        change.with_user_address(transparent_user_address()),
        Err(TransparentUserAddressError::ChangeOutput)
    );
}

/// Receivers checked for a shielded output may hold a transparent receiver,
/// which the app refuses beside a transparent output.
#[test]
fn receivers_checked_for_a_shielded_output_do_not_attach_to_a_transparent_one() {
    let shielded = UserAddressReceivers::new(
        PaidOutputKind::Shielded,
        vec![UserAddressReceiver::Sapling(
            [USER_ADDRESS_RECEIVER_FILL; UA_SHIELDED_RECEIVER_LEN],
        )],
    )
    .expect("allowed beside a shielded output");
    let output = TransparentOutputRecord::new(USER_ADDRESS_OUTPUT_VALUE, p2pkh_script(), None);
    assert_eq!(
        output.with_user_address(shielded),
        Err(TransparentUserAddressError::NotForTransparentOutput)
    );
}

/// A wiped action record is undeclared: the wipe clears the opening scope
/// with the declaration and both user addresses. The drop-time wipe runs the
/// same per-field wipe over the same fields, `declared_scope` among them.
#[test]
fn a_wiped_action_record_forgets_its_declared_scope() {
    for scope in [
        orchard::keys::Scope::Internal,
        orchard::keys::Scope::External,
    ] {
        let mut record = orchard_action_vector();
        record.extension = Some(OutputExtension::DestinationAccount(
            REDACTION_DECLARED_ACCOUNT,
        ));
        record.declared_scope = Some(DeclaredScope(scope));
        record.paired_user_address = Some(largest_shielded_user_address());

        record.zeroize();
        assert!(record.declared_scope.is_none(), "{scope:?}");
        assert_eq!(record.extension, None, "{scope:?}");
        assert_eq!(record.paired_user_address, None, "{scope:?}");

        // What the drop-time wipe applies to the field on its own.
        let mut field = Some(DeclaredScope(scope));
        field.zeroize();
        assert!(field.is_none(), "{scope:?}");
    }
}

/// A wiped value holds no receiver, which the app refuses beside a
/// transparent output, so it does not attach.
#[test]
fn wiped_receivers_do_not_attach_to_a_transparent_output() {
    let mut wiped = transparent_user_address();
    wiped.zeroize();
    let output = TransparentOutputRecord::new(USER_ADDRESS_OUTPUT_VALUE, p2pkh_script(), None);
    assert_eq!(
        output.with_user_address(wiped),
        Err(TransparentUserAddressError::NotForTransparentOutput)
    );
}

// ---------------------------------------------------------------------------
// Sign / key / version commands
// ---------------------------------------------------------------------------

#[test]
fn sign_commands_are_bare_headers_with_the_index_in_p2() {
    let t = sign_transparent_apdu(3);
    assert_eq!(t.to_bytes(), vec![0xE0, 0x55, 0x00, 0x03, 0x00]);

    let o = sign_shielded_apdu(ShieldedPool::Orchard, 0);
    assert_eq!(o.to_bytes(), vec![0xE0, 0x57, 0x00, 0x00, 0x00]);

    let i = sign_shielded_apdu(ShieldedPool::Ironwood, 9);
    assert_eq!(i.to_bytes(), vec![0xE0, 0x59, 0x00, 0x09, 0x00]);
}

#[test]
fn get_firmware_version_is_a_bare_header() {
    assert_eq!(
        get_firmware_version_apdu().to_bytes(),
        VERSION_APDU.to_vec()
    );
}

#[test]
fn get_ufvk_carries_two_length_prefixed_paths() {
    let orchard = DerivationPath(vec![0x8000_0020, 0x8000_0085, 0x8000_0000]);
    let transparent = DerivationPath(vec![0x8000_002C, 0x8000_0085, 0x8000_0000]);
    let apdu = get_ufvk_apdu(&orchard, &transparent).unwrap();

    assert_eq!(apdu.ins(), 0x50);
    assert_eq!(apdu.p1(), 0x00);
    assert_eq!(apdu.p2(), 0x00);
    assert_eq!(
        hex::encode(apdu.data()),
        "03800000208000008580000000038000002c8000008580000000"
    );
    // Two three-component paths: 2 * (1 + 12).
    assert_eq!(apdu.data().len(), 26);
}

#[test]
fn get_vk_continue_is_empty_with_p1_80() {
    let apdu = get_vk_continue_apdu(p2::VK_UFVK);
    assert_eq!(apdu.to_bytes(), vec![0xE0, 0x50, 0x80, 0x00, 0x00]);
}

#[test]
fn get_shield_addr_display_flag_lives_in_p1() {
    let orchard = DerivationPath(vec![0x8000_0020, 0x8000_0085, 0x8000_0000]);
    let silent = get_orchard_address_apdu(&orchard, false).unwrap();
    assert_eq!(silent.p1(), 0x00);
    assert_eq!(silent.p2(), p2::ADDR_ORCHARD);

    let transparent = DerivationPath(vec![0x8000_002C, 0x8000_0085, 0x8000_0000, 0, 7]);
    let shown = get_unified_address_apdu(&orchard, &transparent, true).unwrap();
    assert_eq!(shown.p1(), 0x01);
    assert_eq!(shown.p2(), p2::ADDR_UNIFIED);
}

/// P1 `0x01` with P2 `0x01` is refused before the APDU exists.
///
/// `handler_get_shielded_addr` @ `22dc385` answers it `WrongP1P2` ahead of the
/// derivation: a raw Orchard receiver has no screen to show.
#[test]
fn a_raw_orchard_receiver_cannot_be_displayed() {
    let orchard = DerivationPath(vec![0x8000_0020, 0x8000_0085, 0x8000_0000]);
    assert_eq!(
        get_orchard_address_apdu(&orchard, true),
        Err(EncodeError::OrchardAddressCannotBeDisplayed),
    );
}

/// The golden `GET_WALLET_PUBLIC_KEY` command for that path.
///
/// `E0 40 00 00 15` then `05` and five big-endian components. `Lc` is `0x15` =
/// 21 = one length byte plus five `u32`s, and P2 is zero because
/// `Instruction::try_from` matches that literal and answers `WrongP1P2`
/// otherwise.
#[test]
fn golden_wallet_public_key_apdu_bytes() {
    let apdu = get_wallet_public_key_apdu(&testnet_identity_path(), false).expect("a path encodes");

    assert_eq!(
        hex::encode(apdu.to_bytes()),
        "e040000015058000002c80000001800000000000000000000000"
    );
    assert_eq!(apdu.p2(), p2::WALLET_PUBLIC_KEY);
}

/// The display flag is P1, exactly as on `GET_SHIELD_ADDR`, and nothing else
/// about the command moves.
#[test]
fn the_wallet_public_key_display_flag_lives_in_p1() {
    let silent = get_wallet_public_key_apdu(&testnet_identity_path(), false).expect("encodes");
    let shown = get_wallet_public_key_apdu(&testnet_identity_path(), true).expect("encodes");

    assert_eq!(silent.p1(), p1::NO_DISPLAY);
    assert_eq!(shown.p1(), p1::DISPLAY);
    assert_eq!(shown.to_bytes()[..4], [0xE0, 0x40, 0x01, 0x00]);
    assert_eq!(silent.data(), shown.data());
}

/// The path length rule is the shared one: eleven components do not encode.
#[test]
fn a_wallet_public_key_path_longer_than_ten_is_rejected() {
    let path = DerivationPath(vec![0x8000_002C; 11]);
    assert_eq!(
        get_wallet_public_key_apdu(&path, false),
        Err(EncodeError::PathTooLong(11))
    );
}

// ---------------------------------------------------------------------------
// Constructor bounds
// ---------------------------------------------------------------------------

#[test]
fn a_derivation_path_of_eleven_components_cannot_be_constructed() {
    assert_eq!(
        DerivationPath::new(vec![0; 11]),
        Err(EncodeError::PathTooLong(11))
    );
    let path = DerivationPath::new(vec![0x8000_0020; 3]).expect("three components");
    assert_eq!(path.components(), &[0x8000_0020; 3]);
}

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

/// A value from each width class of the CompactSize encoding.
/// One value from each `CompactSize` width. The widest is expressible only
/// where `usize` is wider than 32 bits, so it is filtered rather than assumed.
fn arb_compact_size_value() -> impl Strategy<Value = usize> {
    prop_oneof![
        0u64..=252,
        253u64..=0xFFFF,
        0x1_0000u64..=0xFFFF_FFFF,
        0x1_0000_0000u64..=u64::MAX,
    ]
    .prop_filter_map("value fits in usize", |n| usize::try_from(n).ok())
}

/// A ZIP 32 account index the destination-account extension may carry.
fn arb_declared_account() -> impl Strategy<Value = u32> {
    0u32..=MAX_DECLARED_ACCOUNT_INDEX
}

/// The receivers a shielded output's user address may carry: at most one
/// transparent receiver, and the Sapling one or not.
fn arb_shielded_user_address() -> impl Strategy<Value = UserAddressReceivers> {
    let transparent = prop_oneof![
        Just(None),
        any::<[u8; UA_TRANSPARENT_RECEIVER_LEN]>()
            .prop_map(|h| Some(UserAddressReceiver::P2pkh(h))),
        any::<[u8; UA_TRANSPARENT_RECEIVER_LEN]>().prop_map(|h| Some(UserAddressReceiver::P2sh(h))),
    ];
    let sapling = proptest::option::of(
        proptest::collection::vec(any::<u8>(), UA_SHIELDED_RECEIVER_LEN).prop_map(|bytes| {
            UserAddressReceiver::Sapling(bytes.try_into().expect("the receiver length"))
        }),
    );
    (transparent, sapling).prop_map(|(transparent, sapling)| {
        UserAddressReceivers::new(
            PaidOutputKind::Shielded,
            transparent.into_iter().chain(sapling).collect(),
        )
        .expect("ascending, and allowed beside a shielded output")
    })
}

/// `parse_output_extensions`: `tag u8 · len u8 · value[len]` entries to the
/// end of the block, as `(tag, value)`; `None` for a block cut short.
fn parse_extension_block(mut block: &[u8]) -> Option<Vec<(u8, Vec<u8>)>> {
    let mut entries = Vec::new();
    while let [tag, len, rest @ ..] = block {
        let len = usize::from(*len);
        let value = rest.get(..len)?;
        entries.push((*tag, value.to_vec()));
        block = &rest[len..];
    }
    block.is_empty().then_some(entries)
}

proptest! {
    /// A declaration with its user address encodes as an extension block the
    /// app's grammar reads back entry for entry: the declaration, then the
    /// user address, each with the length it announces.
    #[test]
    fn a_paired_extension_block_reads_back_as_its_two_entries(
        account in arb_declared_account(),
        receivers in arb_shielded_user_address(),
        ironwood in any::<bool>(),
    ) {
        let mut action = orchard_action_vector();
        if ironwood {
            action.note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
        }
        action.extension = Some(OutputExtension::DestinationAccount(account));
        action.paired_user_address = Some(receivers.clone());
        let meta = super::output_metadata(&action);

        let fields = orchard_action_vector();
        let fixed = super::output_metadata(&fields).len() + usize::from(ironwood);
        let entries = parse_extension_block(&meta[fixed..]).expect("whole entries");
        let user_address: Vec<u8> = receivers
            .receivers()
            .iter()
            .flat_map(|r| core::iter::once(r.typecode()).chain(r.bytes().iter().copied()))
            .collect();
        prop_assert_eq!(
            entries,
            vec![
                (OUTPUT_EXTENSION_ACCOUNT, account.to_le_bytes().to_vec()),
                (OUTPUT_EXTENSION_USER_ADDRESS, user_address),
            ]
        );
    }

    /// `write_compact_size` round-trips through `zcash_encoding::CompactSize`,
    /// the reader the firmware's PCZT parser uses, in width and value — and
    /// that reader refuses everything above its 32 MiB consensus bound, so no
    /// larger size can reach the device.
    #[test]
    fn compact_size_matches_the_reference_reader(n in arb_compact_size_value()) {
        let mut enc = Vec::new();
        write_compact_size(&mut enc, n);
        let width = match n {
            0..=252 => 1,
            253..=0xFFFF => 3,
            0x1_0000..=0xFFFF_FFFF => 5,
            _ => 9,
        };
        prop_assert_eq!(enc.len(), width);

        let announced = u64::try_from(n).expect("usize fits in u64");
        let read = zcash_encoding::CompactSize::read(enc.as_slice());
        if announced <= u64::from(zcash_encoding::MAX_COMPACT_SIZE) {
            prop_assert_eq!(read.ok(), Some(announced));
        } else {
            prop_assert!(read.is_err(), "the reference accepted {n}");
        }
    }
}

/// The width boundaries by hand, since the strategy above samples them
/// rarely: the largest value of each width and the first of the next.
#[test]
fn compact_size_widths_at_the_boundaries() {
    let enc = |n: usize| {
        let mut v = Vec::new();
        write_compact_size(&mut v, n);
        v
    };
    assert_eq!(enc(0xFFFF), vec![0xFD, 0xFF, 0xFF]);
    assert_eq!(enc(0x1_0000), vec![0xFE, 0x00, 0x00, 0x01, 0x00]);
    assert_eq!(enc(0xFFFF_FFFF), vec![0xFE, 0xFF, 0xFF, 0xFF, 0xFF]);
    // The nine-byte width exists only where `usize` is wider than 32 bits.
    if let Ok(n) = usize::try_from(0x1_0000_0000u64) {
        assert_eq!(
            enc(n),
            vec![0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
        );
    }
    for n in [0xFFFFu64, 0x1_0000, 0x0200_0000] {
        let n = usize::try_from(n).expect("under 2^32");
        assert_eq!(
            zcash_encoding::CompactSize::read(enc(n).as_slice()).ok(),
            u64::try_from(n).ok()
        );
    }
    assert!(zcash_encoding::CompactSize::read(enc(0x0200_0001).as_slice()).is_err());
}
