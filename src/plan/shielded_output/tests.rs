use orchard::{
    builder::{Builder, BundleType},
    keys::{FullViewingKey, Scope, SpendingKey},
    note::{RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
    Anchor, Note, NOTE_COMMITMENT_TREE_DEPTH,
};
use rand::{
    rand_core::UnwrapErr,
    rngs::{StdRng, SysRng},
    SeedableRng,
};
use zcash_address::unified::{self, Encoding, Revision};

use crate::{
    limits::Network,
    plan::{convert_bundle, OutputSelection, UserAddressRefusal},
    test_support::orchard_action_vector,
    viewing::{OtherAccount, OtherAccountError, MEMO_SIZE},
};

use super::*;

/// Value of a test note, distinct from a dummy.
const VALUE: u64 = 5_000;

/// Encoding of a valid, fixture-only Orchard spending key.
const TEST_KEY: [u8; 32] = [3; 32];

/// Seed for the account-classification fixture and its sibling ZIP 32 key.
const ACCOUNT_FIXTURE_SEED: [u8; 32] = [0x34; 32];

/// A printable memo to distinguish reviewed payments from empty memos.
const MEMO: [u8; MEMO_SIZE] = [b'm'; MEMO_SIZE];

/// Position of the external zero-valued payment with an empty memo in the fixture.
const EMPTY_MEMO_PAYMENT: usize = 4;

/// Position of the internal zero-valued output with an empty memo in the fixture.
const EMPTY_MEMO_CHANGE: usize = 5;

#[test]
fn sibling_scope_and_sender_recovery_are_independent() {
    let sibling_id = AccountId::try_from(1).unwrap();
    let source = FullViewingKey::from(&SpendingKey::from_bytes(TEST_KEY).unwrap());
    let sibling = FullViewingKey::from(
        &SpendingKey::from_zip32_seed(&ACCOUNT_FIXTURE_SEED, Network::Main.coin_type(), sibling_id)
            .unwrap(),
    );
    let sibling_account = OtherAccount::new(sibling_id, sibling.clone()).unwrap();
    let source_keys = AccountViewingKeys::from_orchard_fvk(source.clone());
    let keys = source_keys
        .clone()
        .with_other_accounts(vec![sibling_account.clone(), sibling_account.clone()])
        .unwrap();
    assert_eq!(
        keys,
        source_keys
            .clone()
            .with_other_accounts(vec![sibling_account.clone()])
            .unwrap()
    );
    for conflict in [
        OtherAccount::new(sibling_id, source.clone()).unwrap(),
        OtherAccount::new(AccountId::ZERO, sibling.clone()).unwrap(),
    ] {
        let account = conflict.account();
        assert_eq!(
            source_keys
                .clone()
                .with_other_accounts(vec![sibling_account.clone(), conflict]),
            Err(OtherAccountError::ConflictingMapping { account })
        );
    }
    let version = BundleVersion::orchard_v2();
    let mut builder = Builder::new(
        BundleType::DEFAULT,
        version,
        version.default_flags(),
        Anchor::empty_tree(),
    )
    .unwrap();
    let cases = [
        (Scope::Internal, None),
        (Scope::External, Some(source.to_ovk(Scope::External))),
    ];
    for (scope, ovk) in &cases {
        builder
            .add_output(
                ovk.clone(),
                sibling.address_at(0u32, *scope),
                NoteValue::from_raw(VALUE),
                MEMO,
            )
            .unwrap();
    }
    let empty_memo = [0; MEMO_SIZE];
    let zero_cases = [
        (
            Scope::External,
            None,
            empty_memo,
            Review::UnreviewedPayment,
            Review::UnreviewedPayment,
        ),
        (
            Scope::Internal,
            None,
            empty_memo,
            Review::Dummy,
            Review::Dummy,
        ),
        (
            Scope::Internal,
            None,
            MEMO,
            Review::UnreviewedPayment,
            Review::UnreviewedPayment,
        ),
        (
            Scope::Internal,
            Some(source.to_ovk(Scope::External)),
            empty_memo,
            Review::Displayed(Some(MemoDisplay::Empty)),
            Review::UnreviewedPayment,
        ),
    ];
    for (scope, ovk, memo, _, _) in &zero_cases {
        builder
            .add_output(
                ovk.clone(),
                sibling.address_at(0u32, *scope),
                NoteValue::ZERO,
                *memo,
            )
            .unwrap();
    }
    let nonzero_outputs = cases.len();
    let (mut bundle, metadata) = builder
        .build_for_pczt(&mut StdRng::from_seed(ACCOUNT_FIXTURE_SEED))
        .unwrap();
    for (position, (scope, ovk)) in cases.into_iter().enumerate() {
        let section = Section::Orchard;
        let index = metadata.output_action_index(position).unwrap();
        let action = &bundle.actions()[index];
        let output = ShieldedOutput::classify(action, version, Some(&keys), section, index)
            .expect("the sibling key authenticates the full output");
        let opened = output.other_account().expect("sibling opening");
        assert_eq!(opened.account, sibling_id);
        assert_eq!(opened.scope, scope);
        assert_eq!(opened.memo, MemoDisplay::Text(MEMO_SIZE));
        assert_eq!(opened.outgoing, ovk.map(|_| MemoDisplay::Text(MEMO_SIZE)));
        for (version, policy, supports_declaration) in [
            ((3, 9, 4), ShieldedOutputPolicy::Legacy, false),
            ((3, 11, 0), ShieldedOutputPolicy::Legacy, true),
            ((3, 12, 0), ShieldedOutputPolicy::AuthenticatedChange, true),
        ] {
            let bounds = crate::limits::DeviceCaps::from_version(version.0, version.1, version.2)
                .bounds()
                .unwrap();
            let selection = OutputSelection {
                review: policy,
                extensions: bounds.output_extension_support(),
                spending_account: None,
            };
            let wire = orchard_action_vector();
            let unbound = selection
                .select_shielded_extension(wire.clone(), output, None, section, index)
                .unwrap();
            assert!(unbound.extension().is_none());
            let fallback = opened.outgoing.map_or(Review::DeclaredUnreadable, |memo| {
                Review::Displayed(Some(memo))
            });
            assert!(output.review(policy) == fallback);

            let paired = OutputSelection {
                spending_account: Some(AccountId::ZERO),
                ..selection
            };
            let record = paired
                .select_shielded_extension(wire.clone(), output, None, section, index)
                .unwrap();
            let destination = record
                .extension()
                .and_then(|extension| extension.destination_account());
            assert_eq!(
                destination,
                supports_declaration.then_some(u32::from(sibling_id))
            );
            if supports_declaration {
                assert!(
                    output.review_with_declaration(policy, destination)
                        == Review::Displayed(Some(opened.memo))
                );
                assert_eq!(
                    OutputSelection {
                        spending_account: Some(sibling_id),
                        ..selection
                    }
                    .select_shielded_extension(wire, output, None, section, index)
                    .unwrap_err(),
                    PlanError::DeclaredAccountIsSpent {
                        section,
                        index,
                        account: sibling_id,
                    }
                );
            }
        }
        assert_eq!(format!("{output:?}"), "ShieldedOutput([redacted])");
        assert_eq!(
            ShieldedOutput::classify(
                action,
                BundleVersion::ironwood_v3(),
                Some(&keys),
                section,
                index,
            ),
            Err(PlanError::UndecryptableOutput { section, index }),
        );
    }
    for (position, (_, _, _, legacy, authenticated)) in zero_cases.into_iter().enumerate() {
        let index = metadata
            .output_action_index(nonzero_outputs + position)
            .unwrap();
        let output = ShieldedOutput::classify(
            &bundle.actions()[index],
            version,
            Some(&keys),
            Section::Orchard,
            index,
        )
        .unwrap();
        assert!(
            output.other_account().is_none(),
            "zero outputs are never declared"
        );
        assert!(output.review(ShieldedOutputPolicy::Legacy) == legacy);
        assert!(output.review(ShieldedOutputPolicy::AuthenticatedChange) == authenticated);
    }

    // The internal empty memo without outgoing recovery identifies a payment
    // once a matching user address is present.
    let internal_empty = metadata.output_action_index(nonzero_outputs + 1).unwrap();
    let address = unified::Address::try_from_items(
        Revision::R0,
        vec![unified::Uitem::Data(unified::Receiver::Orchard(
            sibling
                .address_at(0u32, Scope::Internal)
                .to_raw_address_bytes(),
        ))],
    )
    .unwrap()
    .encode(&Network::Main.network_type());
    bundle
        .update_with(|mut updater| {
            updater.update_action_with(internal_empty, |mut action| {
                action.set_output_user_address(address);
                Ok(())
            })
        })
        .unwrap();
    let output = ShieldedOutput::classify(
        &bundle.actions()[internal_empty],
        version,
        Some(&keys),
        Section::Orchard,
        internal_empty,
    )
    .unwrap();
    assert!(output.other_account().is_none());
    assert!(output.review(ShieldedOutputPolicy::Legacy) == Review::UnreviewedPayment);
    assert!(output.review(ShieldedOutputPolicy::AuthenticatedChange) == Review::UnreviewedPayment);
}

#[test]
fn review_policy_projects_real_output_classifications_in_both_domains() {
    let mut rng = UnwrapErr(SysRng);
    let fvk = FullViewingKey::from(&SpendingKey::from_bytes(TEST_KEY).unwrap());
    let keys = AccountViewingKeys::from_orchard_fvk(fvk.clone());
    let unrelated_keys = AccountViewingKeys::from_orchard_fvk(FullViewingKey::from(
        &SpendingKey::from_zip32_seed(
            &ACCOUNT_FIXTURE_SEED,
            Network::Main.coin_type(),
            AccountId::ZERO,
        )
        .unwrap(),
    ));

    for (version, other_domain, section) in [
        (
            BundleVersion::orchard_v2(),
            BundleVersion::ironwood_v3(),
            Section::Orchard,
        ),
        (
            BundleVersion::ironwood_v3(),
            BundleVersion::orchard_v2(),
            Section::Ironwood,
        ),
    ] {
        let anchor = Anchor::empty_tree();
        let mut builder = Builder::new(
            BundleType::DEFAULT,
            version,
            version.default_flags(),
            anchor,
        )
        .unwrap();
        for (scope, value, memo, with_sender_ovk) in [
            (Scope::Internal, NoteValue::from_raw(VALUE), MEMO, false),
            (Scope::External, NoteValue::from_raw(VALUE), MEMO, true),
            (Scope::Internal, NoteValue::ZERO, MEMO, false),
            (Scope::External, NoteValue::ZERO, MEMO, true),
            (Scope::External, NoteValue::ZERO, [0; MEMO_SIZE], true),
            (Scope::Internal, NoteValue::ZERO, [0; MEMO_SIZE], false),
            (Scope::Internal, NoteValue::ZERO, [0; MEMO_SIZE], true),
        ] {
            builder
                .add_output(
                    with_sender_ovk.then(|| fvk.to_ovk(Scope::External)),
                    fvk.address_at(0u32, scope),
                    value,
                    memo,
                )
                .unwrap();
        }
        let (mut bundle, metadata) = builder.build_for_pczt(&mut rng).unwrap();
        let displayed_text = Review::Displayed(Some(MemoDisplay::Text(MEMO_SIZE)));
        for (output_index, (zero, legacy, authenticated)) in [
            (false, Review::Change, Review::Change),
            (false, displayed_text, displayed_text),
            (true, Review::Change, Review::UnreviewedPayment),
            (true, displayed_text, Review::UnreviewedPayment),
            (
                true,
                Review::Displayed(Some(MemoDisplay::Empty)),
                Review::UnreviewedPayment,
            ),
            (true, Review::Change, Review::Dummy),
            (true, Review::Change, Review::UnreviewedPayment),
        ]
        .into_iter()
        .enumerate()
        {
            let index = metadata.output_action_index(output_index).unwrap();
            let action = &bundle.actions()[index];
            let classified = ShieldedOutput::classify(
                action,
                *bundle.bundle_version(),
                Some(&keys),
                section,
                index,
            )
            .unwrap();
            assert!(classified.review(ShieldedOutputPolicy::Legacy) == legacy);
            assert!(classified.review(ShieldedOutputPolicy::AuthenticatedChange) == authenticated);
            assert_eq!(format!("{classified:?}"), "ShieldedOutput([redacted])");

            let blind = ShieldedOutput::classify(action, version, None, section, index).unwrap();
            let expected = if zero {
                Review::Unknown
            } else {
                Review::Displayed(None)
            };
            assert!(blind.opening == Opening::KeysAbsent);
            assert!(blind.review(ShieldedOutputPolicy::Legacy) == expected);
            assert!(blind.review(ShieldedOutputPolicy::AuthenticatedChange) == expected);

            if !zero {
                assert_eq!(
                    ShieldedOutput::classify(action, other_domain, Some(&keys), section, index),
                    Err(PlanError::UndecryptableOutput { section, index })
                );
            }
        }

        // A validated annotation identifies a zero-valued payment even
        // without the OVK. Finalize the dummy spends so the ordinary
        // bundle conversion checks both the note and the annotation.
        bundle.finalize_io([0; 32], UnwrapErr(SysRng)).unwrap();
        let empty_memo_payment = metadata.output_action_index(EMPTY_MEMO_PAYMENT).unwrap();
        let address = |scope, network: Network| {
            unified::Address::try_from_items(
                Revision::R0,
                vec![unified::Uitem::Data(unified::Receiver::Orchard(
                    fvk.address_at(0u32, scope).to_raw_address_bytes(),
                ))],
            )
            .unwrap()
            .encode(&network.network_type())
        };
        for (encoded, expected) in [
            (
                address(Scope::Internal, Network::Main),
                Some(UserAddressRefusal::MissingPaidReceiver),
            ),
            (
                address(Scope::External, Network::Test),
                Some(UserAddressRefusal::WrongNetwork {
                    expected: Network::Main.network_type(),
                    actual: Network::Test.network_type(),
                }),
            ),
            (address(Scope::External, Network::Main), None),
        ] {
            bundle
                .update_with(|mut updater| {
                    updater.update_action_with(empty_memo_payment, |mut action| {
                        action.set_output_user_address(encoded);
                        Ok(())
                    })
                })
                .unwrap();
            let converted = convert_bundle(
                section,
                &bundle,
                Some(anchor.to_bytes()),
                None,
                Some(Network::Main.network_type()),
                None,
                None,
            );
            if let Some(reason) = expected {
                assert_eq!(
                    converted.unwrap_err(),
                    PlanError::UserAddressRefused {
                        section,
                        index: empty_memo_payment,
                        reason
                    }
                );
            } else {
                let blind = converted.unwrap().outputs[empty_memo_payment];
                let unopened = ShieldedOutput::classify(
                    &bundle.actions()[empty_memo_payment],
                    version,
                    Some(&unrelated_keys),
                    section,
                    empty_memo_payment,
                )
                .unwrap();
                assert!(unopened.opening == Opening::Unopened);
                for policy in [
                    ShieldedOutputPolicy::Legacy,
                    ShieldedOutputPolicy::AuthenticatedChange,
                ] {
                    assert!(blind.review(policy) == Review::UnreviewedPayment);
                    assert!(unopened.review(policy) == Review::UnreviewedPayment);
                }
            }
        }

        // A matching annotation also identifies a payment when the IVK
        // opens the note and its memo is empty.
        let internal = metadata.output_action_index(EMPTY_MEMO_CHANGE).unwrap();
        bundle
            .update_with(|mut updater| {
                updater.update_action_with(internal, |mut action| {
                    action.set_output_user_address(address(Scope::Internal, Network::Main));
                    Ok(())
                })
            })
            .unwrap();
        for keys in [None, Some(&keys)] {
            let classified = convert_bundle(
                section,
                &bundle,
                Some(anchor.to_bytes()),
                keys,
                Some(Network::Main.network_type()),
                None,
                None,
            )
            .unwrap()
            .outputs[internal];
            assert!(classified.review(ShieldedOutputPolicy::Legacy) == Review::UnreviewedPayment);
            assert!(
                classified.review(ShieldedOutputPolicy::AuthenticatedChange)
                    == Review::UnreviewedPayment
            );
        }
    }
}

#[test]
fn restricted_spend_paired_outputs_need_no_outgoing_recovery() {
    let mut rng = UnwrapErr(SysRng);
    let fvk = FullViewingKey::from(&SpendingKey::from_bytes(TEST_KEY).unwrap());
    let keys = AccountViewingKeys::from_orchard_fvk(fvk.clone());
    let version = BundleVersion::orchard_v3();
    let rho = Rho::from_bytes(&[0; 32]).unwrap();
    let rseed = RandomSeed::from_bytes([0; 32], &rho).unwrap();
    let path_node = MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();

    for scope in [Scope::External, Scope::Internal] {
        let note = Note::from_parts(
            fvk.address_at(0u32, scope),
            NoteValue::from_raw(VALUE),
            rho,
            rseed,
            version.note_version(),
        )
        .unwrap();
        let path = MerklePath::from_parts(0, [path_node; NOTE_COMMITMENT_TREE_DEPTH]);
        let mut builder = Builder::new(
            BundleType::DEFAULT,
            version,
            version.default_flags(),
            path.root(note.commitment().into()),
        )
        .unwrap();
        builder.add_spend(fvk.clone(), note, path).unwrap();
        let (bundle, metadata) = builder.build_for_pczt(&mut rng).unwrap();
        let index = metadata.spend_action_index(0).unwrap();
        let action = &bundle.actions()[index];
        assert_eq!(*action.output().value(), Some(NoteValue::ZERO));
        action
            .output()
            .verify_note_commitment(action.spend())
            .unwrap();
        let output =
            ShieldedOutput::classify(action, version, Some(&keys), Section::Orchard, index)
                .unwrap();
        let (opening, legacy) = match scope {
            Scope::External => (Opening::Unopened, Review::Dummy),
            Scope::Internal => (
                Opening::Change {
                    memo: MemoDisplay::Empty,
                    sender_recoverable: false,
                },
                Review::Change,
            ),
        };
        assert!(output.opening == opening);
        assert!(output.review(ShieldedOutputPolicy::Legacy) == legacy);
        assert!(output.review(ShieldedOutputPolicy::AuthenticatedChange) == Review::Dummy);
    }
}

#[test]
fn compact_only_change_requires_full_authentication_under_newer_bounds() {
    let output = ShieldedOutput {
        value: OutputValue::Nonzero,
        opening: Opening::CompactOnly { outgoing: None },
    };
    assert!(output.review(ShieldedOutputPolicy::Legacy) == Review::Change);
    assert!(output.review(ShieldedOutputPolicy::AuthenticatedChange) == Review::Unopened);
}
