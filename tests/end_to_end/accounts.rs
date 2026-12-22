use orchard::keys::OutgoingViewingKey;
use rand::{rngs::StdRng, SeedableRng};
use zip32::AccountId;

use pczt_ledger::{
    apdu::encode::OutputExtension,
    session::validate_for_ledger_with_keys,
    viewing::{OtherAccount, OtherAccountError, MAX_DECLARED_ACCOUNT_INDEX},
};

use super::*;

/// The first app that accepts `PCZT_OUTPUT_EXTENSION_ACCOUNT`.
const DECLARATION_APP: (u8, u8, u8) = (3, 10, 0);
/// The last release that refuses both extensions on the same output.
const SEPARATE_APP: (u8, u8, u8) = (3, 11, 2);
/// The first release with standalone user addresses, before zero-output skipping.
const FIRST_USER_ADDRESS_APP: (u8, u8, u8) = (3, 11, 0);
/// The first release that permits both extensions on one shielded output.
const COMBINED_APP: (u8, u8, u8) = (3, 11, 3);
/// An unknown patch release after combined extensions were introduced.
const UNKNOWN_COMBINED_APP: (u8, u8, u8) = (3, 11, 4);
/// The release immediately before support for destination declarations.
const LEGACY_APP: (u8, u8, u8) = (3, 9, 4);
/// An unreleased version between the legacy and declaration releases.
const UNKNOWN_LEGACY_APP: (u8, u8, u8) = (3, 9, 5);
/// A reported version newer than the last known bounds.
const UNKNOWN_NEW_APP: (u8, u8, u8) = (3, 12, 1);
/// Separate destination accounts in a fixture funded by account zero.
const SIBLING: u32 = 1;
const SECOND_SIBLING: u32 = 2;
/// One action's output value in the transfer fixtures.
const PAYMENT: u64 = 200_000;
/// Number of destination viewing keys firmware retains for one transaction.
const ACCOUNT_BUDGET: usize = 4;
/// The minimum number of shielded actions with default padding.
const PADDED_ACTIONS: usize = 2;
/// Seed for deterministic builder padding and action order.
const BUILDER_SEED: [u8; 32] = [0x51; 32];

fn account_id(index: u32) -> AccountId {
    AccountId::try_from(index).expect("unhardened index")
}

fn fvk(index: u32) -> FullViewingKey {
    let key = SpendingKey::from_zip32_seed(&SEED, FIXTURE_COIN_TYPE, account_id(index))
        .expect("valid seed and account");
    FullViewingKey::from(&key)
}

fn other(index: u32) -> OtherAccount {
    OtherAccount::new(account_id(index), fvk(index)).expect("within the firmware limit")
}

fn sender_ovk() -> OutgoingViewingKey {
    fvk(ACCOUNT).to_ovk(Scope::External)
}

fn params(fixture: &Fixture, siblings: &[u32]) -> SessionParams {
    fixture.params_with_keys(
        None,
        seed_viewing_keys()
            .with_other_accounts(siblings.iter().copied().map(other).collect())
            .unwrap(),
    )
}

/// Builds a transparent-to-shielded transaction with either note domain.
fn pays(
    section: Section,
    outputs: &[(u32, Scope, u64)],
    ovk: Option<OutgoingViewingKey>,
) -> Fixture {
    let orchard = section == Section::Orchard;
    let network = if orchard { v5_network() } else { v6_network() };
    let t = transparent_keys(&network);
    let sk = SpendingKey::from_zip32_seed(&SEED, FIXTURE_COIN_TYPE, account())
        .expect("valid funding account");
    let mut builder = Builder::new(
        network,
        TARGET_HEIGHT.into(),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: orchard.then(orchard::Anchor::empty_tree),
            ironwood_anchor: (!orchard).then(orchard::Anchor::empty_tree),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    let fee = u64::try_from(outputs.len().max(PADDED_ACTIONS) + 1).expect("small fixture")
        * u64::from(zip317::marginal_fee(&network, TARGET_HEIGHT.into()));
    let input = outputs.iter().map(|&(_, _, value)| value).sum::<u64>() + fee;
    builder
        .add_transparent_p2pkh_input(
            t.pubkey,
            OutPoint::new([0; 32], 0),
            TxOut::new(
                Zatoshis::from_u64(input).expect("money"),
                t.address.script().into(),
            ),
        )
        .expect("transparent input");
    for &(index, scope, value) in outputs {
        let receiver = fvk(index).address_at(0u32, scope);
        let value = Zatoshis::from_u64(value).expect("money");
        let memo = MemoBytes::empty();
        if orchard {
            builder
                .add_orchard_output::<zip317::FeeRule>(ovk.clone(), receiver, value, memo)
                .expect("Orchard output");
        } else {
            builder
                .add_ironwood_output::<zip317::FeeRule>(ovk.clone(), receiver, value, memo)
                .expect("Ironwood output");
        }
    }
    let mut rng = StdRng::from_seed(BUILDER_SEED);
    let parts = builder
        .build_for_pczt(&mut rng, &zip317::FeeRule::standard())
        .expect("balanced transaction");
    let pczt = Creator::build_from_parts(parts.pczt_parts).expect("creator");
    let pczt = IoFinalizer::new(pczt)
        .finalize_io(&mut rng)
        .expect("finalize IO");
    let pczt = stamp_transparent_input_derivations(pczt, t.pubkey.serialize());
    Fixture {
        bytes: redact_signer_view_full(pczt)
            .serialize()
            .expect("serialize PCZT"),
        orchard_ask: SpendAuthorizingKey::from(&sk),
        transparent_sk: Some(t.sk),
        change_pubkey: t.change_pubkey.serialize(),
        change_output_index: None,
    }
}

fn session_for(
    fixture: &Fixture,
    (major, minor, patch): (u8, u8, u8),
    params: SessionParams,
) -> Result<LedgerSignSession, SessionError> {
    LedgerSignSession::new(
        &fixture.bytes,
        DeviceCaps::from_version(major, minor, patch),
        params,
    )
}

fn with_sibling_user_address(
    mut fixture: Fixture,
    section: Section,
    scope: Scope,
    revision: unified::Revision,
) -> Fixture {
    let paid = fvk(SIBLING).address_at(0u32, scope).to_raw_address_bytes();
    let address = unified::Address::try_from_items(
        revision,
        vec![Uitem::Data(unified::Receiver::Orchard(paid))],
    )
    .unwrap()
    .encode(&NetworkType::Test);
    let update = |mut updater: orchard::pczt::Updater<'_>| {
        let index = updater
            .bundle()
            .actions()
            .iter()
            .position(|action| {
                action
                    .output()
                    .recipient()
                    .is_some_and(|recipient| recipient.to_raw_address_bytes() == paid)
            })
            .expect("the fixture pays this sibling receiver");
        updater.update_action_with(index, |mut action| {
            action.set_output_user_address(address);
            Ok(())
        })
    };
    let updater = Updater::new(fixture.pczt()).unwrap();
    fixture.bytes = match section {
        Section::Orchard => updater.update_orchard_with(update),
        Section::Ironwood => updater.update_ironwood_with(update),
        _ => unreachable!("shielded fixture"),
    }
    .unwrap()
    .finish()
    .serialize()
    .unwrap();
    fixture
}

fn violations(error: SessionError) -> Vec<LedgerViolation> {
    match error {
        SessionError::Validation(violations) => violations,
        other => panic!("expected preflight validation, got {other}"),
    }
}

fn declarations(session: &LedgerSignSession) -> Vec<u32> {
    let stream = session.plan().stream();
    stream
        .orchard_actions()
        .iter()
        .chain(stream.ironwood_actions().into_iter().flatten())
        .filter_map(|action| match action.extension() {
            Some(OutputExtension::DestinationAccount(index)) => Some(*index),
            _ => None,
        })
        .collect()
}

#[test]
fn external_sibling_metadata_combines_once_the_firmware_accepts_it() {
    /// The short APDU header through Lc.
    const COMMAND_HEADER_SIZE: usize = 5;
    /// Recipient, value, `rseed` and `rcv`, before the optional version and tags.
    const OUTPUT_METADATA_FIELDS_SIZE: usize = GRAMMAR_RAW_ADDR + 8 + 32 + 32;
    for section in [Section::Orchard, Section::Ironwood] {
        let fixture = pays(
            section,
            &[
                (SIBLING, Scope::External, PAYMENT),
                (SIBLING, Scope::Internal, PAYMENT),
            ],
            None,
        );
        let fixture = with_sibling_user_address(
            with_sibling_user_address(fixture, section, Scope::External, unified::Revision::R0),
            section,
            Scope::Internal,
            unified::Revision::R0,
        );
        let separate = DeviceCaps::from_version(SEPARATE_APP.0, SEPARATE_APP.1, SEPARATE_APP.2)
            .bounds()
            .unwrap();
        for (version, fallback, combines) in [
            (SEPARATE_APP, None, false),
            (COMBINED_APP, None, true),
            (UNKNOWN_COMBINED_APP, Some(DeviceBounds::V3_12_0), true),
            (UNKNOWN_NEW_APP, Some(separate), false),
        ] {
            let mut session = session_for(
                &fixture,
                version,
                params(&fixture, &[SIBLING]).with_unknown_version_bounds(fallback),
            )
            .unwrap();
            assert_eq!(declarations(&session), [SIBLING, SIBLING]);
            let mut device = device_for(&fixture, &session);
            device.version = version;
            let statuses = run_session(&mut session, &mut device).unwrap();
            let prompts: Vec<_> = statuses
                .iter()
                .enumerate()
                .filter(|(_, status)| {
                    **status
                        == SessionStatus::AwaitingUserAction {
                            action: UserAction::CheckAccount {
                                account: account_id(SIBLING),
                            },
                        }
                })
                .map(|(exchange, _)| exchange + 1)
                .collect();
            let [confirmation] = prompts.as_slice() else {
                panic!("{section:?} on {version:?}: expected one prompt, got {prompts:?}");
            };
            let tag_offset = COMMAND_HEADER_SIZE
                + OUTPUT_METADATA_FIELDS_SIZE
                + usize::from(section == Section::Ironwood);
            assert_eq!(
                device.received[*confirmation].get(tag_offset),
                Some(&OUTPUT_EXTENSION_DESTINATION_ACCOUNT),
                "the confirmation precedes the actual metadata packet"
            );
            let actions = match section {
                Section::Orchard => &device.wire().orchard_actions,
                Section::Ironwood => &device.wire().ironwood_actions,
                _ => unreachable!("shielded fixture"),
            };
            let external = fvk(SIBLING)
                .address_at(0u32, Scope::External)
                .to_raw_address_bytes();
            for action in actions {
                assert_eq!(
                    action.has_user_address,
                    combines && action.recipient == external
                );
            }
            session.finish().expect("the detached signatures apply");
        }
    }
}

#[test]
fn sibling_with_a_user_address_uses_only_the_form_the_firmware_can_review() {
    let section = Section::Orchard;
    let revision = unified::Revision::R0;
    let fixture = with_sibling_user_address(
        pays(
            section,
            &[(SIBLING, Scope::External, PAYMENT)],
            Some(sender_ovk()),
        ),
        section,
        Scope::External,
        revision,
    );
    // Old firmware uses sender recovery without any extension.
    let legacy = session_for(&fixture, LEGACY_APP, params(&fixture, &[SIBLING])).unwrap();
    assert!(legacy
        .plan()
        .stream()
        .orchard_actions()
        .iter()
        .all(|action| action.extension().is_none()));
    // With no sibling key, a supported app receives only the standalone UA.
    let ordinary = session_for(&fixture, COMBINED_APP, params(&fixture, &[])).unwrap();
    assert_eq!(
        ordinary
            .plan()
            .stream()
            .orchard_actions()
            .iter()
            .filter(|action| {
                matches!(action.extension(), Some(OutputExtension::UserAddress(_)))
            })
            .count(),
        1
    );

    let unrepresentable = with_sibling_user_address(
        pays(section, &[(SIBLING, Scope::External, PAYMENT)], None),
        section,
        Scope::External,
        unified::Revision::R2,
    );
    let mut session = session_for(
        &unrepresentable,
        COMBINED_APP,
        params(&unrepresentable, &[SIBLING]),
    )
    .unwrap();
    assert_eq!(declarations(&session), [SIBLING]);
    let mut device = device_for(&unrepresentable, &session);
    device.version = COMBINED_APP;
    run_session(&mut session, &mut device).unwrap();
    assert!(device
        .wire()
        .orchard_actions
        .iter()
        .all(|action| !action.has_user_address));
}

#[test]
fn zero_sibling_outputs_can_carry_only_the_standalone_address_on_legacy_firmware() {
    for section in [Section::Orchard, Section::Ironwood] {
        let fixture = with_sibling_user_address(
            pays(
                section,
                &[
                    (SIBLING, Scope::External, 0),
                    (SIBLING, Scope::Internal, PAYMENT),
                ],
                Some(sender_ovk()),
            ),
            section,
            Scope::External,
            unified::Revision::R0,
        );
        let params = params(&fixture, &[SIBLING]);
        let mut session = session_for(&fixture, FIRST_USER_ADDRESS_APP, params.clone()).unwrap();
        let mut device = device_for(&fixture, &session);
        device.version = FIRST_USER_ADDRESS_APP;
        run_session(&mut session, &mut device).unwrap();
        let actions = match section {
            Section::Orchard => &device.wire().orchard_actions,
            Section::Ironwood => &device.wire().ironwood_actions,
            _ => unreachable!("shielded fixture"),
        };
        let [zero] = actions
            .iter()
            .filter(|action| action.value == 0)
            .collect::<Vec<_>>()[..]
        else {
            panic!("expected one zero-valued output");
        };
        assert!(zero.has_user_address);
        assert_eq!(zero.destination_account, None);

        let err = session_for(&fixture, COMBINED_APP, params)
            .expect_err("modern firmware skips the identifiable zero-valued payment");
        assert!(violations(err).iter().any(|violation| matches!(
            violation,
            LedgerViolation::Limit(LimitViolation::ZeroValuedOutputNotReviewed {
                section: found,
                ..
            }) if *found == section
        )));
    }
}

#[test]
fn declaration_account_index_is_unhardened_and_bounded() {
    for index in [ACCOUNT, MAX_DECLARED_ACCOUNT_INDEX] {
        assert_eq!(other(index).account(), account_id(index));
    }
    let account = account_id(MAX_DECLARED_ACCOUNT_INDEX + 1);
    assert_eq!(
        OtherAccount::new(account, fvk(ACCOUNT)),
        Err(OtherAccountError::IndexAboveMaximum { account }),
    );
    assert!(format!("{:?}", other(SIBLING)).contains("[redacted]"));
}

#[test]
fn both_pools_recognize_a_siblings_internal_and_external_outputs_without_ovk() {
    for section in [Section::Orchard, Section::Ironwood] {
        let fixture = pays(
            section,
            &[
                (SIBLING, Scope::Internal, PAYMENT),
                (SIBLING, Scope::External, PAYMENT),
            ],
            None,
        );
        let session = session_for(
            &fixture,
            DECLARATION_APP,
            params(&fixture, &[SIBLING, SIBLING]),
        )
        .expect("both sibling scopes open");
        assert_eq!(declarations(&session), [SIBLING, SIBLING]);
        assert_eq!(session.plan().displayed_shielded_outputs(), 2);
        assert_eq!(session.plan().shielded_change_outputs(), Some(0));

        let caps =
            DeviceCaps::from_version(DECLARATION_APP.0, DECLARATION_APP.1, DECLARATION_APP.2);
        let bounds = caps.bounds().unwrap();
        let keys = seed_viewing_keys()
            .with_other_accounts(vec![other(SIBLING)])
            .unwrap();
        let unbound = validate_for_ledger_with_keys(&fixture.pczt(), &bounds, Some(&keys))
            .expect_err("a bounds-only check cannot select a destination account");
        assert_eq!(
            unbound.iter().filter(|violation| matches!(
                violation,
                LedgerViolation::Limit(LimitViolation::DeclaredOutputUnreadable { section: pool, .. })
                    if *pool == section
            )).count(),
            2,
        );

        let error = session_for(&fixture, LEGACY_APP, params(&fixture, &[SIBLING]))
            .expect_err("legacy firmware cannot check either sibling note");
        assert_eq!(
            violations(error).iter().filter(|violation| matches!(
                violation,
                LedgerViolation::Limit(LimitViolation::DeclaredOutputUnreadable { section: pool, .. })
                    if *pool == section
            )).count(),
            2,
        );
    }
}

#[test]
fn outgoing_recovery_is_used_when_firmware_cannot_read_the_declaration() {
    for section in [Section::Orchard, Section::Ironwood] {
        let fixture = pays(
            section,
            &[(SIBLING, Scope::External, PAYMENT)],
            Some(sender_ovk()),
        );
        let keys = seed_viewing_keys()
            .with_other_accounts(vec![other(SIBLING)])
            .unwrap();
        let unbound =
            validate_for_ledger_with_keys(&fixture.pczt(), &DeviceBounds::V3_12_0, Some(&keys))
                .expect("bounds-only preflight can use sender recovery");
        assert_eq!(unbound.displayed_shielded_outputs(), 1);
        assert!(unbound
            .stream()
            .orchard_actions()
            .iter()
            .chain(unbound.stream().ironwood_actions().unwrap_or_default())
            .all(|action| action.extension().is_none()));

        for version in [LEGACY_APP, UNKNOWN_LEGACY_APP] {
            let params = params(&fixture, &[SIBLING])
                .with_unknown_version_bounds(Some(DeviceBounds::MOST_PERMISSIVE));
            let fallback = session_for(&fixture, version, params).expect("legacy OVK recovery");
            let no_keys = session_for(
                &fixture,
                version,
                fixture
                    .params(None)
                    .with_unknown_version_bounds(Some(DeviceBounds::MOST_PERMISSIVE)),
            )
            .expect("the transaction can also be planned without viewing keys");
            assert!(declarations(&fallback).is_empty());
            assert_eq!(
                fallback.plan().stream().to_apdus(),
                no_keys.plan().stream().to_apdus()
            );
        }
    }
}

#[test]
fn unknown_new_apps_only_get_declarations_with_opted_in_bounds() {
    let fixture = pays(
        Section::Orchard,
        &[(SIBLING, Scope::External, PAYMENT)],
        Some(sender_ovk()),
    );
    assert!(matches!(
        session_for(&fixture, UNKNOWN_NEW_APP, params(&fixture, &[SIBLING])),
        Err(SessionError::UnknownDeviceVersion {
            version: UNKNOWN_NEW_APP
        })
    ));
    for (bounds, expected) in [
        (DeviceBounds::MOST_RESTRICTIVE, &[][..]),
        (DeviceBounds::MOST_PERMISSIVE, &[SIBLING][..]),
    ] {
        let session = session_for(
            &fixture,
            UNKNOWN_NEW_APP,
            params(&fixture, &[SIBLING]).with_unknown_version_bounds(Some(bounds)),
        )
        .expect("with explicitly selected fallback bounds");
        assert_eq!(declarations(&session), expected);
    }
}

#[test]
fn spending_account_is_not_a_declaration() {
    let fixture = pays(
        Section::Orchard,
        &[(ACCOUNT, Scope::External, PAYMENT)],
        Some(sender_ovk()),
    );
    let error = session_for(&fixture, DECLARATION_APP, params(&fixture, &[ACCOUNT]))
        .expect_err("the spending account cannot be declared");
    assert!(violations(error).iter().any(|violation| matches!(
        violation,
        LedgerViolation::Plan(PlanError::DeclaredAccountIsSpent { section: Section::Orchard, account: id, .. })
            if *id == account()
    )));
}

#[test]
fn the_spending_viewing_key_cannot_be_used_to_declare_another_index() {
    let fixture = pays(
        Section::Orchard,
        &[(ACCOUNT, Scope::External, PAYMENT)],
        Some(sender_ovk()),
    );
    let alias = OtherAccount::new(account_id(SIBLING), fvk(ACCOUNT)).expect("bounded account");
    let params = fixture.params_with_keys(
        None,
        seed_viewing_keys()
            .with_other_accounts(vec![alias])
            .unwrap(),
    );
    let session = session_for(&fixture, DECLARATION_APP, params).expect("ordinary self-payment");
    assert!(declarations(&session).is_empty());
    assert_eq!(session.plan().displayed_shielded_outputs(), 1);
}

#[test]
fn zero_valued_sibling_notes_and_source_change_have_no_declaration() {
    let outputs = [
        (SIBLING, Scope::External, 0),
        (SIBLING, Scope::Internal, PAYMENT),
        (ACCOUNT, Scope::Internal, PAYMENT),
    ];
    for section in [Section::Orchard, Section::Ironwood] {
        let fixture = pays(section, &outputs, None);
        for version in [DECLARATION_APP, FIRMWARE_PIN] {
            let error = session_for(&fixture, version, params(&fixture, &[ACCOUNT, SIBLING]))
                .expect_err("firmware would skip the sibling's zero-valued payment");
            assert!(violations(error).iter().any(|violation| matches!(
                violation,
                LedgerViolation::Limit(LimitViolation::ZeroValuedOutputNotReviewed { section: found, .. })
                    if *found == section
            )));
        }
    }
}

#[test]
fn only_distinct_declared_accounts_count_toward_the_firmware_budget() {
    let indices: Vec<_> = (1..=u32::try_from(ACCOUNT_BUDGET + 1).expect("small budget")).collect();
    let outputs: Vec<_> = indices
        .iter()
        .map(|&n| (n, Scope::External, PAYMENT))
        .collect();
    let fixture = pays(Section::Orchard, &outputs, Some(sender_ovk()));
    let error = session_for(&fixture, DECLARATION_APP, params(&fixture, &indices))
        .expect_err("a fifth distinct declaration is refused");
    assert!(violations(error).contains(&LedgerViolation::Limit(
        LimitViolation::TooManyDeclaredAccounts {
            got: indices.len(),
            max: ACCOUNT_BUDGET
        },
    )));

    let mut repeated = outputs;
    repeated[ACCOUNT_BUDGET] = repeated[0];
    let fixture = pays(Section::Orchard, &repeated, Some(sender_ovk()));
    let error = session_for(&fixture, DECLARATION_APP, params(&fixture, &indices))
        .expect_err("there are still too many displayed outputs");
    assert!(!violations(error).iter().any(|violation| matches!(
        violation,
        LedgerViolation::Limit(LimitViolation::TooManyDeclaredAccounts { .. })
    )));
}

#[test]
fn an_output_with_a_damaged_full_ciphertext_is_never_declared() {
    let fixture = pays(
        Section::Orchard,
        &[(SIBLING, Scope::External, PAYMENT)],
        None,
    );
    let device_input = Redactor::new(fixture.pczt())
        .expect("redact the derivation map for the JSON fixture")
        .redact_transparent_with(|mut redactor| {
            redactor.redact_inputs(|mut input| input.clear_bip32_derivation());
        })
        .finish();
    let index = device_input
        .orchard()
        .actions()
        .iter()
        .position(|action| action.output().value().is_some_and(|value| value != 0))
        .expect("one nonzero output");
    let modified = patch_json(device_input, |value| {
        let ciphertext = value["orchard"]["actions"][index]["output"]["enc_ciphertext"]
            ["Encrypted"]
            .as_array_mut()
            .expect("ciphertext");
        let tag_byte = ciphertext.last_mut().expect("authentication tag");
        *tag_byte = serde_json::json!(tag_byte.as_u64().expect("byte") ^ 1);
    });
    let device_input = stamp_transparent_input_derivations(
        modified,
        transparent_keys(&v5_network()).pubkey.serialize(),
    );
    let (major, minor, patch) = DECLARATION_APP;
    let error = LedgerSignSession::new_from_pczt(
        device_input,
        DeviceCaps::from_version(major, minor, patch),
        params(&fixture, &[SIBLING]),
    )
    .expect_err("the full note must authenticate");
    assert_eq!(
        violations(error),
        [LedgerViolation::Plan(PlanError::UndecryptableOutput {
            section: Section::Orchard,
            index,
        })],
    );
}

fn prompt_fixture(section: Section) -> Fixture {
    pays(
        section,
        &[
            (SIBLING, Scope::Internal, PAYMENT),
            (SIBLING, Scope::External, PAYMENT),
            (SECOND_SIBLING, Scope::External, PAYMENT),
        ],
        None,
    )
}

fn prompt_session(fixture: &Fixture) -> LedgerSignSession {
    session_for(
        fixture,
        DECLARATION_APP,
        params(fixture, &[SIBLING, SECOND_SIBLING]),
    )
    .expect("a session with two declared accounts")
}

fn device_for(fixture: &Fixture, session: &LedgerSignSession) -> FakeDevice {
    let mut device = FakeDevice::new();
    device.version = DECLARATION_APP;
    canned_signatures(fixture, session.shaped_pczt(), &mut device, false);
    device
}

/// Drive the pump and assert that each first declaration's metadata triggers
/// the pending action. Return the sequence for the blocking runner tests.
fn assert_prompt_sequence(fixture: &Fixture, section: Section) -> Vec<(usize, UserAction)> {
    let mut session = prompt_session(fixture);
    let mut device = device_for(fixture, &session);
    let mut seen = std::collections::BTreeSet::new();
    let mut prompts = Vec::new();
    let mut prior = SessionStatus::MoreApdus;
    let mut reviewed = false;
    loop {
        let pending = session.pending_user_action();
        let expected = match prior {
            SessionStatus::AwaitingUserAction { action } => Some(action),
            _ => None,
        };
        assert_eq!(pending, expected);
        let PumpStep::Send(apdu) = session.next_step() else {
            break;
        };
        assert_eq!(session.pending_user_action(), pending);
        assert_eq!(
            session.next_deadline(),
            if pending.is_some() || reviewed {
                Deadline::UserReview
            } else {
                Deadline::Normal
            }
        );
        let (finish, count) = match section {
            Section::Orchard => (
                apdu[1] == Ins::PcztOrchardAction.code(),
                device.wire().orchard_actions.len(),
            ),
            Section::Ironwood => (
                apdu[1] == Ins::PcztIronwoodAction.code(),
                device.wire().ironwood_actions.len(),
            ),
            _ => unreachable!(),
        };
        let exchange = device.seen;
        let reply = device.exchange(&apdu);
        let actions = match section {
            Section::Orchard => &device.wire().orchard_actions,
            Section::Ironwood => &device.wire().ironwood_actions,
            _ => unreachable!(),
        };
        let expected = if finish && apdu[3] == pczt_ledger::apdu::p2::PCZT_FINISHED {
            reviewed = true;
            Some(UserAction::ReviewTransaction)
        } else {
            actions
                .get(count)
                .and_then(|action| action.destination_account)
                .filter(|index| seen.insert(*index))
                .map(|index| UserAction::CheckAccount {
                    account: account_id(index),
                })
        };
        assert_eq!(pending, expected);
        assert_eq!(session.is_past_review(), reviewed);
        if let Some(action) = pending {
            prompts.push((exchange, action));
        }
        prior = session
            .process_response(&reply)
            .expect("reply to the packet");
    }
    assert_eq!(session.stage(), Stage::Complete);
    assert_eq!(session.pending_user_action(), None);
    assert_eq!(
        seen,
        std::collections::BTreeSet::from([SIBLING, SECOND_SIBLING])
    );
    assert_eq!(prompts.len(), seen.len() + 1);
    prompts
}

#[test]
fn account_confirmation_is_on_each_accounts_first_metadata_packet() {
    for section in [Section::Orchard, Section::Ironwood] {
        assert_prompt_sequence(&prompt_fixture(section), section);
    }
}

#[cfg(feature = "std")]
#[test]
fn blocking_account_confirmation_retries_the_packet_without_renotifying() {
    const REFUSALS: u32 = 2;
    let section = Section::Orchard;
    let fixture = prompt_fixture(section);
    let prompts = assert_prompt_sequence(&fixture, section);
    let exchange = prompts[0].0;

    let mut session = prompt_session(&fixture);
    let mut transport = FakeTransport::new(device_for(&fixture, &session));
    transport.device.refuse_from = Some((exchange, REFUSALS));
    let mut announced = Vec::new();
    ceremony::run_session_with_user_action(&mut transport, &mut session, |action| {
        announced.push(action);
    })
    .expect("the first metadata packet is retried");
    assert_eq!(
        announced,
        prompts
            .iter()
            .map(|&(_, action)| action)
            .collect::<Vec<_>>()
    );
    let retries = exchange..=exchange + REFUSALS as usize;
    assert!(transport.deadlines[retries.clone()]
        .iter()
        .all(|&deadline| deadline == Deadline::UserReview));
    assert!(transport.device.received[retries]
        .windows(2)
        .all(|packets| packets[0] == packets[1]));
    assert_eq!(session.pending_user_action(), None);

    let session = prompt_session(&fixture);
    let mut transport = FakeTransport::new(device_for(&fixture, &session));
    let mut reviews = 0;
    let review = prompts.last().expect("transaction review").0;
    transport.device.refuse_from = Some((review, REFUSALS));
    ceremony::sign(&mut transport, session, || reviews += 1).expect("legacy callback signs");
    assert_eq!(
        reviews, 1,
        "the legacy callback reports transaction review only"
    );
}

#[cfg(feature = "std")]
#[test]
fn rejecting_an_account_check_ends_the_session_and_transport_failure_cannot_resume_it() {
    let section = Section::Ironwood;
    let fixture = prompt_fixture(section);
    let (exchange, action) = assert_prompt_sequence(&fixture, section)[0];
    let mut session = prompt_session(&fixture);
    let mut transport = FakeTransport::new(device_for(&fixture, &session));
    transport.device.fail_at = Some((exchange, StatusWord::Deny.to_u16()));
    let mut announced = Vec::new();
    let error = ceremony::run_session_with_user_action(&mut transport, &mut session, |action| {
        announced.push(action)
    })
    .expect_err("the account check was rejected");
    assert!(matches!(
        error,
        CeremonyError::Session {
            source: SessionError::UserRejected {
                stage: Stage::Streaming
            },
            restartable: true,
        }
    ));
    assert_eq!(announced, [action]);
    assert_eq!(session.pending_user_action(), None);
    assert_eq!(session.next_step(), PumpStep::Done);
    assert!(!session.is_past_review());

    let mut session = prompt_session(&fixture);
    let mut transport = FakeTransport::new(device_for(&fixture, &session));
    transport.fail_at = Some(exchange);
    let mut announced = Vec::new();
    let error = ceremony::run_session_with_user_action(&mut transport, &mut session, |action| {
        announced.push(action)
    })
    .expect_err("the metadata packet was lost");
    assert!(matches!(
        error,
        CeremonyError::Transport {
            stage: Stage::Streaming,
            ..
        }
    ));
    assert_eq!(announced, [action]);
    let error = ceremony::run_session_with_user_action(&mut transport, &mut session, |action| {
        announced.push(action)
    })
    .expect_err("no reply was processed for the outstanding metadata packet");
    assert!(matches!(
        error,
        CeremonyError::NotResumable {
            stage: Stage::Streaming
        }
    ));
    assert_eq!(announced, [action]);
}
