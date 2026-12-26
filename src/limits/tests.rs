use crate::apdu::encode::*;
use crate::apdu::*;
use crate::limits::*;
use crate::session::Network;
use crate::test_support::{
    orchard_action_vector, orchard_trailer_vector, p2pkh_script, transparent_change_derivation,
    transparent_derivation, v5_plan,
};
use zcash_address::unified::{Address, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::{BranchId, NetworkType};

// ---------------------------------------------------------------------------
// Limits and capabilities
// ---------------------------------------------------------------------------

#[test]
fn device_caps_thresholds() {
    let old = DeviceCaps::from_version(3, 5, 9);
    assert!(!old.pczt());
    assert!(!old.ironwood());

    let pczt_only = DeviceCaps::from_version(3, 6, 0);
    assert!(pczt_only.pczt());
    assert!(!pczt_only.ironwood());

    let full = DeviceCaps::from_version(3, 9, 2);
    assert!(full.pczt());
    assert!(full.ironwood());
}

#[test]
fn output_extension_capabilities_follow_their_firmware_introductions() {
    for (version, account, address) in [
        (MIN_VERSION_MEMO_HASH_FIX, false, false),
        (MIN_VERSION_SPLIT_CHANGE, true, false),
        (MIN_VERSION_USER_ADDRESS, true, true),
        (FIRMWARE_PIN, true, true),
        ((3, 12, 1), true, true),
    ] {
        let caps = DeviceCaps::from_version(version.0, version.1, version.2);
        assert_eq!(caps.account_extension(), account, "{version:?}");
        assert_eq!(caps.user_address_extension(), address, "{version:?}");
    }
}

#[test]
fn destination_account_budget_is_shared_by_both_shielded_pools() {
    let mut plan = v5_plan();
    plan.header.tx_version = V6_TX_VERSION;
    plan.header.version_group_id = V6_VERSION_GROUP_ID;
    plan.header.pczt_version = PCZT_VERSION_V6;
    plan.header.consensus_branch_id = BranchId::Nu6_3.into();

    let output = |index| {
        orchard_action_vector().with_destination_account(
            zip32::AccountId::try_from(index).expect("an unhardened account"),
            None,
        )
    };
    let mut ironwood = orchard_action_vector();
    ironwood.note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
    let ironwood_output = |index| {
        ironwood.clone().with_destination_account(
            zip32::AccountId::try_from(index).expect("an unhardened account"),
            None,
        )
    };
    plan.orchard_actions = vec![output(1u32), output(2), output(3)];
    plan.ironwood_actions = Some(vec![
        ironwood_output(3u32),
        ironwood_output(4),
        ironwood_output(5),
    ]);
    let trailer = |actions: usize| BundleTrailerRecord {
        value_sum: orchard_trailer_vector().value_sum * i64::try_from(actions).unwrap(),
        ..orchard_trailer_vector()
    };
    plan.orchard_trailer = Some(trailer(plan.orchard_actions.len()));
    plan.ironwood_trailer = Some(trailer(plan.ironwood_actions().unwrap().len()));

    let max = DeviceBounds::V3_12_0.declared_accounts();
    assert_eq!(max, 4);
    assert_eq!(
        validate_records(&plan, &DeviceBounds::V3_12_0),
        Err(vec![LimitViolation::TooManyDeclaredAccounts {
            got: 5,
            max
        }])
    );

    plan.ironwood_actions.as_mut().unwrap().pop();
    plan.ironwood_trailer = Some(trailer(plan.ironwood_actions().unwrap().len()));
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_12_0), Ok(()));
    let (major, minor, patch) = MIN_VERSION_MEMO_HASH_FIX;
    let caps = DeviceCaps::from_version(major, minor, patch);
    let rejected = validate_against_caps(&plan, &caps).expect_err("no destination tag");
    assert!(
        rejected.contains(&LimitViolation::OutputExtensionUnsupported {
            section: Section::Ironwood,
            index: 0,
            tag: OUTPUT_EXTENSION_DESTINATION_ACCOUNT,
            version: caps.version(),
        })
    );
    let rejected = validate_records(&plan, &DeviceBounds::V3_9_4).expect_err("bounds forbid tag");
    assert!(
        rejected.contains(&LimitViolation::OutputExtensionUnsupportedByBounds {
            section: Section::Orchard,
            index: 0,
            tag: OUTPUT_EXTENSION_DESTINATION_ACCOUNT,
        })
    );
}

#[test]
fn effective_output_extension_support_respects_version_and_selected_bounds() {
    /// A release above the firmware pin.
    const FUTURE: (u8, u8, u8) = (3, 12, 1);
    for (version, expected) in [
        (MIN_VERSION_MEMO_HASH_FIX, OutputExtensionSupport::None),
        (
            MIN_VERSION_SPLIT_CHANGE,
            OutputExtensionSupport::DestinationAccount,
        ),
        (MIN_VERSION_USER_ADDRESS, OutputExtensionSupport::Separate),
        (V3_11_2, OutputExtensionSupport::Separate),
        (
            MIN_VERSION_COMBINED_OUTPUT_EXTENSIONS,
            OutputExtensionSupport::Combined,
        ),
        (FIRMWARE_PIN, OutputExtensionSupport::Combined),
    ] {
        let caps = DeviceCaps::from_version(version.0, version.1, version.2);
        let bounds = caps.bounds().unwrap();
        assert_eq!(bounds.output_extension_support(), expected);
        assert_eq!(
            DeviceBounds::V3_12_0
                .for_unknown_version(version)
                .output_extension_support(),
            expected
        );
        assert_eq!(
            bounds
                .for_unknown_version(FUTURE)
                .output_extension_support(),
            expected
        );
    }
}

#[test]
fn combined_metadata_requires_combined_support_at_both_boundaries() {
    let mut plan = v5_plan();
    let action = orchard_action_vector();
    let address = Address::try_from_items(
        Revision::R0,
        vec![Uitem::Data(Receiver::Orchard(action.recipient))],
    )
    .unwrap();
    plan.orchard_actions =
        vec![action.with_destination_account(zip32::AccountId::const_from_u32(1), Some(&address))];
    for (version, expected_tag) in [
        (
            MIN_VERSION_MEMO_HASH_FIX,
            Some(OUTPUT_EXTENSION_DESTINATION_ACCOUNT),
        ),
        (V3_11_2, Some(OUTPUT_EXTENSION_USER_ADDRESS)),
        (MIN_VERSION_COMBINED_OUTPUT_EXTENSIONS, None),
    ] {
        let caps = DeviceCaps::from_version(version.0, version.1, version.2);
        let bounds = caps.bounds().unwrap();
        assert_eq!(
            validate_records(&plan, &bounds),
            expected_tag.map_or(Ok(()), |tag| Err(vec![
                LimitViolation::OutputExtensionUnsupportedByBounds {
                    section: Section::Orchard,
                    index: 0,
                    tag,
                }
            ]))
        );
        assert_eq!(
            validate_against_caps(&plan, &caps),
            expected_tag.map_or(Ok(()), |tag| Err(vec![
                LimitViolation::OutputExtensionUnsupported {
                    section: Section::Orchard,
                    index: 0,
                    tag,
                    version,
                }
            ]))
        );
    }
    plan.orchard_actions[0].value = 0;
    plan.orchard_trailer.as_mut().unwrap().value_sum =
        i64::try_from(plan.orchard_actions[0].spend_value).unwrap();
    assert_eq!(
        validate_records(&plan, &DeviceBounds::V3_12_0),
        Err(vec![LimitViolation::ZeroValuedOutputNotReviewed {
            section: Section::Orchard,
            index: 0,
        }])
    );
    let legacy = &DeviceBounds::V3_11_0;
    assert_eq!(
        validate_records(&plan, legacy),
        Err(vec![
            LimitViolation::ZeroValuedOutputNotReviewed {
                section: Section::Orchard,
                index: 0,
            },
            LimitViolation::OutputExtensionUnsupportedByBounds {
                section: Section::Orchard,
                index: 0,
                tag: OUTPUT_EXTENSION_USER_ADDRESS,
            },
        ])
    );
    let mut zero = orchard_action_vector();
    zero.value = 0;
    plan.orchard_actions = vec![zero.with_user_address(ShieldedPool::Orchard, &address)];
    assert_eq!(validate_records(&plan, legacy), Ok(()));
    assert_eq!(
        validate_records(&plan, &DeviceBounds::V3_12_0),
        Err(vec![LimitViolation::ZeroValuedOutputNotReviewed {
            section: Section::Orchard,
            index: 0,
        }])
    );
}

#[test]
fn fallback_bounds_cannot_cross_historical_introductions() {
    let permissive = DeviceBounds::V3_12_0;
    for (version, expected) in [
        ((3, 9, 5), DeviceBounds::V3_9_4),
        ((3, 10, 1), DeviceBounds::NU7),
        ((3, 11, 4), DeviceBounds::COMBINED_NU7),
        ((3, 12, 1), DeviceBounds::V3_12_0),
    ] {
        let caps = DeviceCaps::from_version(version.0, version.1, version.2);
        assert_eq!(caps.bounds(), None, "{version:?}");
        assert_eq!(
            permissive.for_unknown_version(version),
            expected,
            "{version:?}"
        );
        let strictest = DeviceBounds::MOST_RESTRICTIVE;
        assert_eq!(
            strictest.for_unknown_version(version),
            DeviceBounds {
                rules: DeviceRules {
                    shielded_output_policy: expected.shielded_output_policy(),
                    ..strictest.rules
                },
                ..strictest
            },
            "{version:?}"
        );
    }
}

#[test]
fn standard_script_detection() {
    assert!(is_standard_output_script(&p2pkh_script()));

    let mut p2sh = vec![0xA9, 0x14];
    p2sh.extend_from_slice(&[0x33; 20]);
    p2sh.push(0x87);
    assert!(is_standard_output_script(&p2sh));

    // OP_RETURN is refused with `IncorrectData` by the device.
    assert!(!is_standard_output_script(&[0x6A, 0x04, 1, 2, 3, 4]));
    assert!(!is_standard_output_script(&[]));

    // Right length, wrong opcodes: the shape is exact at both ends.
    let mut bad_prefix = p2pkh_script();
    bad_prefix[0] = 0x77;
    assert!(!is_standard_output_script(&bad_prefix));

    let mut bad_postfix = p2pkh_script();
    let last = bad_postfix.len() - 1;
    bad_postfix[last] = 0xAD;
    assert!(!is_standard_output_script(&bad_postfix));

    let mut bad_p2sh_postfix = p2sh.clone();
    let last = bad_p2sh_postfix.len() - 1;
    bad_p2sh_postfix[last] = 0x88;
    assert!(!is_standard_output_script(&bad_p2sh_postfix));
}

#[test]
fn a_well_formed_v5_plan_validates() {
    assert_eq!(validate_records(&v5_plan(), &DeviceBounds::V3_9_2), Ok(()));
}

#[test]
fn v5_plan_puts_the_finished_marker_on_the_orchard_command() {
    let apdus = v5_plan().to_apdus().unwrap();
    // header + 1 transparent-input + 1 transparent-output + 10 orchard
    assert_eq!(apdus.len(), 13);
    assert_eq!(apdus[0].ins(), 0x52);
    assert_eq!(apdus[1].ins(), 0x53);
    assert_eq!(apdus[2].ins(), 0x54);
    assert!(apdus[3..].iter().all(|a| a.ins() == 0x56));
    assert_eq!(apdus.last().unwrap().p2(), p2::PCZT_FINISHED);
    assert_eq!(apdus.last().unwrap().p1(), p1::LAST);
    assert!(apdus[..apdus.len() - 1]
        .iter()
        .all(|a| a.p2() == p2::PCZT_CONTINUE));
}

fn v6_plan() -> StreamPlan {
    let mut plan = v5_plan();
    plan.header.pczt_version = PCZT_VERSION_V6;
    plan.header.tx_version = V6_TX_VERSION;
    plan.header.version_group_id = V6_VERSION_GROUP_ID;
    plan.header.consensus_branch_id = u32::from(BranchId::Nu6_3);
    plan.ironwood_actions = Some(Vec::new());
    plan
}

#[test]
fn the_wire_header_requires_a_known_branch_that_carries_its_transaction_version() {
    let bounds = &DeviceBounds::V3_9_4;
    let mut v5 = v5_plan();
    v5.header.consensus_branch_id = u32::from(BranchId::Canopy);
    assert_eq!(
        validate_records(&v5, bounds),
        Err(vec![LimitViolation::BranchIdVersionMismatch {
            branch: BranchId::Canopy,
            tx_version: V5_TX_VERSION,
        }])
    );

    let mut v6 = v6_plan();
    v6.header.consensus_branch_id = u32::from(BranchId::Nu6_2);
    assert_eq!(
        validate_records(&v6, bounds),
        Err(vec![LimitViolation::BranchIdVersionMismatch {
            branch: BranchId::Nu6_2,
            tx_version: V6_TX_VERSION,
        }])
    );

    let unknown = u32::MAX;
    v6.header.consensus_branch_id = unknown;
    assert_eq!(
        validate_records(&v6, bounds),
        Err(vec![LimitViolation::UnknownBranchId { got: unknown }])
    );

    let nu8 = u32::from(BranchId::Nu8);
    v6.header.consensus_branch_id = nu8;
    assert_eq!(
        validate_records(&v6, &DeviceBounds::NU7),
        Err(vec![LimitViolation::BranchIdUnsupportedByDevice {
            got: nu8
        }])
    );
    validate_records(&v6, &DeviceBounds::V3_12_0)
        .expect("v3.12.0 accepts the NU8 header on the standard stream");
}

#[test]
fn orchard_deposits_are_refused_from_nu6_3_but_ironwood_deposits_are_open() {
    let bounds = &DeviceBounds::V3_9_4;
    let mut deposit = orchard_action_vector();
    core::mem::swap(&mut deposit.spend_value, &mut deposit.value);
    let mut trailer = orchard_trailer_vector();
    trailer.value_sum = -trailer.value_sum;
    let input = TransparentInputRecord {
        value: trailer.value_sum.unsigned_abs(),
        ..transparent_input_record()
    };

    let mut v5 = v5_plan();
    v5.transparent_inputs.push(input.clone());
    v5.orchard_actions = vec![deposit.clone()];
    v5.orchard_trailer = Some(trailer.clone());
    v5.header.consensus_branch_id = u32::from(BranchId::Nu6_2);
    assert_eq!(validate_records(&v5, bounds), Ok(()));
    v5.header.consensus_branch_id = u32::from(BranchId::Nu6_3);
    assert_eq!(
        validate_records(&v5, bounds),
        Err(vec![LimitViolation::OrchardPoolClosedToDeposits {
            branch: BranchId::Nu6_3,
        }])
    );

    let mut v6 = v6_plan();
    v6.transparent_inputs.push(input);
    v6.orchard_actions = v5.orchard_actions;
    v6.orchard_trailer = v5.orchard_trailer;
    assert_eq!(
        validate_records(&v6, bounds),
        Err(vec![LimitViolation::OrchardPoolClosedToDeposits {
            branch: BranchId::Nu6_3,
        }])
    );
    v6.orchard_actions.clear();
    v6.orchard_trailer = None;
    v6.ironwood_actions = Some(vec![deposit]);
    v6.ironwood_trailer = Some(trailer);
    assert_eq!(validate_records(&v6, bounds), Ok(()));
}

#[test]
fn raw_shielded_paths_match_across_pools_and_skip_malformed_paths() {
    const OTHER_ACCOUNT: u32 = HARDENED | 1;
    let mut plan = v6_plan();
    plan.ironwood_actions = Some(vec![orchard_action_vector()]);
    plan.ironwood_trailer = Some(orchard_trailer_vector());
    let bounds = &DeviceBounds::V3_9_4;
    assert_eq!(validate_records(&plan, bounds), Ok(()));

    let ironwood = &mut plan.ironwood_actions.as_mut().unwrap()[0];
    ironwood.zip32_derivation.path.0[2] = OTHER_ACCOUNT;
    assert_eq!(
        validate_records(&plan, bounds),
        Err(vec![LimitViolation::ShieldedPathMismatch {
            section: Section::Ironwood,
            index: 0,
        }])
    );

    plan.orchard_actions[0].zip32_derivation.path.0.clear();
    assert_eq!(
        validate_records(&plan, bounds),
        Err(vec![LimitViolation::NonCompliantPath {
            section: Section::Orchard,
            index: 0,
            reason: "a shielded path must have three ZIP 32 components",
        }])
    );
}

#[test]
fn raw_trailers_must_match_their_actions_and_cannot_hide_orchard_deposits() {
    let mut plan = v6_plan();
    let mut deposit = orchard_action_vector();
    core::mem::swap(&mut deposit.spend_value, &mut deposit.value);
    plan.orchard_actions[0] = deposit;
    plan.ironwood_actions = Some(vec![orchard_action_vector()]);
    let mut wrong_ironwood_trailer = orchard_trailer_vector();
    wrong_ironwood_trailer.value_sum = 0;
    plan.ironwood_trailer = Some(wrong_ironwood_trailer);
    assert_eq!(
        validate_records(&plan, &DeviceBounds::V3_9_4),
        Err(vec![
            LimitViolation::ShieldedValueSumMismatch {
                section: Section::Orchard,
            },
            LimitViolation::ShieldedValueSumMismatch {
                section: Section::Ironwood,
            },
            LimitViolation::OrchardPoolClosedToDeposits {
                branch: BranchId::Nu6_3,
            },
        ])
    );
}

#[test]
fn v6_plan_moves_the_finished_marker_to_the_ironwood_command() {
    let plan = v6_plan();
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_9_2), Ok(()));

    let apdus = plan.to_apdus().unwrap();
    let last = apdus.last().unwrap();
    assert_eq!(last.ins(), 0x58);
    assert_eq!(last.p1(), p1::FIRST); // the empty bundle is one packet
    assert_eq!(last.p2(), p2::PCZT_FINISHED);
    assert_eq!(last.data(), [0x00]);

    // Every Orchard packet, including the last, continues.
    assert!(apdus
        .iter()
        .filter(|a| a.ins() == 0x56)
        .all(|a| a.p2() == p2::PCZT_CONTINUE));
}

#[test]
fn a_v6_plan_without_an_ironwood_bundle_is_rejected() {
    let mut plan = v6_plan();
    plan.ironwood_actions = None;
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs
        .iter()
        .any(|e| matches!(e, LimitViolation::IronwoodBundleMismatch { .. })));
}

#[test]
fn an_ironwood_bundle_on_a_v5_plan_is_rejected() {
    let mut plan = v5_plan();
    plan.ironwood_actions = Some(Vec::new());
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs
        .iter()
        .any(|e| matches!(e, LimitViolation::IronwoodBundleMismatch { .. })));
}

#[test]
fn a_pczt_version_mismatch_is_rejected() {
    let mut plan = v5_plan();
    plan.header.pczt_version = PCZT_VERSION_V6;
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs
        .iter()
        .any(|e| matches!(e, LimitViolation::PcztVersionMismatch { .. })));
}

#[test]
fn eleven_actions_exceed_the_device_limit() {
    let mut plan = v5_plan();
    plan.orchard_actions = vec![orchard_action_vector(); 11];
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs.iter().any(|e| matches!(
        e,
        LimitViolation::TooManyRecords {
            section: Section::Orchard,
            got: 11,
            max: 10
        }
    )));
}

/// `TooManyRecords` for every section on every bounds set: exactly the bound
/// passes and one more fails, so the tables in `DeviceBounds` are what the
/// validator enforces — the two transparent-input cells the v3.9.3 pin moved,
/// the output bound it left alone, and both fallback sets included.
#[test]
fn every_record_bound_is_enforced_on_every_bounds_set() {
    let input = || TransparentInputRecord {
        prevout_txid: [0x31; 32],
        prevout_index: 1,
        sequence: None,
        value: 50_000,
        script_pubkey: p2pkh_script(),
        sighash_type: SIGHASH_ALL,
        derivation: transparent_derivation(),
    };
    let output = || TransparentOutputRecord::new(40_000, p2pkh_script(), None);
    let sections = [
        Section::TransparentInput,
        Section::TransparentOutput,
        Section::Orchard,
        Section::Ironwood,
    ];
    for (name, bounds) in [
        ("3.9.2", DeviceBounds::V3_9_2),
        ("3.9.3", DeviceBounds::V3_9_3),
        ("3.9.4", DeviceBounds::V3_9_4),
        ("3.12.0", DeviceBounds::V3_12_0),
        ("most restrictive", DeviceBounds::MOST_RESTRICTIVE),
        ("most permissive", DeviceBounds::MOST_PERMISSIVE),
    ] {
        for section in sections {
            let max = match section {
                Section::TransparentInput => bounds.transparent_inputs(),
                Section::TransparentOutput => bounds.transparent_outputs(),
                Section::Orchard => bounds.orchard_actions(),
                Section::Ironwood => bounds.ironwood_actions(),
            };
            let plan_with = |n: usize| {
                let mut plan = if section == Section::Ironwood {
                    v6_plan()
                } else {
                    v5_plan()
                };
                match section {
                    Section::TransparentInput => {
                        plan.transparent_inputs = (0..n).map(|_| input()).collect();
                    }
                    Section::TransparentOutput => {
                        plan.transparent_outputs = (0..n).map(|_| output()).collect();
                    }
                    Section::Orchard => plan.orchard_actions = vec![orchard_action_vector(); n],
                    Section::Ironwood => {
                        plan.ironwood_actions = Some(vec![orchard_action_vector(); n]);
                        plan.ironwood_trailer = Some(orchard_trailer_vector());
                    }
                }
                plan
            };
            let too_many = |violations: &[LimitViolation]| {
                violations.iter().find_map(|v| match v {
                    LimitViolation::TooManyRecords {
                        section: s,
                        got,
                        max,
                    } if *s == section => Some((*got, *max)),
                    _ => None,
                })
            };

            let at_bound = validate_records(&plan_with(max), &bounds)
                .err()
                .unwrap_or_default();
            assert_eq!(
                too_many(&at_bound),
                None,
                "{name}: {section:?} at its bound of {max}"
            );
            let over = validate_records(&plan_with(max + 1), &bounds)
                .expect_err("one past the bound is refused");
            assert_eq!(
                too_many(&over),
                Some((max + 1, max)),
                "{name}: {section:?} one past its bound: {over:?}"
            );
        }
    }
}

/// `MOST_PERMISSIVE` is, count for count, the largest of the real sets;
/// `MOST_RESTRICTIVE` is the smallest; and every set carries both review
/// budgets, at the one value the firmware defines. They are the two sets a
/// caller chooses between for a version the crate has not been checked
/// against, and each is a hand-maintained copy of the same numbers: a pin move
/// that raises a bound and forgets one of them would turn a pre-flight into a
/// spurious refusal, or an unrecognised app into an optimistic one.
#[test]
fn the_fallback_bounds_bracket_every_real_set() {
    let real = [
        DeviceBounds::V3_6_0,
        DeviceBounds::V3_9_2,
        DeviceBounds::V3_9_3,
        DeviceBounds::V3_9_4,
        DeviceBounds::NU7,
        DeviceBounds::V3_12_0,
    ];
    let most = DeviceBounds::MOST_PERMISSIVE;
    let strictest = DeviceBounds::MOST_RESTRICTIVE;

    /// A count's name and how to read it off a bounds set.
    type Count = (&'static str, fn(&DeviceBounds) -> usize);
    let counts: [Count; 5] = [
        ("transparent inputs", |b| b.transparent_inputs()),
        ("transparent outputs", |b| b.transparent_outputs()),
        ("Orchard actions", |b| b.orchard_actions()),
        ("Ironwood actions", |b| b.ironwood_actions()),
        ("change outputs", |b| b.change_outputs()),
    ];
    for (what, count) in counts {
        let over_real = real.iter().map(count);
        assert_eq!(count(&most), over_real.clone().max().unwrap(), "{what}");
        assert_eq!(count(&strictest), over_real.min().unwrap(), "{what}");
    }
    // A hashed memo is reviewable on the permissive set exactly when some real
    // app can review it, and on the restrictive set only when every one can.
    assert_eq!(
        most.hashed_memo_review(),
        real.iter().any(DeviceBounds::hashed_memo_review)
    );
    assert_eq!(
        strictest.hashed_memo_review(),
        real.iter().all(DeviceBounds::hashed_memo_review)
    );
    for branch in [
        BranchId::Sprout,
        BranchId::Overwinter,
        BranchId::Sapling,
        BranchId::Blossom,
        BranchId::Heartwood,
        BranchId::Canopy,
        BranchId::Nu5,
        BranchId::Nu6,
        BranchId::Nu6_1,
        BranchId::Nu6_2,
        BranchId::Nu6_3,
        BranchId::Nu7,
        BranchId::Nu8,
    ] {
        let accepts =
            |bounds: &DeviceBounds| bounds.branch_support(branch) == BranchSupport::Accepted;
        assert_eq!(accepts(&most), real.iter().any(accepts), "{branch:?}");
        assert_eq!(accepts(&strictest), real.iter().all(accepts), "{branch:?}");
    }
    assert!(most.nu7_branch());
    assert!(!strictest.nu7_branch());

    for bounds in [most, strictest].iter().chain(real.iter()) {
        assert_eq!(
            bounds.displayed_shielded_outputs(),
            MAX_DISPLAYED_SHIELDED_OUTPUTS
        );
        assert_eq!(bounds.retained_memo_bytes(), MAX_RETAINED_MEMO_BYTES);
    }
    assert_eq!(MAX_CHANGE_OUTPUTS, 1);
    assert_eq!(strictest.retained_shielded_outputs(), None);
    assert_eq!(DeviceBounds::V3_9_4.retained_shielded_outputs(), None);
    assert_eq!(DeviceBounds::NU7.retained_shielded_outputs(), Some(6));
    assert_eq!(DeviceBounds::V3_12_0.retained_shielded_outputs(), Some(6));
    assert_eq!(most.retained_shielded_outputs(), Some(6));
    // The budgets are the firmware's, exactly (`src/consts.rs` and
    // `src/parser/pczt.rs` @ `22dc385`).
    assert_eq!(MAX_DISPLAYED_SHIELDED_OUTPUTS, 4);
    assert_eq!(MAX_RETAINED_MEMO_BYTES, 1024);
}

#[test]
fn an_oversized_script_is_rejected() {
    let mut plan = v5_plan();
    plan.transparent_inputs.push(TransparentInputRecord {
        prevout_txid: [0; 32],
        prevout_index: 0,
        sequence: None,
        value: 0,
        script_pubkey: vec![0x00; MAX_SCRIPT_SIZE + 1],
        sighash_type: SIGHASH_ALL,
        derivation: transparent_derivation(),
    });
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs.iter().any(|e| matches!(
        e,
        LimitViolation::ScriptTooLong {
            section: Section::TransparentInput,
            index: 0,
            got: 253
        }
    )));
}

#[test]
fn a_non_standard_output_script_is_rejected() {
    let mut plan = v5_plan();
    plan.transparent_outputs.push(TransparentOutputRecord::new(
        1,
        vec![0x6A, 0x04, 1, 2, 3, 4], // OP_RETURN
        None,
    ));
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs
        .iter()
        .any(|e| matches!(e, LimitViolation::NonStandardOutputScript { index: 0 })));
}

/// `check_output_displayable` answers `None` for a zero-valued output before
/// it looks at the script, on both pins, so the value is checked here like the
/// script shape is.
#[test]
fn a_zero_valued_transparent_output_is_rejected() {
    let mut plan = v5_plan();
    plan.transparent_outputs
        .push(TransparentOutputRecord::new(0, p2pkh_script(), None));
    let errs = validate_records(&plan, &DeviceBounds::V3_9_3).unwrap_err();
    assert_eq!(
        errs,
        vec![LimitViolation::ZeroValuedTransparentOutput { index: 0 }]
    );

    // One zatoshi is an output the device reviews.
    plan.transparent_outputs[0].value = 1;
    validate_records(&plan, &DeviceBounds::V3_9_3).expect("a valued P2PKH output is accepted");
}

/// The signing-key locator has to pay the input, or the device signs with a
/// key that cannot spend it and the signature is never applicable.
#[test]
fn an_input_whose_derivation_does_not_pay_its_script_is_rejected() {
    let mut plan = v5_plan();
    let mut derivation = transparent_derivation();
    derivation.pubkey[1] ^= 0xFF;
    plan.transparent_inputs.push(TransparentInputRecord {
        prevout_txid: [0; 32],
        prevout_index: 0,
        sequence: None,
        value: 0,
        script_pubkey: p2pkh_script(),
        sighash_type: SIGHASH_ALL,
        derivation,
    });
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert_eq!(
        errs,
        vec![LimitViolation::DerivationPubkeyMismatch {
            section: Section::TransparentInput,
            index: 0
        }]
    );

    // The consistent record passes, so it is the key and not the shape.
    plan.transparent_inputs[0].derivation = transparent_derivation();
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_9_2), Ok(()));
}

/// The same rule for an output that arrives with a derivation: it claims to be
/// change, and the claim is only true of a P2PKH output paying that key.
#[test]
fn an_output_whose_derivation_does_not_pay_its_script_is_rejected() {
    let mut plan = v5_plan();
    let mut derivation = transparent_change_derivation();
    derivation.pubkey[1] ^= 0xFF;
    plan.transparent_outputs.push(TransparentOutputRecord::new(
        1,
        p2pkh_script(),
        Some(derivation),
    ));
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert_eq!(
        errs,
        vec![LimitViolation::DerivationPubkeyMismatch {
            section: Section::TransparentOutput,
            index: 0
        }]
    );

    // A P2SH output is a standard output, but no derivation can pay it.
    let mut p2sh = vec![0xA9, 0x14];
    p2sh.extend_from_slice(&[0x33; 20]);
    p2sh.push(0x87);
    plan.transparent_outputs[0] =
        TransparentOutputRecord::new(1, p2sh, Some(transparent_change_derivation()));
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert_eq!(
        errs,
        vec![LimitViolation::DerivationPubkeyMismatch {
            section: Section::TransparentOutput,
            index: 0
        }]
    );

    // Consistent, and without a derivation at all, both pass.
    plan.transparent_outputs[0] =
        TransparentOutputRecord::new(1, p2pkh_script(), Some(transparent_change_derivation()));
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_9_2), Ok(()));
    plan.transparent_outputs[0].derivation = None;
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_9_2), Ok(()));
}

#[test]
fn a_non_sighash_all_input_is_rejected() {
    let mut plan = v5_plan();
    plan.transparent_inputs.push(TransparentInputRecord {
        prevout_txid: [0; 32],
        prevout_index: 0,
        sequence: None,
        value: 0,
        script_pubkey: p2pkh_script(),
        sighash_type: 0x81, // SIGHASH_ALL | ANYONECANPAY
        derivation: transparent_derivation(),
    });
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs.iter().any(|e| matches!(
        e,
        LimitViolation::UnsupportedSighashType {
            index: 0,
            got: 0x81
        }
    )));
}

#[test]
fn a_missing_bundle_trailer_is_rejected() {
    let mut plan = v5_plan();
    plan.orchard_trailer = None;
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs
        .iter()
        .any(|e| matches!(e, LimitViolation::TrailerMismatch { .. })));
}

#[test]
fn an_orchard_action_may_not_carry_a_note_plaintext_version() {
    let mut plan = v5_plan();
    plan.orchard_actions[0].note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs.iter().any(|e| matches!(
        e,
        LimitViolation::BadNotePlaintextVersion {
            section: Section::Orchard,
            ..
        }
    )));
}

#[test]
fn an_ironwood_action_must_declare_note_version_three() {
    let mut plan = v6_plan();
    let mut action = orchard_action_vector();
    action.note_plaintext_version = Some(0x02);
    plan.ironwood_actions = Some(vec![action]);
    plan.ironwood_trailer = Some(orchard_trailer_vector());

    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs.iter().any(|e| matches!(
        e,
        LimitViolation::BadNotePlaintextVersion {
            section: Section::Ironwood,
            got: Some(0x02),
            ..
        }
    )));
}

#[test]
fn an_unknown_coin_type_is_rejected() {
    let mut plan = v5_plan();
    plan.header.coin_type = 0;
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs
        .iter()
        .any(|e| matches!(e, LimitViolation::UnknownCoinType { got: 0 })));

    // The mirror: both coin types with a device build are accepted.
    for coin_type in [COIN_TYPE_MAINNET, COIN_TYPE_TESTNET] {
        let mut plan = v5_plan();
        plan.header.coin_type = coin_type;
        plan.orchard_actions[0].zip32_derivation.path.0[1] = coin_type | HARDENED;
        assert_eq!(
            validate_records(&plan, &DeviceBounds::V3_9_2),
            Ok(()),
            "{coin_type}"
        );
    }
}

/// A trailer on an empty bundle is the other half of the rule a missing
/// trailer breaks: an empty bundle forbids one.
#[test]
fn a_trailer_on_an_empty_bundle_is_rejected() {
    let mut plan = v5_plan();
    plan.orchard_actions = Vec::new();
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(errs.iter().any(|e| matches!(
        e,
        LimitViolation::TrailerMismatch {
            section: Section::Orchard,
            actions: 0,
            has_trailer: true
        }
    )));
}

/// An Ironwood action may declare note version three or leave the byte out;
/// only another version is refused.
#[test]
fn an_ironwood_action_may_declare_note_version_three_or_nothing() {
    for version in [Some(NOTE_VERSION_IRONWOOD), None] {
        let mut plan = v6_plan();
        let mut action = orchard_action_vector();
        action.note_plaintext_version = version;
        plan.ironwood_actions = Some(vec![action]);
        plan.ironwood_trailer = Some(orchard_trailer_vector());
        let violations = validate_records(&plan, &DeviceBounds::V3_9_2)
            .err()
            .unwrap_or_default();
        assert!(
            !violations
                .iter()
                .any(|e| matches!(e, LimitViolation::BadNotePlaintextVersion { .. })),
            "{version:?}: {violations:?}"
        );
    }
}

/// A well-formed input paying [`p2pkh_script`] with [`transparent_derivation`]
/// as its signing-key locator.
fn transparent_input_record() -> TransparentInputRecord {
    TransparentInputRecord {
        prevout_txid: [0x11; 32],
        prevout_index: 0,
        sequence: None,
        value: 1_000_000,
        script_pubkey: p2pkh_script(),
        sighash_type: SIGHASH_ALL,
        derivation: transparent_derivation(),
    }
}

/// A signing path longer than the firmware's `Bip32Path` holds is refused at
/// the records, naming the input, rather than by the encoder.
#[test]
fn an_over_long_input_path_is_rejected() {
    let mut plan = v5_plan();
    let mut input = transparent_input_record();
    input.derivation.path = DerivationPath(vec![0x8000_002C; MAX_PATH_COMPONENTS + 1]);
    plan.transparent_inputs = vec![input];
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(
        errs.iter().any(|e| matches!(
            e,
            LimitViolation::PathTooLong {
                section: Section::TransparentInput,
                index: 0,
                got,
            } if *got == MAX_PATH_COMPONENTS + 1
        )),
        "{errs:?}"
    );

    // At the APDU width bound it is still the wrong shape for an input.
    let mut plan = v5_plan();
    let mut input = transparent_input_record();
    input.derivation.path = DerivationPath(vec![0x8000_002C; MAX_PATH_COMPONENTS]);
    plan.transparent_inputs = vec![input];
    assert!(matches!(
        validate_records(&plan, &DeviceBounds::V3_9_2)
            .unwrap_err()
            .as_slice(),
        [LimitViolation::NonCompliantPath {
            section: Section::TransparentInput,
            index: 0,
            ..
        }]
    ));
}

#[test]
fn records_require_the_path_kind_for_each_section() {
    let mut plan = v6_plan();
    let transparent = transparent_input_record();
    let bip44 = transparent.derivation.path.clone();
    let zip32 = plan.orchard_actions[0].zip32_derivation.path.clone();
    plan.transparent_inputs.push(transparent);
    plan.transparent_outputs.push(TransparentOutputRecord::new(
        plan.transparent_inputs[0].value,
        p2pkh_script(),
        Some(transparent_change_derivation()),
    ));
    plan.ironwood_actions = Some(vec![orchard_action_vector()]);
    plan.ironwood_trailer = Some(orchard_trailer_vector());
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_9_4), Ok(()));

    plan.transparent_inputs[0].derivation.path = zip32;
    plan.transparent_outputs[0].derivation = Some(transparent_derivation());
    plan.orchard_actions[0].zip32_derivation.path = bip44;
    plan.ironwood_actions.as_mut().unwrap()[0]
        .zip32_derivation
        .path = DerivationPath(vec![]);
    let violations = validate_records(&plan, &DeviceBounds::V3_9_4).unwrap_err();
    let sections: Vec<_> = violations
        .iter()
        .map(|violation| match violation {
            LimitViolation::NonCompliantPath {
                section, index: 0, ..
            } => *section,
            other => panic!("unexpected violation: {other:?}"),
        })
        .collect();
    assert_eq!(
        sections,
        [
            Section::TransparentInput,
            Section::TransparentOutput,
            Section::Orchard,
            Section::Ironwood,
        ]
    );
}

/// A transaction version the device has no parser for is refused at the
/// header.
#[test]
fn an_unsupported_tx_version_is_rejected() {
    let mut plan = v5_plan();
    plan.header.tx_version = 4;
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert!(
        errs.iter().any(|e| matches!(
            e,
            LimitViolation::UnsupportedTxVersion {
                tx_version: 4,
                version_group_id: V5_VERSION_GROUP_ID,
            }
        )),
        "{errs:?}"
    );
}

#[test]
fn caps_gate_a_v6_plan_on_an_old_app() {
    let caps = DeviceCaps::from_version(3, 8, 0);
    assert_eq!(validate_against_caps(&v5_plan(), &caps), Ok(()));

    let errs = validate_against_caps(&v6_plan(), &caps).unwrap_err();
    assert!(errs
        .iter()
        .any(|e| matches!(e, LimitViolation::IronwoodUnsupported { .. })));
}

#[test]
fn caps_gate_everything_on_a_pre_pczt_app() {
    let caps = DeviceCaps::from_version(3, 5, 0);
    let errs = validate_against_caps(&v5_plan(), &caps).unwrap_err();
    assert!(errs
        .iter()
        .any(|e| matches!(e, LimitViolation::PcztUnsupported { .. })));
}

// ---------------------------------------------------------------------------
// Network mapping
// ---------------------------------------------------------------------------

#[test]
fn main_and_test_map_and_regtest_is_refused() {
    assert_eq!(Network::try_from(NetworkType::Main), Ok(Network::Main));
    assert_eq!(Network::try_from(NetworkType::Test), Ok(Network::Test));
    let refused = Network::try_from(NetworkType::Regtest);
    assert_eq!(refused, Err(UnsupportedNetwork(NetworkType::Regtest)));
    assert_eq!(
        refused.map_err(|e| e.network_type()),
        Err(NetworkType::Regtest)
    );
}

// ---------------------------------------------------------------------------
// Fee
// ---------------------------------------------------------------------------

/// The device's fee check, run on the plan: `review_outputs`
/// (`src/parser/pczt/common.rs`, the same at `22dc385` and `0e048bb`)
/// refuses a transaction whose transparent inputs plus shielded value
/// balances are less than its transparent outputs, at the packet carrying
/// `P2_PCZT_FINISHED`, after everything has been streamed.
#[test]
fn a_negative_fee_is_rejected() {
    let paying = |value: u64| TransparentOutputRecord::new(value, p2pkh_script(), None);
    let negative_fee = |errs: &[LimitViolation]| {
        errs.iter()
            .any(|e| matches!(e, LimitViolation::NegativeFee))
    };

    // No transparent input; the Orchard trailer contributes +10_000_000.
    let mut plan = v5_plan();
    assert_eq!(
        plan.orchard_trailer.as_ref().map(|t| t.value_sum),
        Some(10_000_000)
    );
    plan.transparent_outputs = vec![paying(50_000_000)];
    let errs = validate_records(&plan, &DeviceBounds::V3_9_3).unwrap_err();
    assert!(negative_fee(&errs), "{errs:?}");

    // Exactly the shielded balance out is a zero fee, which the device takes.
    plan.transparent_outputs = vec![paying(10_000_000)];
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_9_3), Ok(()));

    // A transparent input makes up the difference; one zatoshi less does not.
    plan.transparent_outputs = vec![paying(50_000_000)];
    plan.transparent_inputs = vec![TransparentInputRecord {
        value: 40_000_000,
        ..transparent_input_record()
    }];
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_9_3), Ok(()));
    plan.transparent_inputs[0].value = 39_999_999;
    let errs = validate_records(&plan, &DeviceBounds::V3_9_3).unwrap_err();
    assert!(negative_fee(&errs), "{errs:?}");

    // A negative shielded balance — a shielded output paid from transparent
    // inputs — counts against the fee the same way.
    let mut plan = v5_plan();
    let deposit = &mut plan.orchard_actions[0];
    core::mem::swap(&mut deposit.spend_value, &mut deposit.value);
    plan.orchard_trailer.as_mut().expect("a trailer").value_sum = -10_000_000;
    plan.transparent_inputs = vec![TransparentInputRecord {
        value: 9_999_999,
        ..transparent_input_record()
    }];
    let errs = validate_records(&plan, &DeviceBounds::V3_9_3).unwrap_err();
    assert!(negative_fee(&errs), "{errs:?}");
    plan.transparent_inputs[0].value = 10_000_000;
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_9_3), Ok(()));
}
