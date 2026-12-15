use crate::apdu::encode::*;
use crate::apdu::*;
use crate::limits::*;
use crate::session::Network;
use orchard::keys::Scope;
use zcash_protocol::consensus::{BranchId, NetworkType};
use zeroize::Zeroize;

use crate::test_support::{
    orchard_action_vector, orchard_trailer_vector, p2pkh_script, transparent_derivation, v5_plan,
};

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
    assert!(!full.account_extension());
    assert!(!full.user_address_extension());

    let account_only = DeviceCaps::from_version(3, 10, 0);
    assert!(account_only.account_extension());
    assert!(!account_only.user_address_extension());

    let both = DeviceCaps::from_version(3, 11, 0);
    assert!(both.account_extension());
    assert!(both.user_address_extension());
}

/// Every released version from v3.9.3 gets its own set by exact match, the
/// v3.6.0–v3.9.2 line shares the oldest, and any other version from v3.9.3 up
/// — unreleased in between, or above the pin — gets none.
#[test]
fn every_released_version_maps_to_its_set() {
    let set = |v: (u8, u8, u8)| DeviceCaps::from_version(v.0, v.1, v.2).bounds();
    assert_eq!(set((3, 6, 0)), Some(DeviceBounds::V3_9_2));
    assert_eq!(set((3, 9, 2)), Some(DeviceBounds::V3_9_2));
    assert_eq!(set((3, 9, 3)), Some(DeviceBounds::V3_9_3));
    assert_eq!(set((3, 9, 4)), Some(DeviceBounds::V3_9_4));
    assert_eq!(set((3, 10, 0)), Some(DeviceBounds::V3_10_0));
    assert_eq!(set((3, 11, 0)), Some(DeviceBounds::V3_10_0));
    assert_eq!(set((3, 11, 1)), Some(DeviceBounds::V3_11_1));
    assert_eq!(set(BUILD_ONLY_RELEASE), Some(DeviceBounds::V3_11_1));
    assert_eq!(
        set(MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS),
        Some(DeviceBounds::V3_11_3)
    );
    assert_eq!(set(MIN_VERSION_NU8), Some(DeviceBounds::V3_12_0));
    assert_eq!(set(FIRMWARE_PIN), Some(DeviceBounds::V3_12_0));
    for unknown in [(3, 9, 5), (3, 10, 1), (3, 11, 4), ABOVE_PIN, (4, 0, 0)] {
        assert_eq!(set(unknown), None, "{unknown:?}");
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
    plan.header.tx_version = 6;
    plan.header.version_group_id = V6_VERSION_GROUP_ID;
    plan.ironwood_actions = Some(Vec::new());
    plan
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
    let output = || TransparentOutputRecord {
        user_address: None,
        value: 40_000,
        script_pubkey: p2pkh_script(),
        derivation: None,
    };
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
        ("3.10.0", DeviceBounds::V3_10_0),
        ("3.11.1", DeviceBounds::V3_11_1),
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
        DeviceBounds::V3_9_2,
        DeviceBounds::V3_9_3,
        DeviceBounds::V3_9_4,
        DeviceBounds::V3_10_0,
        DeviceBounds::V3_11_1,
        DeviceBounds::V3_11_3,
        DeviceBounds::V3_12_0,
    ];
    let most = DeviceBounds::MOST_PERMISSIVE;
    let strictest = DeviceBounds::MOST_RESTRICTIVE;

    /// A count's name and how to read it off a bounds set.
    type Count = (&'static str, fn(&DeviceBounds) -> usize);
    let counts: [Count; 6] = [
        ("transparent inputs", |b| b.transparent_inputs()),
        ("transparent outputs", |b| b.transparent_outputs()),
        ("Orchard actions", |b| b.orchard_actions()),
        ("Ironwood actions", |b| b.ironwood_actions()),
        ("change outputs", |b| b.change_outputs()),
        ("declared accounts", |b| b.declared_accounts()),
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
    // Likewise the branches, the change split, the user address extension, and
    // the review of a zero-valued
    // output (reviewing it is the stricter answer: it takes a displayed slot).
    type Flag = (&'static str, fn(&DeviceBounds) -> bool);
    let permissive_when_true: [Flag; 5] = [
        ("NU7 branch", |bounds| {
            bounds.branch_support(BranchId::Nu7) == BranchSupport::Accepted
        }),
        ("NU8 branch", |bounds| {
            bounds.branch_support(BranchId::Nu8) == BranchSupport::Accepted
        }),
        (
            "user address beside a declaration",
            DeviceBounds::account_with_user_address,
        ),
        ("change split", DeviceBounds::split_change),
        (
            "user address extension",
            DeviceBounds::user_address_extension,
        ),
    ];
    for (what, flag) in permissive_when_true {
        assert_eq!(flag(&most), real.iter().any(flag), "{what}");
        assert_eq!(flag(&strictest), real.iter().all(flag), "{what}");
    }
    assert_eq!(
        most.zero_valued_outputs_reviewed(),
        real.iter().all(DeviceBounds::zero_valued_outputs_reviewed)
    );
    assert_eq!(
        strictest.zero_valued_outputs_reviewed(),
        real.iter().any(DeviceBounds::zero_valued_outputs_reviewed)
    );
    // As outputs on the review, the other way round: an output on the review
    // is what keeps it from being empty, so the restrictive set counts a
    // zero-valued one there only when every real app does. Each real set
    // answers both questions alike.
    for bounds in &real {
        assert_eq!(
            bounds.zero_valued_outputs_fill_review(),
            bounds.zero_valued_outputs_reviewed
        );
    }
    assert_eq!(
        most.zero_valued_outputs_fill_review(),
        real.iter().any(DeviceBounds::zero_valued_outputs_reviewed)
    );
    assert_eq!(
        strictest.zero_valued_outputs_fill_review(),
        real.iter().all(DeviceBounds::zero_valued_outputs_reviewed)
    );
    // The retained budget: absent is unbounded. The permissive set splits
    // change, so it has the largest budget of the real sets that split change
    // when every one of them has one, and none otherwise; an app that does
    // not split change holds no more than its displayed budget and its one
    // change output, which must fit that budget. The restrictive set has the
    // smallest any real app has.
    let splitting = real.iter().filter(|bounds| bounds.split_change());
    let permissive_retained = if splitting
        .clone()
        .all(|bounds| bounds.retained_shielded_outputs().is_some())
    {
        splitting
            .filter_map(DeviceBounds::retained_shielded_outputs)
            .max()
    } else {
        None
    };
    assert_eq!(most.retained_shielded_outputs(), permissive_retained);
    if let Some(budget) = most.retained_shielded_outputs() {
        for bounds in real.iter().filter(|bounds| !bounds.split_change()) {
            assert!(bounds.displayed_shielded_outputs() + bounds.change_outputs() <= budget);
        }
    }
    assert_eq!(
        strictest.retained_shielded_outputs(),
        real.iter()
            .filter_map(DeviceBounds::retained_shielded_outputs)
            .min()
    );

    for bounds in [most, strictest].iter().chain(real.iter()) {
        assert_eq!(
            bounds.displayed_shielded_outputs(),
            MAX_DISPLAYED_SHIELDED_OUTPUTS
        );
        assert_eq!(bounds.retained_memo_bytes(), MAX_RETAINED_MEMO_BYTES);
        // One change output for a set that does not split change
        // (`is_change_found`), the split bound for one that does.
        let expected_change = if bounds.split_change() {
            MAX_SPLIT_CHANGE_OUTPUTS
        } else {
            MAX_CHANGE_OUTPUTS
        };
        assert_eq!(bounds.change_outputs(), expected_change);
    }
    assert_eq!(MAX_CHANGE_OUTPUTS, 1);
    // From v3.10.0 (`src/consts.rs`): six retained, five change notes beside
    // one recipient, four declared accounts.
    assert_eq!(MAX_RETAINED_SHIELDED_OUTPUTS, 6);
    assert_eq!(MAX_SPLIT_CHANGE_OUTPUTS, 5);
    assert_eq!(MAX_DECLARED_ACCOUNTS, 4);
    assert_eq!(MAX_TRANSPARENT_CHANGE_OUTPUTS, 1);
    // The budgets are the firmware's, exactly (`src/consts.rs` and
    // `src/parser/pczt.rs` @ `22dc385`).
    assert_eq!(MAX_DISPLAYED_SHIELDED_OUTPUTS, 4);
    assert_eq!(MAX_RETAINED_MEMO_BYTES, 1024);
}

/// Every branch before NU7 is accepted at the header on every bounds set; NU7
/// from v3.10.0's set and NU8 from v3.12.0's, and both on the permissive set
/// and neither on the restrictive one.
#[test]
fn branch_support_on_every_known_set() {
    let sets = [
        (
            "V3_9_2",
            DeviceBounds::V3_9_2,
            BranchSupport::RefusedAtHeader,
            BranchSupport::RefusedAtHeader,
        ),
        (
            "V3_9_3",
            DeviceBounds::V3_9_3,
            BranchSupport::RefusedAtHeader,
            BranchSupport::RefusedAtHeader,
        ),
        (
            "V3_9_4",
            DeviceBounds::V3_9_4,
            BranchSupport::RefusedAtHeader,
            BranchSupport::RefusedAtHeader,
        ),
        (
            "V3_10_0",
            DeviceBounds::V3_10_0,
            BranchSupport::Accepted,
            BranchSupport::RefusedAtHeader,
        ),
        (
            "V3_11_1",
            DeviceBounds::V3_11_1,
            BranchSupport::Accepted,
            BranchSupport::RefusedAtHeader,
        ),
        (
            "V3_11_3",
            DeviceBounds::V3_11_3,
            BranchSupport::Accepted,
            BranchSupport::RefusedAtHeader,
        ),
        (
            "V3_12_0",
            DeviceBounds::V3_12_0,
            BranchSupport::Accepted,
            BranchSupport::Accepted,
        ),
        (
            "MOST_RESTRICTIVE",
            DeviceBounds::MOST_RESTRICTIVE,
            BranchSupport::RefusedAtHeader,
            BranchSupport::RefusedAtHeader,
        ),
        (
            "MOST_PERMISSIVE",
            DeviceBounds::MOST_PERMISSIVE,
            BranchSupport::Accepted,
            BranchSupport::Accepted,
        ),
    ];
    let known = [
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
    ];
    for (name, bounds, nu7, nu8) in sets {
        for branch in known {
            assert_eq!(
                bounds.branch_support(branch),
                BranchSupport::Accepted,
                "{name} {branch:?}"
            );
        }
        assert_eq!(bounds.branch_support(BranchId::Nu7), nu7, "{name}");
        assert_eq!(bounds.branch_support(BranchId::Nu8), nu8, "{name}");
    }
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
    plan.transparent_outputs.push(TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: vec![0x6A, 0x04, 1, 2, 3, 4], // OP_RETURN
        derivation: None,
    });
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
    plan.transparent_outputs.push(TransparentOutputRecord {
        user_address: None,
        value: 0,
        script_pubkey: p2pkh_script(),
        derivation: None,
    });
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
    let mut derivation = transparent_derivation();
    derivation.pubkey[1] ^= 0xFF;
    plan.transparent_outputs.push(TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(derivation),
    });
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
    plan.transparent_outputs[0] = TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: p2sh,
        derivation: Some(transparent_derivation()),
    };
    let errs = validate_records(&plan, &DeviceBounds::V3_9_2).unwrap_err();
    assert_eq!(
        errs,
        vec![LimitViolation::DerivationPubkeyMismatch {
            section: Section::TransparentOutput,
            index: 0
        }]
    );

    // Consistent, and without a derivation at all, both pass.
    plan.transparent_outputs[0] = TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
    };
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

    // At the bound, the path is fine.
    let mut plan = v5_plan();
    let mut input = transparent_input_record();
    input.derivation.path = DerivationPath(vec![0x8000_002C; MAX_PATH_COMPONENTS]);
    plan.transparent_inputs = vec![input];
    assert!(!validate_records(&plan, &DeviceBounds::V3_9_2)
        .err()
        .unwrap_or_default()
        .iter()
        .any(|e| matches!(e, LimitViolation::PathTooLong { .. })));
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
    let paying = |value: u64| TransparentOutputRecord {
        user_address: None,
        value,
        script_pubkey: p2pkh_script(),
        derivation: None,
    };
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

/// What enters the Orchard pool in the deposit tests, all of it from one
/// transparent input, so the fee is zero.
const ORCHARD_DEPOSIT: i64 = 10_000_000;

/// A V6 plan whose Orchard bundle takes `orchard_value_sum` from a transparent
/// input of `transparent_in`, under `branch`.
fn orchard_balance_plan(
    branch: BranchId,
    orchard_value_sum: i64,
    transparent_in: u64,
) -> StreamPlan {
    let mut plan = v6_plan();
    plan.header.consensus_branch_id = u32::from(branch);
    plan.orchard_trailer.as_mut().expect("a trailer").value_sum = orchard_value_sum;
    plan.transparent_inputs = vec![TransparentInputRecord {
        value: transparent_in,
        ..transparent_input_record()
    }];
    plan
}

fn closed_to_deposits(errs: &[LimitViolation]) -> bool {
    errs.iter()
        .any(|e| matches!(e, LimitViolation::OrchardPoolClosedToDeposits { .. }))
}

/// `finish_orchard_value_sum_sign` refuses a negative Orchard `value_sum`
/// under the branches `orchard_pool_closed_to_deposits` names — NU6.3, NU7
/// and NU8 — however the rest of the transaction pays for it.
#[test]
fn a_deposit_into_orchard_is_refused_where_the_branch_closes_the_pool() {
    let deposit = ORCHARD_DEPOSIT.unsigned_abs();
    for branch in [BranchId::Nu6_3, BranchId::Nu7, BranchId::Nu8] {
        let plan = orchard_balance_plan(branch, -ORCHARD_DEPOSIT, deposit);
        let errs = validate_records(&plan, &DeviceBounds::MOST_PERMISSIVE).unwrap_err();
        assert_eq!(
            errs,
            vec![LimitViolation::OrchardPoolClosedToDeposits { branch }],
            "{branch:?}"
        );
        assert!(!errs[0].to_string().is_empty());

        // Zero and a withdrawal are what the pool still takes.
        for value_sum in [0, ORCHARD_DEPOSIT] {
            let plan = orchard_balance_plan(branch, value_sum, 0);
            assert_eq!(
                validate_records(&plan, &DeviceBounds::MOST_PERMISSIVE),
                Ok(()),
                "{branch:?} {value_sum}"
            );
        }
    }
}

/// The same deposit under a branch before NU6.3 is not refused, and a
/// negative Ironwood balance is not refused under any branch.
#[test]
fn a_deposit_is_refused_only_into_orchard_and_only_where_closed() {
    let deposit = ORCHARD_DEPOSIT.unsigned_abs();
    for branch in [
        BranchId::Nu5,
        BranchId::Nu6,
        BranchId::Nu6_1,
        BranchId::Nu6_2,
    ] {
        let plan = orchard_balance_plan(branch, -ORCHARD_DEPOSIT, deposit);
        let errs = validate_records(&plan, &DeviceBounds::MOST_PERMISSIVE)
            .err()
            .unwrap_or_default();
        assert!(!closed_to_deposits(&errs), "{branch:?}: {errs:?}");
    }

    for branch in [BranchId::Nu6_3, BranchId::Nu7, BranchId::Nu8] {
        let mut plan = orchard_balance_plan(branch, 0, deposit);
        let mut action = orchard_action_vector();
        action.note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
        plan.ironwood_actions = Some(vec![action]);
        plan.ironwood_trailer = Some(BundleTrailerRecord {
            value_sum: -ORCHARD_DEPOSIT,
            ..orchard_trailer_vector()
        });
        assert_eq!(
            validate_records(&plan, &DeviceBounds::MOST_PERMISSIVE),
            Ok(()),
            "{branch:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Output extensions
// ---------------------------------------------------------------------------

/// A destination account the extension may name.
const SOME_DECLARED_ACCOUNT: u32 = 3;
/// The value of the transparent output carrying a user address.
const PAID_VALUE: u64 = 1;
/// Filler for the Orchard receiver of the address the user entered.
const ORCHARD_FILL: u8 = 0x55;

/// Filler for the Sapling receiver of the address the user entered.
const SAPLING_FILL: u8 = 0x33;

/// The checked user address a declared Orchard output keeps beside its
/// declaration.
fn declared_user_address() -> UserAddressReceivers {
    UserAddressReceivers::new(
        PaidOutputKind::Shielded,
        vec![UserAddressReceiver::Sapling(
            [SAPLING_FILL; UA_SHIELDED_RECEIVER_LEN],
        )],
    )
    .expect("allowed")
}

/// A plan whose Orchard action declares a destination account, keeping a
/// user address beside it, and whose transparent output carries a user
/// address.
fn plan_with_both_extensions() -> StreamPlan {
    let mut plan = v5_plan();
    plan.orchard_actions[0].extension =
        Some(OutputExtension::DestinationAccount(SOME_DECLARED_ACCOUNT));
    plan.orchard_actions[0].declared_scope = Some(DeclaredScope(Scope::External));
    plan.orchard_actions[0].declared_user_address = Some(declared_user_address());
    let receivers = UserAddressReceivers::new(
        PaidOutputKind::Transparent,
        vec![UserAddressReceiver::Orchard(
            [ORCHARD_FILL; UA_SHIELDED_RECEIVER_LEN],
        )],
    )
    .expect("allowed");
    plan.transparent_outputs.push(
        TransparentOutputRecord::new(PAID_VALUE, p2pkh_script(), None)
            .with_user_address(receivers)
            .expect("an external output"),
    );
    plan
}

/// Whether the plan's Orchard action carries the user address after its
/// declaration.
fn paired(plan: &StreamPlan) -> bool {
    plan.orchard_actions[0].paired_user_address().is_some()
}

fn extension_tags(plan: &StreamPlan) -> (Option<u8>, bool) {
    (
        plan.orchard_actions[0]
            .extension()
            .map(OutputExtension::tag),
        plan.transparent_outputs[0].user_address().is_some(),
    )
}

#[test]
fn each_app_is_sent_only_the_extensions_it_reads() {
    let cases = [
        ((3, 9, 4), (None, false), false),
        ((3, 10, 0), (Some(OUTPUT_EXTENSION_ACCOUNT), false), false),
        ((3, 11, 0), (Some(OUTPUT_EXTENSION_ACCOUNT), true), false),
        (
            BUILD_ONLY_RELEASE,
            (Some(OUTPUT_EXTENSION_ACCOUNT), true),
            false,
        ),
        (
            MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS,
            (Some(OUTPUT_EXTENSION_ACCOUNT), true),
            true,
        ),
        (FIRMWARE_PIN, (Some(OUTPUT_EXTENSION_ACCOUNT), true), true),
    ];
    for (version, expected, pair) in cases {
        let caps = DeviceCaps::from_version(version.0, version.1, version.2);
        let unfitted = plan_with_both_extensions();
        assert_eq!(
            validate_against_caps(&unfitted, &caps).is_ok(),
            expected == (Some(OUTPUT_EXTENSION_ACCOUNT), true),
            "v{version:?} refuses what it cannot read"
        );
        let mut plan = unfitted;
        let bounds = caps.bounds().expect("a known version");
        fit_extensions_to_device(&mut plan, &caps, &bounds);
        assert_eq!(extension_tags(&plan), expected, "v{version:?}");
        assert_eq!(paired(&plan), pair, "v{version:?}");
        validate_against_caps(&plan, &caps).expect("a fitted plan is accepted");
        validate_records(&plan, &bounds).expect("a fitted plan is accepted");
        validate_extensions_against_bounds(&plan, &caps, &bounds)
            .expect("a fitted plan is accepted");
    }
}

#[test]
fn an_unread_extension_is_refused_by_name() {
    let caps = DeviceCaps::from_version(3, 10, 0);
    let violations =
        validate_against_caps(&plan_with_both_extensions(), &caps).expect_err("refused");
    assert_eq!(
        violations,
        vec![LimitViolation::OutputExtensionUnsupported {
            section: Section::TransparentOutput,
            index: 0,
            tag: OUTPUT_EXTENSION_USER_ADDRESS,
            version: (3, 10, 0),
        }]
    );
}

/// A version above the pin, for which no bounds set is chosen.
const ABOVE_PIN: (u8, u8, u8) = (3, 12, 1);

/// The next minor line above the pin, for which no bounds set is chosen.
const NEXT_MINOR_ABOVE_PIN: (u8, u8, u8) = (3, 13, 0);

/// An unreleased version between v3.11.3 and the first that accepts NU8, for
/// which no bounds set is chosen.
const UNRELEASED_BEFORE_NU8: (u8, u8, u8) = (3, 11, 4);

/// An app above the pin reads both tags by its caps, and is sent what the
/// caller's choice of set lets through: nothing under the strictest set, not
/// even the declared output's user address in place of its declaration, and
/// both under the most permissive.
#[test]
fn an_app_above_the_pin_is_sent_the_extensions_the_chosen_set_allows() {
    let caps = DeviceCaps::from_version(ABOVE_PIN.0, ABOVE_PIN.1, ABOVE_PIN.2);
    assert_eq!(caps.bounds(), None);
    assert!(caps.account_extension() && caps.user_address_extension());

    let mut plan = plan_with_both_extensions();
    fit_extensions_to_device(&mut plan, &caps, &DeviceBounds::MOST_RESTRICTIVE);
    assert_eq!(extension_tags(&plan), (None, false));

    let mut plan = plan_with_both_extensions();
    fit_extensions_to_device(&mut plan, &caps, &DeviceBounds::MOST_PERMISSIVE);
    assert_eq!(
        extension_tags(&plan),
        (Some(OUTPUT_EXTENSION_ACCOUNT), true)
    );
}

/// An unreleased version before the destination-account extension, for which
/// no bounds set is chosen.
const UNRELEASED_BEFORE_DECLARATIONS: (u8, u8, u8) = (3, 9, 5);

/// Every released version, by the version it reports.
const RELEASED: [(u8, u8, u8); 10] = [
    MIN_VERSION_PCZT,
    (3, 9, 2),
    MIN_VERSION_RAISED_BOUNDS,
    MIN_VERSION_MEMO_HASH_FIX,
    MIN_VERSION_SPLIT_CHANGE,
    MIN_VERSION_USER_ADDRESS,
    MIN_VERSION_ZERO_VALUE_DUMMIES,
    BUILD_ONLY_RELEASE,
    MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS,
    MIN_VERSION_NU8,
];

/// A set held to what an app reads delivers no extension the app does not
/// read and changes nothing else; held to a released version's own caps, its
/// own set delivers exactly what the caps read.
#[test]
fn bounds_are_held_to_the_extensions_the_app_reads() {
    let (major, minor, patch) = UNRELEASED_BEFORE_DECLARATIONS;
    let caps = DeviceCaps::from_version(major, minor, patch);
    assert_eq!(caps.bounds(), None);
    let permissive = DeviceBounds::MOST_PERMISSIVE;
    let held = permissive.for_app(&caps);
    assert!(!held.delivers_extension(OUTPUT_EXTENSION_ACCOUNT));
    assert!(!held.delivers_extension(OUTPUT_EXTENSION_USER_ADDRESS));
    assert!(!held.delivers_account_with_user_address());
    assert_eq!(
        DeviceBounds {
            declared_accounts: permissive.declared_accounts(),
            user_address_extension: permissive.user_address_extension(),
            account_with_user_address: permissive.account_with_user_address(),
            nu7_branch: permissive.nu7_branch,
            nu8_branch: permissive.nu8_branch,
            ..held
        },
        permissive
    );

    for (major, minor, patch) in RELEASED {
        let caps = DeviceCaps::from_version(major, minor, patch);
        let own = caps.bounds().expect("a released version");
        let held = own.for_app(&caps);
        assert_eq!(held.declared_accounts(), own.declared_accounts());
        assert_eq!(
            held.delivers_extension(OUTPUT_EXTENSION_ACCOUNT),
            caps.account_extension()
        );
        assert_eq!(
            held.delivers_extension(OUTPUT_EXTENSION_USER_ADDRESS),
            caps.user_address_extension()
        );
        assert_eq!(
            held.delivers_account_with_user_address(),
            caps.account_with_user_address()
        );
    }
}

/// Each consensus branch the app accepts is a threshold on its version: NU7
/// from v3.10.0, NU8 from v3.12.0, and both above the pin; every earlier branch
/// on every version.
#[test]
fn branch_acceptance_follows_the_version() {
    let accepts = |v: (u8, u8, u8)| {
        let caps = DeviceCaps::from_version(v.0, v.1, v.2);
        assert_eq!(
            caps.branch_support(BranchId::Nu6_3),
            BranchSupport::Accepted,
            "{v:?}"
        );
        (
            caps.branch_support(BranchId::Nu7),
            caps.branch_support(BranchId::Nu8),
        )
    };
    let neither = (
        BranchSupport::RefusedAtHeader,
        BranchSupport::RefusedAtHeader,
    );
    let nu7_only = (BranchSupport::Accepted, BranchSupport::RefusedAtHeader);
    let both = (BranchSupport::Accepted, BranchSupport::Accepted);
    assert_eq!(accepts(MIN_VERSION_MEMO_HASH_FIX), neither);
    assert_eq!(accepts(UNRELEASED_BEFORE_DECLARATIONS), neither);
    assert_eq!(accepts(MIN_VERSION_NU7), nu7_only);
    assert_eq!(accepts(MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS), nu7_only);
    assert_eq!(accepts(UNRELEASED_BEFORE_NU8), nu7_only);
    assert_eq!(accepts(MIN_VERSION_NU8), both);
    assert_eq!(accepts(ABOVE_PIN), both);
    assert_eq!(accepts(NEXT_MINOR_ABOVE_PIN), both);
}

/// Held to an app's caps, every set takes the caps' branch answer, widening
/// [`DeviceBounds::MOST_RESTRICTIVE`] for an app above the pin and narrowing
/// [`DeviceBounds::MOST_PERMISSIVE`] for an unreleased one below v3.12.0; a
/// released version's own set already agrees with its caps.
#[test]
fn bounds_are_held_to_the_branches_the_app_accepts() {
    let branches = [BranchId::Nu6_3, BranchId::Nu7, BranchId::Nu8];
    for version in [
        UNRELEASED_BEFORE_DECLARATIONS,
        UNRELEASED_BEFORE_NU8,
        ABOVE_PIN,
        NEXT_MINOR_ABOVE_PIN,
    ] {
        let caps = DeviceCaps::from_version(version.0, version.1, version.2);
        assert_eq!(caps.bounds(), None, "{version:?}");
        for set in [
            DeviceBounds::MOST_RESTRICTIVE,
            DeviceBounds::MOST_PERMISSIVE,
        ] {
            let held = set.for_app(&caps);
            for branch in branches {
                assert_eq!(
                    held.branch_support(branch),
                    caps.branch_support(branch),
                    "{version:?} {branch:?}"
                );
            }
        }
    }
    for (major, minor, patch) in RELEASED {
        let caps = DeviceCaps::from_version(major, minor, patch);
        let own = caps.bounds().expect("a released version");
        let held = own.for_app(&caps);
        for branch in branches {
            assert_eq!(
                own.branch_support(branch),
                caps.branch_support(branch),
                "{:?} {branch:?}",
                caps.version()
            );
            assert_eq!(
                held.branch_support(branch),
                own.branch_support(branch),
                "{:?} {branch:?}",
                caps.version()
            );
        }
    }
}

/// A declaration the app is not sent gives its place to the output's checked
/// user address when the app is sent that tag, and to nothing when it is not;
/// kept, it is sent alone to an app that does not accept the pair.
///
/// No named set declares no account while sending the user address, so the
/// set that reaches the swap is built here; the branch is defensive, for such
/// a set should one be added.
#[test]
fn a_removed_declaration_gives_its_place_to_the_user_address() {
    let caps = DeviceCaps::from_version(FIRMWARE_PIN.0, FIRMWARE_PIN.1, FIRMWARE_PIN.2);
    let declaring_none = DeviceBounds {
        declared_accounts: 0,
        ..DeviceBounds::V3_11_1
    };
    let mut plan = plan_with_both_extensions();
    fit_extensions_to_device(&mut plan, &caps, &declaring_none);
    assert_eq!(
        plan.orchard_actions[0].extension(),
        Some(&OutputExtension::UserAddress(declared_user_address()))
    );
    validate_against_caps(&plan, &caps).expect("a fitted plan is accepted");

    let sending_none = DeviceBounds {
        user_address_extension: false,
        ..declaring_none
    };
    let mut plan = plan_with_both_extensions();
    fit_extensions_to_device(&mut plan, &caps, &sending_none);
    assert_eq!(extension_tags(&plan), (None, false));

    // Kept, the declaration is sent alone.
    let mut plan = plan_with_both_extensions();
    fit_extensions_to_device(&mut plan, &caps, &DeviceBounds::V3_11_1);
    assert_eq!(
        plan.orchard_actions[0].extension(),
        Some(&OutputExtension::DestinationAccount(SOME_DECLARED_ACCOUNT))
    );
}

/// An app that accepts the pair is sent the user address after the
/// declaration; fitted again for one that does not, the user address goes
/// back beside the declaration, off the wire.
#[test]
fn a_paired_user_address_follows_the_bounds_it_is_fitted_to() {
    let caps = DeviceCaps::from_version(FIRMWARE_PIN.0, FIRMWARE_PIN.1, FIRMWARE_PIN.2);
    let mut plan = plan_with_both_extensions();
    fit_extensions_to_device(&mut plan, &caps, &DeviceBounds::V3_12_0);
    assert_eq!(
        plan.orchard_actions[0].paired_user_address(),
        Some(&declared_user_address())
    );
    assert_eq!(plan.orchard_actions[0].declared_user_address, None);

    fit_extensions_to_device(&mut plan, &caps, &DeviceBounds::V3_11_1);
    assert!(!paired(&plan));
    assert_eq!(
        plan.orchard_actions[0].declared_user_address,
        Some(declared_user_address())
    );
    assert_eq!(
        plan.orchard_actions[0].extension(),
        Some(&OutputExtension::DestinationAccount(SOME_DECLARED_ACCOUNT))
    );
}

/// A declared output the declared account's internal key opens is sent no
/// user address beside its declaration, even to an app that accepts the
/// pair: the app refuses one there.
#[test]
fn an_internal_declared_output_is_sent_no_paired_user_address() {
    let caps = DeviceCaps::from_version(FIRMWARE_PIN.0, FIRMWARE_PIN.1, FIRMWARE_PIN.2);
    let mut plan = plan_with_both_extensions();
    plan.orchard_actions[0].declared_scope = Some(DeclaredScope(Scope::Internal));
    fit_extensions_to_device(&mut plan, &caps, &DeviceBounds::V3_12_0);
    assert!(!paired(&plan));
    assert_eq!(
        plan.orchard_actions[0].extension(),
        Some(&OutputExtension::DestinationAccount(SOME_DECLARED_ACCOUNT))
    );
}

/// A plan with a declared output's user address paired with its declaration.
fn plan_with_a_pair(scope: Option<Scope>) -> StreamPlan {
    let mut plan = v5_plan();
    plan.orchard_actions[0].extension =
        Some(OutputExtension::DestinationAccount(SOME_DECLARED_ACCOUNT));
    plan.orchard_actions[0].declared_scope = scope.map(DeclaredScope);
    plan.orchard_actions[0].paired_user_address = Some(declared_user_address());
    plan
}

/// The pair reaches only an app that accepts it, on an output proven to pay
/// an external address of the declared account; anything else is refused
/// before the first APDU.
#[test]
fn a_pair_is_refused_where_the_app_would_refuse_it() {
    let pair =
        |section, index| LimitViolation::AccountWithUserAddressUnsupported { section, index };
    let internal =
        |section, index| LimitViolation::UserAddressOnInternalDeclaredOutput { section, index };

    let external = plan_with_a_pair(Some(Scope::External));
    for bounds in [
        DeviceBounds::V3_11_3,
        DeviceBounds::V3_12_0,
        DeviceBounds::MOST_PERMISSIVE,
    ] {
        validate_records(&external, &bounds).expect("this app accepts the pair");
    }
    for bounds in [
        DeviceBounds::V3_10_0,
        DeviceBounds::V3_11_1,
        DeviceBounds::MOST_RESTRICTIVE,
    ] {
        assert_eq!(
            validate_records(&external, &bounds),
            Err(vec![pair(Section::Orchard, 0)])
        );
    }

    for scope in [Some(Scope::Internal), None] {
        assert_eq!(
            validate_records(&plan_with_a_pair(scope), &DeviceBounds::V3_12_0),
            Err(vec![internal(Section::Orchard, 0)]),
            "{scope:?}"
        );
    }

    // Without the declaration the user address has nothing to follow.
    let mut undeclared = plan_with_a_pair(Some(Scope::External));
    undeclared.orchard_actions[0].extension = None;
    assert_eq!(
        validate_records(&undeclared, &DeviceBounds::V3_12_0),
        Err(vec![internal(Section::Orchard, 0)])
    );

    // The caps of an app before v3.11.3 refuse it as well, and so do the
    // strictest bounds held to an app above the pin.
    let before = DeviceCaps::from_version(
        BUILD_ONLY_RELEASE.0,
        BUILD_ONLY_RELEASE.1,
        BUILD_ONLY_RELEASE.2,
    );
    assert_eq!(
        validate_against_caps(&external, &before),
        Err(vec![pair(Section::Orchard, 0)])
    );
    let pinned = DeviceCaps::from_version(FIRMWARE_PIN.0, FIRMWARE_PIN.1, FIRMWARE_PIN.2);
    validate_against_caps(&external, &pinned).expect("the pinned app accepts the pair");
    let above = DeviceCaps::from_version(ABOVE_PIN.0, ABOVE_PIN.1, ABOVE_PIN.2);
    let violations =
        validate_extensions_against_bounds(&external, &above, &DeviceBounds::MOST_RESTRICTIVE)
            .expect_err("the strictest set sends no pair");
    assert!(
        violations.contains(&pair(Section::Orchard, 0)),
        "{violations:?}"
    );
    validate_extensions_against_bounds(&external, &above, &DeviceBounds::MOST_PERMISSIVE)
        .expect("the most permissive set sends the pair");
}

/// Skipping the fit for an app above the pin held to the strictest set leaves
/// extensions its caps read but its bounds do not deliver: the caps check
/// passes them, and the bounds check refuses each one. Once fitted, the plan
/// passes both.
#[test]
fn an_unfitted_plan_is_refused_by_the_bounds_it_is_held_to() {
    let caps = DeviceCaps::from_version(ABOVE_PIN.0, ABOVE_PIN.1, ABOVE_PIN.2);
    let unfitted = plan_with_both_extensions();
    validate_against_caps(&unfitted, &caps).expect("the caps read both tags");

    let violations =
        validate_extensions_against_bounds(&unfitted, &caps, &DeviceBounds::MOST_RESTRICTIVE)
            .expect_err("the strictest set delivers neither tag");
    assert_eq!(
        violations,
        vec![
            LimitViolation::OutputExtensionUnsupported {
                section: Section::TransparentOutput,
                index: 0,
                tag: OUTPUT_EXTENSION_USER_ADDRESS,
                version: ABOVE_PIN,
            },
            LimitViolation::OutputExtensionUnsupported {
                section: Section::Orchard,
                index: 0,
                tag: OUTPUT_EXTENSION_ACCOUNT,
                version: ABOVE_PIN,
            },
        ]
    );

    let mut fitted = plan_with_both_extensions();
    fit_extensions_to_device(&mut fitted, &caps, &DeviceBounds::MOST_RESTRICTIVE);
    validate_extensions_against_bounds(&fitted, &caps, &DeviceBounds::MOST_RESTRICTIVE)
        .expect("a fitted plan is accepted");

    validate_extensions_against_bounds(&unfitted, &caps, &DeviceBounds::MOST_PERMISSIVE)
        .expect("the most permissive set delivers both tags");
}

/// The receivers of a unified address beside a paid transparent receiver.
fn transparent_user_address() -> UserAddressReceivers {
    UserAddressReceivers::new(
        PaidOutputKind::Transparent,
        vec![UserAddressReceiver::Orchard(
            [ORCHARD_FILL; UA_SHIELDED_RECEIVER_LEN],
        )],
    )
    .expect("allowed")
}

/// A record that carries a change derivation and a user address is refused:
/// the app reads no extension after a derivation, so the address would not
/// be sent, and the record's own constructor refuses the pair.
#[test]
fn a_change_output_carrying_a_user_address_is_refused() {
    let mut plan = v5_plan();
    plan.transparent_outputs.push(TransparentOutputRecord {
        value: PAID_VALUE,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
        user_address: Some(transparent_user_address()),
    });
    assert_eq!(
        validate_records(&plan, &DeviceBounds::V3_11_1),
        Err(vec![LimitViolation::UserAddressOnChangeOutput { index: 0 }])
    );

    plan.transparent_outputs[0].user_address = None;
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_11_1), Ok(()));
}

/// An Ironwood action's extension follows its `notePlaintextVersion` byte; an
/// extension without the byte is refused, since the app would read its tag as
/// the version.
#[test]
fn an_ironwood_extension_needs_the_note_plaintext_version_byte() {
    for version in [None, Some(NOTE_VERSION_IRONWOOD)] {
        let mut plan = v6_plan();
        let mut action = orchard_action_vector();
        action.note_plaintext_version = version;
        action.extension = Some(OutputExtension::DestinationAccount(SOME_DECLARED_ACCOUNT));
        plan.ironwood_actions = Some(vec![action]);
        plan.ironwood_trailer = Some(orchard_trailer_vector());
        let result = validate_records(&plan, &DeviceBounds::V3_11_1);
        match version {
            None => assert_eq!(
                result,
                Err(vec![LimitViolation::BadNotePlaintextVersion {
                    section: Section::Ironwood,
                    index: 0,
                    got: None,
                }])
            ),
            Some(_) => assert_eq!(result, Ok(()), "{version:?}"),
        }
    }
}

/// A declared account above `MAX_DECLARED_ACCOUNT_INDEX` is refused; the
/// highest one the app accepts passes.
#[test]
fn a_declared_account_above_the_app_bound_is_refused() {
    let above = MAX_DECLARED_ACCOUNT_INDEX + 1;
    let mut plan = v5_plan();
    plan.orchard_actions[0].extension = Some(OutputExtension::DestinationAccount(above));
    assert_eq!(
        validate_records(&plan, &DeviceBounds::V3_11_1),
        Err(vec![LimitViolation::DeclaredAccountIndexOutOfRange {
            section: Section::Orchard,
            index: 0,
            got: above,
        }])
    );

    plan.orchard_actions[0].extension = Some(OutputExtension::DestinationAccount(
        MAX_DECLARED_ACCOUNT_INDEX,
    ));
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_11_1), Ok(()));
}

/// The same bound on an Ironwood action, whose version byte is present so
/// that the account is the one rule it breaks: the refusal names the Ironwood
/// pool, and the highest account passes.
#[test]
fn a_declared_ironwood_account_above_the_app_bound_is_refused() {
    let above = MAX_DECLARED_ACCOUNT_INDEX + 1;
    let declaring = |account| {
        let mut plan = v6_plan();
        let mut action = orchard_action_vector();
        action.note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
        action.extension = Some(OutputExtension::DestinationAccount(account));
        plan.ironwood_actions = Some(vec![action]);
        plan.ironwood_trailer = Some(orchard_trailer_vector());
        plan
    };
    assert_eq!(
        validate_records(&declaring(above), &DeviceBounds::V3_11_1),
        Err(vec![LimitViolation::DeclaredAccountIndexOutOfRange {
            section: Section::Ironwood,
            index: 0,
            got: above,
        }])
    );
    assert_eq!(
        validate_records(
            &declaring(MAX_DECLARED_ACCOUNT_INDEX),
            &DeviceBounds::V3_11_1
        ),
        Ok(())
    );
}

/// A user address whose receivers were checked for the other kind of output
/// is refused on either kind, and so is a transparent output's wiped, empty
/// value; the receivers built for the output pass.
#[test]
fn a_user_address_not_built_for_its_output_is_refused() {
    let mut plan = v5_plan();
    plan.orchard_actions[0].extension =
        Some(OutputExtension::UserAddress(transparent_user_address()));
    plan.transparent_outputs.push(TransparentOutputRecord {
        value: PAID_VALUE,
        script_pubkey: p2pkh_script(),
        derivation: None,
        user_address: Some(declared_user_address()),
    });
    assert_eq!(
        validate_records(&plan, &DeviceBounds::V3_11_1),
        Err(vec![
            LimitViolation::UserAddressNotForOutput {
                section: Section::TransparentOutput,
                index: 0,
            },
            LimitViolation::UserAddressNotForOutput {
                section: Section::Orchard,
                index: 0,
            },
        ])
    );

    let mut wiped = transparent_user_address();
    wiped.zeroize();
    plan.orchard_actions[0].extension = Some(OutputExtension::UserAddress(declared_user_address()));
    plan.transparent_outputs[0].user_address = Some(wiped);
    assert_eq!(
        validate_records(&plan, &DeviceBounds::V3_11_1),
        Err(vec![LimitViolation::UserAddressNotForOutput {
            section: Section::TransparentOutput,
            index: 0,
        }])
    );

    plan.transparent_outputs[0].user_address = Some(transparent_user_address());
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_11_1), Ok(()));
}

/// A zero-valued shielded output carrying a user address is refused, in
/// either pool; the same output with a value passes.
#[test]
fn a_user_address_on_a_zero_valued_shielded_output_is_refused() {
    let mut plan = v6_plan();
    for actions in [
        &mut plan.orchard_actions,
        plan.ironwood_actions.as_mut().expect("a V6 plan"),
    ] {
        let mut action = orchard_action_vector();
        action.value = 0;
        action.note_plaintext_version = None;
        action.extension = Some(OutputExtension::UserAddress(declared_user_address()));
        *actions = vec![action];
    }
    if let Some(ironwood) = plan.ironwood_actions.as_mut() {
        ironwood[0].note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
    }
    plan.ironwood_trailer = Some(orchard_trailer_vector());
    assert_eq!(
        validate_records(&plan, &DeviceBounds::V3_11_1),
        Err(vec![
            LimitViolation::UserAddressOnZeroValuedOutput {
                section: Section::Orchard,
                index: 0,
            },
            LimitViolation::UserAddressOnZeroValuedOutput {
                section: Section::Ironwood,
                index: 0,
            },
        ])
    );

    let paid = orchard_action_vector().value;
    plan.orchard_actions[0].value = paid;
    if let Some(ironwood) = plan.ironwood_actions.as_mut() {
        ironwood[0].value = paid;
    }
    assert_eq!(validate_records(&plan, &DeviceBounds::V3_11_1), Ok(()));
}
