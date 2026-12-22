use crate::apdu::encode::*;
use crate::limits::*;
use crate::plan::validate_plan;
use crate::test_support::{
    orchard_action_vector, orchard_trailer_vector, p2pkh_script, transparent_change_derivation,
    v5_plan,
};

use super::{ShieldedOutput, ShieldedOutputClassifications};

/// Two transparent change outputs are refused with no viewing key at all: the
/// transparent half of the change-output limit is read off the records, so it does
/// not wait for the shielded half to become countable.
#[test]
fn two_transparent_change_outputs_are_refused_without_viewing_keys() {
    let change = || TransparentOutputRecord {
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_change_derivation()),
    };

    assert_eq!(
        validate_plan(&v5_plan_with_outputs(vec![change()]), &DeviceBounds::V3_9_2),
        Ok(())
    );

    let errs = validate_plan(
        &v5_plan_with_outputs(vec![change(), change()]),
        &DeviceBounds::V3_9_2,
    )
    .unwrap_err();
    assert_eq!(
        errs,
        vec![LimitViolation::TooManyChangeOutputs {
            got: 2,
            max: 1,
            shielded: None
        }]
    );
}

/// The change-output check reads the limit from the bounds rather than
/// assuming one, so a firmware that raises it needs only a new set: under a
/// limit of two, two transparent change outputs pass and a third is refused.
#[test]
fn the_change_output_limit_comes_from_the_bounds() {
    let change = || TransparentOutputRecord {
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_change_derivation()),
    };
    let mut raised = DeviceBounds::V3_9_4;
    raised.rules.change = ChangeRule::Shared { max: 2 };

    assert_eq!(
        validate_plan(&v5_plan_with_outputs(vec![change(), change()]), &raised),
        Ok(())
    );
    let errs = validate_plan(
        &v5_plan_with_outputs(vec![change(), change(), change()]),
        &raised,
    )
    .unwrap_err();
    assert!(
        errs.contains(&LimitViolation::TooManyChangeOutputs {
            got: 3,
            max: 2,
            shielded: None
        }),
        "{errs:?}"
    );
}

/// A plan with nothing for the device to review — no transparent output, no
/// displayed shielded output, no shielded change — is refused when the keys
/// make those counts exact, and streamed when they do not.
#[test]
fn a_review_with_no_outputs_is_refused_with_viewing_keys() {
    let review = |orchard: Vec<ShieldedOutput>, keys_present: bool| {
        let mut plan = v5_plan_with_outputs(Vec::new());
        plan.shielded_outputs.orchard = orchard;
        plan.displayed_memos =
            keys_present.then(|| plan.review_memos(ShieldedOutputPolicy::Legacy).collect());
        plan
    };
    let refused = |plan: &crate::plan::Plan| {
        validate_plan(plan, &DeviceBounds::V3_9_4)
            .err()
            .unwrap_or_default()
            .contains(&LimitViolation::NoReviewableOutputs)
    };

    assert!(refused(&review(Vec::new(), true)));
    // A shielded change output is on the device's list, and so is a
    // displayed one; either is enough.
    assert!(!refused(&review(
        vec![ShieldedOutput::TEST_NONZERO_CHANGE],
        true
    )));
    assert!(!refused(&review(
        vec![ShieldedOutput::TEST_NONZERO_PAYMENT],
        true
    )));
    // Without keys a zero-valued output the OVK opens cannot be told from
    // padding, so nothing is refused.
    assert!(!refused(&review(Vec::new(), false)));
    // A transparent output is always on the list.
    let with_transparent = crate::plan::Plan {
        displayed_memos: Some(Vec::new()),
        shielded_outputs: ShieldedOutputClassifications {
            orchard: Vec::new(),
            ironwood: Vec::new(),
            policy: ShieldedOutputPolicy::Legacy,
        },
        ..v5_plan_with_outputs(vec![TransparentOutputRecord {
            value: 1,
            script_pubkey: p2pkh_script(),
            derivation: None,
        }])
    };
    assert!(!refused(&with_transparent));
}

#[test]
fn modern_review_limits_exclude_zero_change_and_memos_but_refuse_zero_payments() {
    let legacy = DeviceBounds::V3_9_3;
    let modern = DeviceBounds::V3_12_0;
    let plan_with = |output| {
        let mut plan = v5_plan_with_outputs(Vec::new());
        plan.shielded_outputs.orchard = vec![output];
        plan.displayed_memos = Some(plan.review_memos(ShieldedOutputPolicy::Legacy).collect());
        plan
    };
    let zero_change = plan_with(ShieldedOutput::TEST_NONZERO_CHANGE.with_zero_value());
    assert_eq!(zero_change.shielded_change_outputs(), Some(1));
    assert!(validate_plan(&zero_change, &legacy).is_ok());
    assert_eq!(
        validate_plan(&zero_change, &modern),
        Err(vec![LimitViolation::NoReviewableOutputs])
    );
    assert!(validate_plan(&plan_with(ShieldedOutput::TEST_NONZERO_CHANGE), &modern).is_ok());

    let zero_payment = plan_with(ShieldedOutput::TEST_NONZERO_PAYMENT.with_zero_value());
    assert_eq!(zero_payment.displayed_shielded_outputs(), 1);
    assert_eq!(
        validate_plan(&zero_payment, &legacy),
        Err(vec![LimitViolation::HashedMemoUnsupported {
            section: Section::Orchard,
            index: 0
        }])
    );
    assert_eq!(
        validate_plan(&zero_payment, &modern),
        Err(vec![
            LimitViolation::ZeroValuedOutputNotReviewed {
                section: Section::Orchard,
                index: 0
            },
            LimitViolation::NoReviewableOutputs,
        ])
    );
}

#[test]
fn modern_review_detects_all_zero_shielded_outputs_without_viewing_keys() {
    let legacy = DeviceBounds::V3_9_4;
    let modern = DeviceBounds::V3_12_0;
    let mut plan = v5_plan_with_outputs(Vec::new());
    assert!(validate_plan(&plan, &modern).is_ok());
    plan.shielded_outputs.orchard =
        vec![ShieldedOutput::TEST_NONZERO_WITHOUT_KEYS.with_zero_value()];
    assert!(validate_plan(&plan, &legacy).is_ok());
    assert_eq!(
        validate_plan(&plan, &modern),
        Err(vec![LimitViolation::NoReviewableOutputs])
    );
    plan.stream
        .transparent_outputs
        .push(TransparentOutputRecord {
            value: 1,
            script_pubkey: p2pkh_script(),
            derivation: None,
        });
    assert!(validate_plan(&plan, &modern).is_ok());
}

#[test]
fn orchard_and_ironwood_share_display_and_memo_budgets_in_stream_order() {
    let mut plan = v5_plan_with_outputs(Vec::new());
    plan.stream.header.tx_version = V6_TX_VERSION;
    plan.stream.header.version_group_id = V6_VERSION_GROUP_ID;
    plan.stream.header.pczt_version = PCZT_VERSION_V6;
    plan.stream.header.consensus_branch_id = zcash_protocol::consensus::BranchId::Nu6_3.into();
    let mut ironwood = orchard_action_vector();
    ironwood.note_plaintext_version = Some(NOTE_VERSION_IRONWOOD);
    let payment = ShieldedOutput::TEST_NONZERO_PAYMENT;
    let (major, minor, patch) = MIN_VERSION_SPLIT_CHANGE;
    let bounds = DeviceCaps::from_version(major, minor, patch)
        .bounds()
        .unwrap();
    let per_pool = bounds.displayed_shielded_outputs / 2;
    let mut populate = |ironwood_count| {
        let bundle = |count| BundleTrailerRecord {
            value_sum: orchard_trailer_vector().value_sum * i64::try_from(count).unwrap(),
            ..orchard_trailer_vector()
        };
        plan.stream.orchard_actions = vec![orchard_action_vector(); per_pool];
        plan.stream.orchard_trailer = Some(bundle(per_pool));
        plan.stream.ironwood_actions = Some(vec![ironwood.clone(); ironwood_count]);
        plan.stream.ironwood_trailer = Some(bundle(ironwood_count));
        plan.shielded_outputs.orchard = vec![payment; per_pool];
        plan.shielded_outputs.ironwood = vec![payment; ironwood_count];
        plan.displayed_memos = Some(plan.review_memos(ShieldedOutputPolicy::Legacy).collect());
        validate_plan(
            &plan,
            &DeviceBounds {
                retained_memo_bytes: bounds.displayed_shielded_outputs * MEMO_HASH_DISPLAY_LEN,
                ..bounds
            },
        )
    };
    assert_eq!(populate(per_pool), Ok(()));
    assert_eq!(
        populate(per_pool + 1),
        Err(vec![
            LimitViolation::MemoRetentionBudgetExceeded {
                section: Section::Ironwood,
                index: per_pool,
                max: bounds.displayed_shielded_outputs * MEMO_HASH_DISPLAY_LEN,
            },
            LimitViolation::TooManyDisplayedShieldedOutputs {
                got: bounds.displayed_shielded_outputs + 1,
                max: bounds.displayed_shielded_outputs,
                exact: true,
            },
        ])
    );
}

/// A V5 plan with no transparent inputs and the given outputs, built without
/// viewing keys.
fn v5_plan_with_outputs(outputs: Vec<TransparentOutputRecord>) -> crate::plan::Plan {
    crate::plan::Plan {
        stream: StreamPlan {
            transparent_outputs: outputs,
            ..v5_plan()
        },
        global: crate::plan::GlobalFields {
            tx_version: 5,
            version_group_id: V5_VERSION_GROUP_ID,
            consensus_branch_id: zcash_protocol::consensus::BranchId::Nu5,
            fallback_lock_time: None,
            expiry_height: zcash_protocol::consensus::BlockHeight::from_u32(2_500_000),
            coin_type: COIN_TYPE_MAINNET,
            tx_modifiable: 0,
        },
        orchard_real_spends: Vec::new(),
        ironwood_real_spends: Vec::new(),
        shielded_outputs: ShieldedOutputClassifications {
            orchard: vec![ShieldedOutput::TEST_NONZERO_WITHOUT_KEYS],
            ironwood: Vec::new(),
            policy: ShieldedOutputPolicy::Legacy,
        },
        displayed_memos: None,
        missing_zip32: Vec::new(),
    }
}

/// An unmarked output paying the change output's address is refused, on
/// either side of it: the device classifies change per output, so it would
/// show this one as a payment to a third party. An unmarked output paying
/// anywhere else is the ordinary recipient.
#[test]
fn an_unmarked_output_paying_the_change_address_is_refused() {
    let change = TransparentOutputRecord {
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_change_derivation()),
    };
    let twin = TransparentOutputRecord {
        value: 2,
        script_pubkey: p2pkh_script(),
        derivation: None,
    };
    let mut elsewhere = vec![0x76, 0xA9, 0x14];
    elsewhere.extend_from_slice(&[0x42; 20]);
    elsewhere.extend_from_slice(&[0x88, 0xAC]);
    let recipient = TransparentOutputRecord {
        value: 3,
        script_pubkey: elsewhere,
        derivation: None,
    };

    assert_eq!(
        validate_plan(
            &v5_plan_with_outputs(vec![change.clone(), recipient]),
            &DeviceBounds::V3_9_2
        ),
        Ok(())
    );

    let errs = validate_plan(
        &v5_plan_with_outputs(vec![change.clone(), twin.clone()]),
        &DeviceBounds::V3_9_2,
    )
    .unwrap_err();
    assert_eq!(
        errs,
        vec![LimitViolation::UnmarkedChangeOutput {
            change: 0,
            index: 1
        }]
    );

    let errs = validate_plan(
        &v5_plan_with_outputs(vec![twin, change]),
        &DeviceBounds::V3_9_2,
    )
    .unwrap_err();
    assert_eq!(
        errs,
        vec![LimitViolation::UnmarkedChangeOutput {
            change: 1,
            index: 0
        }]
    );
}

// ---------------------------------------------------------------------------
// Memo rendering
// ---------------------------------------------------------------------------

/// `memo_display`'s classification, case by case as the firmware's
/// `memo_display` (`src/parser/pczt.rs` @ `22dc385`) reads a memo.
#[test]
fn memos_are_classified_the_way_the_device_renders_them() {
    use crate::plan::{memo_display, MemoDisplay};

    let mut memo = [0u8; 512];
    assert_eq!(memo_display(&memo), MemoDisplay::Empty, "all zeros");
    memo[0] = 0xF6;
    assert_eq!(
        memo_display(&memo),
        MemoDisplay::Empty,
        "the empty-memo tag"
    );

    let mut memo = [0u8; 512];
    memo[..5].copy_from_slice(b"hello");
    assert_eq!(
        memo_display(&memo),
        MemoDisplay::Text(5),
        "text retains its length up to the last nonzero byte"
    );
    assert_eq!(memo_display(&[b'x'; 512]), MemoDisplay::Text(512));

    // A control byte, a non-ASCII byte, or a tag past 0xF4 is hashed.
    let mut memo = [0u8; 512];
    memo[..3].copy_from_slice(b"a\x01b");
    assert_eq!(memo_display(&memo), MemoDisplay::Hashed);
    let mut memo = [0u8; 512];
    memo[..2].copy_from_slice("é".as_bytes());
    assert_eq!(memo_display(&memo), MemoDisplay::Hashed);
    let mut memo = [0u8; 512];
    memo[0] = 0xF5;
    assert_eq!(memo_display(&memo), MemoDisplay::Hashed);
    let mut memo = [0u8; 512];
    memo[0] = 0xF6;
    memo[1] = 0x01;
    assert_eq!(
        memo_display(&memo),
        MemoDisplay::Hashed,
        "the empty tag followed by anything nonzero is not an empty memo"
    );
}
