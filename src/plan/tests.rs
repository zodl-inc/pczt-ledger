use core::error::Error;

use crate::apdu::encode::*;
use crate::apply::ApplyError;
use crate::limits::*;
use crate::plan::{validate_plan, MemoDisplay, PlanError};
use crate::shape::ShapeError;
use crate::test_support::{p2pkh_script, transparent_derivation, v5_plan};

/// Two transparent change outputs are refused with no viewing key at all: the
/// transparent half of the change-output limit is read off the records, so it does
/// not wait for the shielded half to become countable.
#[test]
fn two_transparent_change_outputs_are_refused_without_viewing_keys() {
    let change = || TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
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
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
    };
    let raised = DeviceBounds {
        change_outputs: 2,
        ..DeviceBounds::V3_9_4
    };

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
    let empty_review = |displayed: usize, change: Option<usize>| crate::plan::Plan {
        displayed_shielded_outputs: displayed,
        shielded_change_outputs: change,
        ..v5_plan_with_outputs(Vec::new())
    };
    let refused = |plan: &crate::plan::Plan| {
        validate_plan(plan, &DeviceBounds::V3_9_4)
            .err()
            .unwrap_or_default()
            .contains(&LimitViolation::NoReviewableOutputs)
    };

    assert!(refused(&empty_review(0, Some(0))));
    // A shielded change output is on the device's list, and so is a
    // displayed one; either is enough.
    assert!(!refused(&empty_review(0, Some(1))));
    assert!(!refused(&empty_review(1, Some(0))));
    // Without keys a zero-valued output the OVK opens cannot be told from
    // padding, so nothing is refused.
    assert!(!refused(&empty_review(0, None)));
    // A transparent output is always on the list.
    let with_transparent = crate::plan::Plan {
        displayed_shielded_outputs: 0,
        shielded_change_outputs: Some(0),
        ..v5_plan_with_outputs(vec![TransparentOutputRecord {
            user_address: None,
            value: 1,
            script_pubkey: p2pkh_script(),
            derivation: None,
        }])
    };
    assert!(!refused(&with_transparent));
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
        displayed_shielded_outputs: 1,
        shielded_change_outputs: None,
        displayed_memos: None,
        zero_valued_displayed: Vec::new(),
        zero_valued_change: Vec::new(),
        declared_without_ovk: Vec::new(),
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
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
    };
    let twin = TransparentOutputRecord {
        user_address: None,
        value: 2,
        script_pubkey: p2pkh_script(),
        derivation: None,
    };
    let mut elsewhere = vec![0x76, 0xA9, 0x14];
    elsewhere.extend_from_slice(&[0x42; 20]);
    elsewhere.extend_from_slice(&[0x88, 0xAC]);
    let recipient = TransparentOutputRecord {
        user_address: None,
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

/// A plan with one external transparent output, `displayed` displayed shielded
/// outputs and `change` shielded change notes, as a plan built with viewing
/// keys reports them.
fn plan_with_shielded_counts(displayed: usize, change: usize) -> crate::plan::Plan {
    crate::plan::Plan {
        displayed_shielded_outputs: displayed,
        shielded_change_outputs: Some(change),
        displayed_memos: Some(Vec::new()),
        ..v5_plan_with_outputs(vec![external_recipient()])
    }
}

/// Every app that splits change refuses a full review beside a full change
/// split with its retained budget, and every app that does not refuses the
/// split itself, so the permissive set refuses it too.
#[test]
fn the_permissive_set_holds_the_retained_budget() {
    let full = plan_with_shielded_counts(MAX_DISPLAYED_SHIELDED_OUTPUTS, MAX_SPLIT_CHANGE_OUTPUTS);
    assert_eq!(
        validate_plan(&full, &DeviceBounds::MOST_PERMISSIVE).unwrap_err(),
        vec![LimitViolation::TooManyRetainedShieldedOutputs {
            got: MAX_DISPLAYED_SHIELDED_OUTPUTS + MAX_SPLIT_CHANGE_OUTPUTS,
            max: MAX_RETAINED_SHIELDED_OUTPUTS,
        }]
    );
}

/// A set that splits change refuses one shielded change note past the split
/// bound, alone, even with no displayed output to share the retained budget.
#[test]
fn a_split_set_refuses_shielded_change_past_the_split_bound() {
    let over = plan_with_shielded_counts(0, MAX_SPLIT_CHANGE_OUTPUTS + 1);
    for bounds in [DeviceBounds::V3_11_1, DeviceBounds::MOST_PERMISSIVE] {
        assert_eq!(
            validate_plan(&over, &bounds).unwrap_err(),
            vec![LimitViolation::TooManyChangeOutputs {
                got: MAX_SPLIT_CHANGE_OUTPUTS + 1,
                max: MAX_SPLIT_CHANGE_OUTPUTS,
                shielded: Some(MAX_SPLIT_CHANGE_OUTPUTS + 1),
            }]
        );
    }
}

/// A set that splits change still takes one transparent change output, and
/// refuses a second, alone and with no viewing key.
#[test]
fn a_split_set_refuses_a_second_transparent_change_output() {
    let change = || TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
    };
    assert_eq!(
        validate_plan(
            &v5_plan_with_outputs(vec![change()]),
            &DeviceBounds::V3_10_0
        ),
        Ok(())
    );
    assert_eq!(
        validate_plan(
            &v5_plan_with_outputs(vec![change(), change()]),
            &DeviceBounds::V3_10_0
        )
        .unwrap_err(),
        vec![LimitViolation::TooManyChangeOutputs {
            got: MAX_TRANSPARENT_CHANGE_OUTPUTS + 1,
            max: MAX_TRANSPARENT_CHANGE_OUTPUTS,
            shielded: Some(0),
        }]
    );
}

/// The transparent count of a set that splits change holds no shielded
/// change, whatever the plan's shielded change: with keys and change notes
/// beside two transparent change outputs, the transparent violation reports
/// none of its count as shielded, and its message counts transparent change.
#[test]
fn a_split_sets_transparent_change_count_holds_no_shielded_change() {
    let change = || TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
    };
    let plan = crate::plan::Plan {
        shielded_change_outputs: Some(MAX_SPLIT_CHANGE_OUTPUTS),
        ..v5_plan_with_outputs(vec![change(), change()])
    };
    let errs = validate_plan(&plan, &DeviceBounds::V3_11_1).unwrap_err();
    let transparent = LimitViolation::TooManyChangeOutputs {
        got: MAX_TRANSPARENT_CHANGE_OUTPUTS + 1,
        max: MAX_TRANSPARENT_CHANGE_OUTPUTS,
        shielded: Some(0),
    };
    assert!(errs.contains(&transparent), "{errs:?}");
    let shown = transparent.to_string();
    assert!(
        shown.contains("transparent change output(s), and at most"),
        "{shown}"
    );
    assert!(!shown.contains("of them shielded"), "{shown}");
}

/// A long text memo on a zero-valued output fills the memo budget of an app
/// up to v3.11.0, leaving none for the next displayed memo; an app from
/// v3.11.1 never decrypts the zero-valued output and keeps the whole budget
/// for the next one, and the output is refused there as unreviewed alone.
#[test]
fn a_zero_valued_outputs_memo_spends_the_budget_only_up_to_v3_11_0() {
    let plan = crate::plan::Plan {
        zero_valued_displayed: vec![(Section::Orchard, 0)],
        displayed_memos: Some(vec![
            (
                Section::Orchard,
                0,
                MemoDisplay::Text(MAX_RETAINED_MEMO_BYTES),
            ),
            (
                Section::Orchard,
                1,
                MemoDisplay::Text(MAX_RETAINED_MEMO_BYTES),
            ),
        ]),
        ..plan_with_shielded_counts(2, 0)
    };
    assert_eq!(
        validate_plan(&plan, &DeviceBounds::V3_10_0).unwrap_err(),
        vec![LimitViolation::MemoRetentionBudgetExceeded {
            section: Section::Orchard,
            index: 1,
            max: MAX_RETAINED_MEMO_BYTES,
        }]
    );
    assert_eq!(
        validate_plan(&plan, &DeviceBounds::V3_11_1).unwrap_err(),
        vec![LimitViolation::ZeroValuedOutputNotReviewed {
            section: Section::Orchard,
            index: 0,
        }]
    );
    assert_eq!(validate_plan(&plan, &DeviceBounds::MOST_PERMISSIVE), Ok(()));
}

/// From v3.10.0 shielded change may be split up to the bound beside one
/// recipient; the old sets keep the single change output.
#[test]
fn shielded_change_splits_only_from_v3_10_0() {
    let split = plan_with_shielded_counts(1, MAX_SPLIT_CHANGE_OUTPUTS);
    assert_eq!(validate_plan(&split, &DeviceBounds::V3_10_0), Ok(()));
    assert_eq!(validate_plan(&split, &DeviceBounds::V3_11_1), Ok(()));

    let errs = validate_plan(&split, &DeviceBounds::V3_9_4).unwrap_err();
    assert_eq!(
        errs,
        vec![LimitViolation::TooManyChangeOutputs {
            got: MAX_SPLIT_CHANGE_OUTPUTS,
            max: MAX_CHANGE_OUTPUTS,
            shielded: Some(MAX_SPLIT_CHANGE_OUTPUTS),
        }]
    );
}

/// The retained budget bounds displayed outputs and change notes together:
/// two recipients leave room for four change notes, not five.
#[test]
fn the_retained_budget_counts_displayed_outputs_and_change_together() {
    let fits = plan_with_shielded_counts(2, MAX_RETAINED_SHIELDED_OUTPUTS - 2);
    assert_eq!(validate_plan(&fits, &DeviceBounds::V3_11_1), Ok(()));

    let over = plan_with_shielded_counts(2, MAX_RETAINED_SHIELDED_OUTPUTS - 1);
    assert_eq!(
        validate_plan(&over, &DeviceBounds::V3_11_1).unwrap_err(),
        vec![LimitViolation::TooManyRetainedShieldedOutputs {
            got: MAX_RETAINED_SHIELDED_OUTPUTS + 1,
            max: MAX_RETAINED_SHIELDED_OUTPUTS,
        }]
    );
}

/// A transparent change output beside a shielded change note is refused by a
/// splitting app, which no longer counts them as one limit.
#[test]
fn transparent_and_shielded_change_are_refused_together() {
    let change = TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
    };
    let plan = crate::plan::Plan {
        displayed_shielded_outputs: 1,
        shielded_change_outputs: Some(1),
        displayed_memos: Some(Vec::new()),
        ..v5_plan_with_outputs(vec![change])
    };
    assert_eq!(
        validate_plan(&plan, &DeviceBounds::V3_11_1).unwrap_err(),
        vec![LimitViolation::TransparentAndShieldedChange { shielded: 1 }]
    );
}

/// With no external output the device shows the change notes, so shielding
/// into more notes than the displayed budget is refused; one recipient beside
/// the same notes is not.
#[test]
fn a_self_transfer_reveals_its_change_within_the_displayed_budget() {
    let self_transfer = |change| crate::plan::Plan {
        displayed_shielded_outputs: 0,
        shielded_change_outputs: Some(change),
        displayed_memos: Some(Vec::new()),
        ..v5_plan_with_outputs(Vec::new())
    };
    assert_eq!(
        validate_plan(
            &self_transfer(MAX_DISPLAYED_SHIELDED_OUTPUTS),
            &DeviceBounds::V3_11_1
        ),
        Ok(())
    );
    assert_eq!(
        validate_plan(
            &self_transfer(MAX_DISPLAYED_SHIELDED_OUTPUTS + 1),
            &DeviceBounds::V3_11_1
        )
        .unwrap_err(),
        vec![LimitViolation::TooManyRevealedChangeOutputs {
            got: MAX_DISPLAYED_SHIELDED_OUTPUTS + 1,
            max: MAX_DISPLAYED_SHIELDED_OUTPUTS,
        }]
    );
    assert_eq!(
        validate_plan(
            &plan_with_shielded_counts(0, MAX_DISPLAYED_SHIELDED_OUTPUTS + 1),
            &DeviceBounds::V3_11_1
        ),
        Ok(())
    );
}

/// A zero-valued output the OVK opens takes a displayed slot and its memo a
/// share of the budget up to v3.11.0, and neither from v3.11.1, which never
/// decrypts it and is refused it as unreviewed instead.
#[test]
fn zero_valued_outputs_leave_the_review_from_v3_11_1() {
    let five_shown = crate::plan::Plan {
        zero_valued_displayed: vec![(Section::Orchard, 0)],
        displayed_memos: Some(vec![(Section::Orchard, 0, MemoDisplay::Hashed)]),
        ..plan_with_shielded_counts(MAX_DISPLAYED_SHIELDED_OUTPUTS + 1, 0)
    };
    assert_eq!(
        validate_plan(&five_shown, &DeviceBounds::V3_11_1).unwrap_err(),
        vec![LimitViolation::ZeroValuedOutputNotReviewed {
            section: Section::Orchard,
            index: 0,
        }]
    );
    assert_eq!(
        validate_plan(&five_shown, &DeviceBounds::MOST_PERMISSIVE),
        Ok(())
    );
    let errs = validate_plan(&five_shown, &DeviceBounds::V3_10_0).unwrap_err();
    assert!(
        errs.contains(&LimitViolation::TooManyDisplayedShieldedOutputs {
            got: MAX_DISPLAYED_SHIELDED_OUTPUTS + 1,
            max: MAX_DISPLAYED_SHIELDED_OUTPUTS,
            exact: true,
        }),
        "{errs:?}"
    );
}

/// A zero-valued note the internal IVK opens is change up to v3.11.0 and a
/// dummy from v3.11.1, which settles it before any decryption: beside a
/// transparent change output it is refused only by the older app, and it
/// takes a change slot and a retained slot only there.
#[test]
fn zero_valued_change_leaves_the_change_count_from_v3_11_1() {
    let transparent_change = TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
    };
    let beside_transparent = crate::plan::Plan {
        displayed_shielded_outputs: 1,
        shielded_change_outputs: Some(1),
        displayed_memos: Some(Vec::new()),
        zero_valued_change: vec![(Section::Orchard, 1)],
        ..v5_plan_with_outputs(vec![transparent_change])
    };
    assert_eq!(
        validate_plan(&beside_transparent, &DeviceBounds::V3_10_0).unwrap_err(),
        vec![LimitViolation::TransparentAndShieldedChange { shielded: 1 }]
    );
    assert_eq!(
        validate_plan(&beside_transparent, &DeviceBounds::V3_11_1),
        Ok(())
    );

    // One recipient and one change note past the split bound, the extra one
    // zero-valued.
    let past_the_split = crate::plan::Plan {
        zero_valued_change: vec![(Section::Orchard, 1)],
        ..plan_with_shielded_counts(1, MAX_SPLIT_CHANGE_OUTPUTS + 1)
    };
    assert_eq!(
        validate_plan(&past_the_split, &DeviceBounds::V3_10_0).unwrap_err(),
        vec![
            LimitViolation::TooManyChangeOutputs {
                got: MAX_SPLIT_CHANGE_OUTPUTS + 1,
                max: MAX_SPLIT_CHANGE_OUTPUTS,
                shielded: Some(MAX_SPLIT_CHANGE_OUTPUTS + 1),
            },
            LimitViolation::TooManyRetainedShieldedOutputs {
                got: MAX_RETAINED_SHIELDED_OUTPUTS + 1,
                max: MAX_RETAINED_SHIELDED_OUTPUTS,
            },
        ]
    );
    assert_eq!(
        validate_plan(&past_the_split, &DeviceBounds::V3_11_1),
        Ok(())
    );
}

/// A zero-valued output the OVK opens is on the review of an app up to
/// v3.11.0 and not on that of an app from v3.11.1. Alone, it leaves the later
/// app an empty review; beside change notes and no other output, it leaves the
/// later app revealing the notes. The restrictive set asks both questions as
/// the later app does and the permissive set as the earlier one.
#[test]
fn a_zero_valued_output_fills_the_review_only_up_to_v3_11_0() {
    let lone = |change| crate::plan::Plan {
        displayed_shielded_outputs: 1,
        shielded_change_outputs: Some(change),
        displayed_memos: Some(vec![(Section::Orchard, 0, MemoDisplay::Empty)]),
        zero_valued_displayed: vec![(Section::Orchard, 0)],
        ..v5_plan_with_outputs(Vec::new())
    };

    let alone = lone(0);
    assert_eq!(validate_plan(&alone, &DeviceBounds::V3_10_0), Ok(()));
    assert_eq!(
        validate_plan(&alone, &DeviceBounds::MOST_PERMISSIVE),
        Ok(())
    );
    let unreviewed = LimitViolation::ZeroValuedOutputNotReviewed {
        section: Section::Orchard,
        index: 0,
    };
    for bounds in [DeviceBounds::V3_11_1, DeviceBounds::MOST_RESTRICTIVE] {
        assert_eq!(
            validate_plan(&alone, &bounds).unwrap_err(),
            vec![unreviewed.clone(), LimitViolation::NoReviewableOutputs]
        );
    }

    let revealed = LimitViolation::TooManyRevealedChangeOutputs {
        got: MAX_SPLIT_CHANGE_OUTPUTS,
        max: MAX_DISPLAYED_SHIELDED_OUTPUTS,
    };
    let beside_change = lone(MAX_SPLIT_CHANGE_OUTPUTS);
    assert_eq!(
        validate_plan(&beside_change, &DeviceBounds::V3_10_0),
        Ok(())
    );
    assert_eq!(
        validate_plan(&beside_change, &DeviceBounds::MOST_PERMISSIVE),
        Ok(())
    );
    assert_eq!(
        validate_plan(&beside_change, &DeviceBounds::V3_11_1).unwrap_err(),
        vec![unreviewed, revealed.clone()]
    );
    let errs = validate_plan(&beside_change, &DeviceBounds::MOST_RESTRICTIVE).unwrap_err();
    assert!(errs.contains(&revealed), "{errs:?}");
}

/// Every bounds set this crate knows, the two fallback sets included.
const EVERY_SET: [DeviceBounds; 9] = [
    DeviceBounds::V3_9_2,
    DeviceBounds::V3_9_3,
    DeviceBounds::V3_9_4,
    DeviceBounds::V3_10_0,
    DeviceBounds::V3_11_1,
    DeviceBounds::V3_11_3,
    DeviceBounds::V3_12_0,
    DeviceBounds::MOST_RESTRICTIVE,
    DeviceBounds::MOST_PERMISSIVE,
];

/// A zero-valued output the account's external OVK opens, beside a nonzero
/// recipient, is refused exactly where zero-valued outputs are not on the
/// review: on every set from v3.11.1 and on the restrictive set, whatever its
/// memo. The same plan with the output as padding, which no key opens, or as
/// zero-valued change, is refused nowhere.
#[test]
fn a_zero_valued_output_the_ovk_opens_is_refused_where_none_is_reviewed() {
    for memo in [MemoDisplay::Empty, MemoDisplay::Text(1)] {
        let opened = crate::plan::Plan {
            zero_valued_displayed: vec![(Section::Ironwood, 1)],
            displayed_memos: Some(vec![
                (Section::Ironwood, 0, MemoDisplay::Empty),
                (Section::Ironwood, 1, memo),
            ]),
            ..plan_with_shielded_counts(2, 0)
        };
        for bounds in EVERY_SET {
            let verdict = validate_plan(&opened, &bounds);
            if bounds.zero_valued_outputs_fill_review() {
                assert_eq!(verdict, Ok(()), "{memo:?} {bounds:?}");
            } else {
                assert_eq!(
                    verdict.unwrap_err(),
                    vec![LimitViolation::ZeroValuedOutputNotReviewed {
                        section: Section::Ironwood,
                        index: 1,
                    }],
                    "{memo:?} {bounds:?}"
                );
            }
        }
    }
    for bounds in [
        DeviceBounds::V3_11_1,
        DeviceBounds::V3_11_3,
        DeviceBounds::V3_12_0,
        DeviceBounds::MOST_RESTRICTIVE,
    ] {
        assert!(!bounds.zero_valued_outputs_fill_review(), "{bounds:?}");
    }

    let padding = crate::plan::Plan {
        displayed_memos: Some(vec![(Section::Ironwood, 0, MemoDisplay::Empty)]),
        ..plan_with_shielded_counts(1, 0)
    };
    let zero_valued_change = crate::plan::Plan {
        displayed_memos: Some(vec![(Section::Ironwood, 0, MemoDisplay::Empty)]),
        zero_valued_change: vec![(Section::Ironwood, 1)],
        ..plan_with_shielded_counts(1, 1)
    };
    for bounds in EVERY_SET {
        assert_eq!(validate_plan(&padding, &bounds), Ok(()), "{bounds:?}");
        assert_eq!(
            validate_plan(&zero_valued_change, &bounds),
            Ok(()),
            "{bounds:?}"
        );
    }
}

/// The refusal names the output and says what the user would miss.
#[test]
fn an_unreviewed_zero_valued_output_is_described_for_a_human() {
    let shown = LimitViolation::ZeroValuedOutputNotReviewed {
        section: Section::Ironwood,
        index: 3,
    }
    .to_string();
    assert!(
        shown.starts_with("Ironwood action 3 sends 0 ZEC"),
        "{shown}"
    );
    assert!(shown.contains("any memo it carries"), "{shown}");
}

/// A transparent output paying a third party: no derivation, and a script no
/// change output in these tests pays.
fn external_recipient() -> TransparentOutputRecord {
    let mut elsewhere = vec![0x76, 0xA9, 0x14];
    elsewhere.extend_from_slice(&[0x42; 20]);
    elsewhere.extend_from_slice(&[0x88, 0xAC]);
    TransparentOutputRecord {
        user_address: None,
        value: 3,
        script_pubkey: elsewhere,
        derivation: None,
    }
}

/// Verdict for verdict, `MOST_RESTRICTIVE` refuses whatever a real set
/// refuses, and whatever `MOST_PERMISSIVE` refuses every real set refuses,
/// over plans that vary everything the zero-valued model and the change and
/// memo rules read.
#[test]
fn the_fallback_bounds_bracket_every_real_verdict() {
    /// The most zero-valued outputs of each kind a plan here carries.
    const MOST_ZERO_VALUED: usize = 2;
    /// A text memo two of which fill the retention budget.
    const HALF_THE_MEMO_BUDGET: usize = MAX_RETAINED_MEMO_BYTES / 2;

    let real = [
        DeviceBounds::V3_9_2,
        DeviceBounds::V3_9_3,
        DeviceBounds::V3_9_4,
        DeviceBounds::V3_10_0,
        DeviceBounds::V3_11_1,
    ];
    let change = || TransparentOutputRecord {
        user_address: None,
        value: 1,
        script_pubkey: p2pkh_script(),
        derivation: Some(transparent_derivation()),
    };
    let transparent_shapes = [
        Vec::new(),
        vec![external_recipient()],
        vec![change()],
        vec![external_recipient(), change()],
    ];

    let mut plans = Vec::new();
    for outputs in &transparent_shapes {
        // Without keys: nothing shielded is classified.
        for displayed in 0..=MAX_DISPLAYED_SHIELDED_OUTPUTS + 1 {
            plans.push(crate::plan::Plan {
                displayed_shielded_outputs: displayed,
                ..v5_plan_with_outputs(outputs.clone())
            });
        }
        for memo in [MemoDisplay::Empty, MemoDisplay::Text(HALF_THE_MEMO_BUDGET)] {
            for displayed in 0..=MAX_DISPLAYED_SHIELDED_OUTPUTS + 1 {
                for zero_displayed in 0..=displayed.min(MOST_ZERO_VALUED) {
                    for change in 0..=MAX_RETAINED_SHIELDED_OUTPUTS {
                        for zero_change in 0..=change.min(MOST_ZERO_VALUED) {
                            plans.push(crate::plan::Plan {
                                displayed_shielded_outputs: displayed,
                                shielded_change_outputs: Some(change),
                                displayed_memos: Some(
                                    (0..displayed)
                                        .map(|index| (Section::Orchard, index, memo))
                                        .collect(),
                                ),
                                zero_valued_displayed: (0..zero_displayed)
                                    .map(|index| (Section::Orchard, index))
                                    .collect(),
                                zero_valued_change: (displayed..displayed + zero_change)
                                    .map(|index| (Section::Orchard, index))
                                    .collect(),
                                ..v5_plan_with_outputs(outputs.clone())
                            });
                        }
                    }
                }
            }
        }
    }

    for plan in &plans {
        let refused = |bounds: &DeviceBounds| validate_plan(plan, bounds).is_err();
        let shape = || {
            format!(
                "{} transparent, {} displayed ({} zero-valued), change {:?} ({} zero-valued)",
                plan.stream.transparent_outputs.len(),
                plan.displayed_shielded_outputs,
                plan.zero_valued_displayed.len(),
                plan.shielded_change_outputs,
                plan.zero_valued_change.len(),
            )
        };
        if real.iter().any(refused) {
            assert!(refused(&DeviceBounds::MOST_RESTRICTIVE), "{}", shape());
        }
        if refused(&DeviceBounds::MOST_PERMISSIVE) {
            assert!(real.iter().all(refused), "{}", shape());
        }
    }
}

/// `Plan`'s `Debug` form withholds the per-action lists of zero-valued change
/// and of declared outputs the external OVK does not open: a plan with entries
/// in both reads as one without, while the other fields still print.
#[test]
fn a_plans_debug_withholds_its_per_action_classifications() {
    let plain = plan_with_shielded_counts(1, 1);
    let classified = crate::plan::Plan {
        zero_valued_change: vec![(Section::Orchard, 0)],
        declared_without_ovk: vec![(Section::Ironwood, 0)],
        ..plain.clone()
    };
    let shown = format!("{classified:?}");
    assert!(
        shown.contains("zero_valued_change: \"[redacted]\""),
        "{shown}"
    );
    assert!(
        shown.contains("declared_without_ovk: \"[redacted]\""),
        "{shown}"
    );
    assert!(!shown.contains("Ironwood"), "{shown}");
    assert!(
        shown.contains("shielded_change_outputs: Some(1)"),
        "{shown}"
    );
    assert_eq!(shown, format!("{plain:?}"));
}

/// Each layer's refusal of an invalid PCZT names the upstream validation
/// failure it carries, and exposes it as its `source`.
#[test]
fn invalid_pczt_errors_name_the_validation_failure() {
    let failure = pczt::ValidationError::RepeatedOutpoint;
    let named = failure.to_string();

    let plan = PlanError::InvalidPczt(failure.clone());
    let shape = ShapeError::InvalidPczt(failure.clone());
    let apply = ApplyError::InvalidPczt(failure.clone());

    assert!(plan.to_string().contains(&named), "{plan}");
    assert!(shape.to_string().contains(&named), "{shape}");
    assert!(apply.to_string().contains(&named), "{apply}");
    assert_eq!(
        plan.source().map(ToString::to_string).as_deref(),
        Some(named.as_str())
    );
    assert_eq!(
        shape.source().map(ToString::to_string).as_deref(),
        Some(named.as_str())
    );
    assert_eq!(
        apply.source().map(ToString::to_string).as_deref(),
        Some(named.as_str())
    );
}
