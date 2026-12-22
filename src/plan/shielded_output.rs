use core::fmt;

use orchard::{bundle::BundleVersion, pczt::Action};

use crate::limits::{Section, ShieldedOutputPolicy};
use crate::viewing::AccountViewingKeys;

use super::{memo_display, MemoDisplay, PlanError};

/// What the account's keys established about an output. These facts let a
/// legacy plan be checked against other bounds without re-opening the note.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opening {
    KeysAbsent,
    Unopened,
    Change {
        memo: MemoDisplay,
        sender_recoverable: bool,
    },
    CompactOnly {
        outgoing: Option<MemoDisplay>,
    },
    Outgoing {
        memo: MemoDisplay,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShieldedOutput {
    value: OutputValue,
    opening: Opening,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputValue {
    Nonzero,
    Zero,
    ZeroWithUserAddress,
}

impl fmt::Debug for ShieldedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShieldedOutput([redacted])")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Review {
    Change,
    /// `None` is the nonzero-output estimate for a plan without viewing keys.
    Displayed(Option<MemoDisplay>),
    Dummy,
    Unknown,
    UnreviewedPayment,
    Unopened,
}

impl ShieldedOutput {
    #[cfg(test)]
    pub(super) const TEST_NONZERO_WITHOUT_KEYS: Self = Self {
        value: OutputValue::Nonzero,
        opening: Opening::KeysAbsent,
    };

    #[cfg(test)]
    pub(super) const TEST_NONZERO_CHANGE: Self = Self {
        value: OutputValue::Nonzero,
        opening: Opening::Change {
            memo: MemoDisplay::Empty,
            sender_recoverable: false,
        },
    };

    #[cfg(test)]
    pub(super) const TEST_NONZERO_PAYMENT: Self = Self {
        value: OutputValue::Nonzero,
        opening: Opening::Outgoing {
            memo: MemoDisplay::Hashed,
        },
    };

    #[cfg(test)]
    pub(super) fn with_zero_value(self) -> Self {
        Self {
            value: OutputValue::Zero,
            ..self
        }
    }

    /// The caller has verified the declared note commitment and any supplied
    /// `user_address` against the paid receiver and transaction network.
    pub(super) fn classify(
        action: &Action,
        bundle_version: BundleVersion,
        keys: Option<&AccountViewingKeys>,
        section: Section,
        index: usize,
    ) -> Result<Self, PlanError> {
        let declared_value = action.output().value().ok_or(PlanError::MissingField {
            section,
            index,
            field: "output.value",
        })?;
        let value = if declared_value.inner() != 0 {
            OutputValue::Nonzero
        } else if action.output().user_address().is_some() {
            OutputValue::ZeroWithUserAddress
        } else {
            OutputValue::Zero
        };
        let Some(keys) = keys else {
            return Ok(Self {
                value,
                opening: Opening::KeysAbsent,
            });
        };
        let no_domain =
            |error: orchard::pczt::UnsupportedBundleVersion| PlanError::UnsupportedBundleVersion {
                section,
                index,
                bundle_version: error.bundle_version(),
            };

        // The compact trial checks the same note prefix and commitment as the
        // full trial. Its failure rules out a full IVK match. A compact match
        // is sufficient through v3.11.0, but `decipher_change_with_ivk`
        // requires the entire ciphertext to authenticate from v3.11.1.
        let compact = keys
            .opens_as_change(action, bundle_version)
            .map_err(no_domain)?;
        let change_memo = if compact {
            keys.decrypt_change_memo(action, bundle_version)
                .map_err(no_domain)?
                .as_ref()
                .map(memo_display)
        } else {
            None
        };
        let opening = if let Some(memo) = change_memo {
            // Ordinary wallet change and fabricated padding have no external
            // sender OVK. For an otherwise ambiguous zero, authenticated
            // sender recovery is affirmative evidence of a payment.
            let sender_recoverable = value == OutputValue::Zero
                && memo == MemoDisplay::Empty
                && keys
                    .recover_declared_output(action, bundle_version)
                    .map_err(no_domain)?
                    .is_some();
            Opening::Change {
                memo,
                sender_recoverable,
            }
        } else {
            let outgoing = keys
                .recover_declared_output(action, bundle_version)
                .map_err(no_domain)?
                .as_ref()
                .map(memo_display);
            match (compact, outgoing) {
                (true, outgoing) => Opening::CompactOnly { outgoing },
                (false, Some(memo)) => Opening::Outgoing { memo },
                (false, None) if value != OutputValue::Nonzero => Opening::Unopened,
                (false, None) => return Err(PlanError::UndecryptableOutput { section, index }),
            }
        };
        Ok(Self { value, opening })
    }

    pub(crate) fn is_zero(self) -> bool {
        self.value != OutputValue::Nonzero
    }

    pub(crate) fn review(self, policy: ShieldedOutputPolicy) -> Review {
        // `recognize_undeclared_orchard_output` and its Ironwood twin settle
        // explicit zero amounts by commitment before any trial. The host
        // still checks for a payment that would silently go unreviewed.
        if self.is_zero() && policy == ShieldedOutputPolicy::AuthenticatedChange {
            return match self.opening {
                _ if self.value == OutputValue::ZeroWithUserAddress => Review::UnreviewedPayment,
                Opening::Change {
                    memo: MemoDisplay::Empty,
                    sender_recoverable: false,
                } => Review::Dummy,
                Opening::Change { .. } => Review::UnreviewedPayment,
                Opening::Outgoing { .. } | Opening::CompactOnly { outgoing: Some(_) } => {
                    Review::UnreviewedPayment
                }
                Opening::KeysAbsent => Review::Unknown,
                Opening::Unopened | Opening::CompactOnly { outgoing: None } => Review::Dummy,
            };
        }

        match self.opening {
            Opening::Change { .. } => Review::Change,
            Opening::CompactOnly { .. } if policy == ShieldedOutputPolicy::Legacy => Review::Change,
            Opening::CompactOnly { outgoing: None } => Review::Unopened,
            Opening::CompactOnly {
                outgoing: Some(memo),
            }
            | Opening::Outgoing { memo } => Review::Displayed(Some(memo)),
            Opening::KeysAbsent if !self.is_zero() => Review::Displayed(None),
            Opening::KeysAbsent => Review::Unknown,
            Opening::Unopened => Review::Dummy,
        }
    }
}

#[cfg(test)]
mod tests {
    use orchard::{
        builder::{Builder, BundleType},
        keys::{FullViewingKey, Scope, SpendingKey},
        note::{RandomSeed, Rho},
        tree::{MerkleHashOrchard, MerklePath},
        value::NoteValue,
        Anchor, Note, NOTE_COMMITMENT_TREE_DEPTH,
    };
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use zcash_address::unified::{self, Encoding, Revision};

    use crate::{
        limits::Network,
        plan::{convert_bundle, UserAddressRefusal},
        viewing::MEMO_SIZE,
    };

    use super::*;

    /// Value of a test note, distinct from a dummy.
    const VALUE: u64 = 5_000;

    /// Encoding of a valid, fixture-only Orchard spending key.
    const TEST_KEY: [u8; 32] = [3; 32];

    /// A printable memo to distinguish reviewed payments from empty memos.
    const MEMO: [u8; MEMO_SIZE] = [b'm'; MEMO_SIZE];

    /// Position of the external zero-valued payment with an empty memo in the fixture.
    const EMPTY_MEMO_PAYMENT: usize = 4;

    /// Position of the internal zero-valued output with an empty memo in the fixture.
    const EMPTY_MEMO_CHANGE: usize = 5;

    #[test]
    fn review_policy_projects_real_output_classifications_in_both_domains() {
        let mut rng = UnwrapErr(SysRng);
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes(TEST_KEY).unwrap());
        let keys = AccountViewingKeys::from_orchard_fvk(fvk.clone());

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
                assert!(
                    classified.review(ShieldedOutputPolicy::AuthenticatedChange) == authenticated
                );
                assert_eq!(format!("{classified:?}"), "ShieldedOutput([redacted])");

                let blind =
                    ShieldedOutput::classify(action, version, None, section, index).unwrap();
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
                    assert!(blind.review(ShieldedOutputPolicy::Legacy) == Review::Unknown);
                    assert!(
                        blind.review(ShieldedOutputPolicy::AuthenticatedChange)
                            == Review::UnreviewedPayment
                    );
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
                let legacy = if keys.is_some() {
                    Review::Change
                } else {
                    Review::Unknown
                };
                assert!(classified.review(ShieldedOutputPolicy::Legacy) == legacy);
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
}
