use core::fmt;

use orchard::{bundle::BundleVersion, keys::Scope, pczt::Action};
use zip32::AccountId;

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
    OtherAccount(OtherAccountOutput),
}

/// Independent evidence for declaring a destination and for ordinary sender
/// recovery when the device cannot receive a declaration.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct OtherAccountOutput {
    pub(crate) account: AccountId,
    pub(crate) scope: Scope,
    pub(crate) memo: MemoDisplay,
    pub(crate) outgoing: Option<MemoDisplay>,
    pub(crate) source_key_alias: bool,
}

impl OtherAccountOutput {
    fn identifies_payment(self) -> bool {
        self.scope == Scope::External || self.memo != MemoDisplay::Empty || self.outgoing.is_some()
    }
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
    DeclaredUnreadable,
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
            // Change takes precedence. A sibling IVK can also identify a
            // zero-valued payment that the device would otherwise skip.
            let sibling = if !compact {
                keys.open_other_account_output(action, bundle_version)
                    .map_err(no_domain)?
            } else {
                None
            };
            let outgoing = keys
                .recover_declared_output(action, bundle_version)
                .map_err(no_domain)?
                .as_ref()
                .map(memo_display);
            match (compact, sibling, outgoing) {
                (true, _, outgoing) => Opening::CompactOnly { outgoing },
                (false, Some(sibling), outgoing) => Opening::OtherAccount(OtherAccountOutput {
                    account: sibling.account,
                    scope: sibling.scope,
                    memo: memo_display(&sibling.memo),
                    outgoing,
                    source_key_alias: sibling.source_key_alias,
                }),
                (false, None, Some(memo)) => Opening::Outgoing { memo },
                (false, None, None) if value != OutputValue::Nonzero => Opening::Unopened,
                (false, None, None) => {
                    return Err(PlanError::UndecryptableOutput { section, index })
                }
            }
        };
        Ok(Self { value, opening })
    }

    pub(crate) fn is_zero(self) -> bool {
        self.value != OutputValue::Nonzero
    }

    /// The authenticated sibling opening of a nonzero output.
    pub(crate) fn other_account(self) -> Option<OtherAccountOutput> {
        match self.opening {
            Opening::OtherAccount(output) if !self.is_zero() => Some(output),
            _ => None,
        }
    }

    pub(crate) fn review(self, policy: ShieldedOutputPolicy) -> Review {
        self.review_with_declaration(policy, None)
    }

    pub(crate) fn review_with_declaration(
        self,
        policy: ShieldedOutputPolicy,
        declaration: Option<u32>,
    ) -> Review {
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
                Opening::OtherAccount(output) if output.identifies_payment() => {
                    Review::UnreviewedPayment
                }
                Opening::KeysAbsent => Review::Unknown,
                Opening::Unopened
                | Opening::CompactOnly { outgoing: None }
                | Opening::OtherAccount(_) => Review::Dummy,
            };
        }

        let review = match self.opening {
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
            Opening::OtherAccount(output)
                if !self.is_zero() && declaration == Some(u32::from(output.account)) =>
            {
                Review::Displayed(Some(output.memo))
            }
            Opening::OtherAccount(OtherAccountOutput {
                outgoing: Some(memo),
                ..
            }) => Review::Displayed(Some(memo)),
            Opening::OtherAccount(output) if self.is_zero() => {
                if output.identifies_payment() {
                    Review::UnreviewedPayment
                } else {
                    Review::Dummy
                }
            }
            Opening::OtherAccount(_) => Review::DeclaredUnreadable,
        };
        // Legacy apps can display zero-valued payments through sender recovery.
        // A validated recipient annotation still requires proof of review.
        if self.value == OutputValue::ZeroWithUserAddress && !matches!(review, Review::Displayed(_))
        {
            Review::UnreviewedPayment
        } else {
            review
        }
    }
}

#[cfg(test)]
mod tests;
