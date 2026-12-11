use alloc::vec;

use super::*;

use orchard::keys::SpendingKey;
use zcash_keys::keys::transparent::AccountPrivKey;

/// Neither key type shows anything of its key in `Debug`: a full viewing key
/// identifies and decrypts every note of the account, and the transparent
/// account key links every address the account has ever used.
#[test]
fn the_account_keys_redact_themselves_in_debug() {
    let sk = SpendingKey::from_bytes([3; 32]).expect("a valid spending key");
    let shielded = AccountViewingKeys::from_orchard_fvk(FullViewingKey::from(&sk));
    assert_eq!(format!("{shielded:?}"), "AccountViewingKeys([redacted])");

    let account = AccountPrivKey::from_seed(
        &zcash_protocol::consensus::TEST_NETWORK,
        &[1u8; 32],
        zip32::AccountId::ZERO,
    )
    .expect("the seed derives an account key")
    .to_account_pubkey();
    let transparent = TransparentAccountKey::from_account_pubkey(account);
    assert_eq!(
        format!("{transparent:?}"),
        "TransparentAccountKey([redacted])"
    );
}

/// A note's `Debug` shows neither which of the declared account's keys
/// opened it nor its memo: notes of either scope format alike.
#[test]
fn an_other_account_note_redacts_its_scope_and_memo_in_debug() {
    let note = |scope| OtherAccountNote {
        scope,
        memo: [OTHER_ACCOUNT_MEMO_FILL; MEMO_SIZE],
    };
    let internal = format!("{:?}", note(Scope::Internal));
    let external = format!("{:?}", note(Scope::External));
    assert_eq!(internal, external);
    assert_eq!(
        internal,
        "OtherAccountNote { scope: \"[redacted]\", memo: \"[redacted]\" }"
    );
}

/// A memo byte no `Debug` may show.
const OTHER_ACCOUNT_MEMO_FILL: u8 = 0x5A;

#[test]
fn an_account_above_the_device_bound_cannot_be_declared() {
    let fvk = orchard::keys::FullViewingKey::from(
        &orchard::keys::SpendingKey::from_bytes([0; 32]).expect("valid spending key"),
    );
    let at = |n: u32| {
        super::OtherAccount::new(zip32::AccountId::try_from(n).expect("valid"), fvk.clone())
    };
    let above = crate::apdu::encode::MAX_DECLARED_ACCOUNT_INDEX + 1;
    assert!(at(crate::apdu::encode::MAX_DECLARED_ACCOUNT_INDEX).is_ok());
    assert_eq!(
        at(above).err(),
        Some(super::OtherAccountError::IndexAboveMaximum {
            account: zip32::AccountId::try_from(above).expect("valid")
        })
    );
}

/// Equality covers the other accounts, in order, as well as the account's own
/// full viewing key.
#[test]
fn keys_are_equal_only_with_the_same_other_accounts_in_order() {
    let fvk = |seed: u8| {
        FullViewingKey::from(&SpendingKey::from_bytes([seed; 32]).expect("valid spending key"))
    };
    let other = |n: u32, seed: u8| {
        OtherAccount::new(zip32::AccountId::try_from(n).expect("valid"), fvk(seed))
            .expect("within the bound")
    };
    let keys = |others: Vec<OtherAccount>| {
        AccountViewingKeys::from_orchard_fvk(fvk(0)).with_other_accounts(others)
    };

    assert_eq!(keys(vec![other(1, 1)]), keys(vec![other(1, 1)]));
    assert_ne!(keys(vec![]), keys(vec![other(1, 1)]));
    assert_ne!(
        keys(vec![other(1, 1), other(2, 2)]),
        keys(vec![other(2, 2), other(1, 1)])
    );
    assert_ne!(
        AccountViewingKeys::from_orchard_fvk(fvk(0)),
        AccountViewingKeys::from_orchard_fvk(fvk(1))
    );
}
