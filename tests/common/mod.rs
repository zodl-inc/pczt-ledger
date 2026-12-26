//! Wallet PCZT fixtures shared by the scripted and Speculos signing suites.

use orchard::{
    keys::{FullViewingKey, Scope},
    note::{Note, NoteVersion, RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
    Anchor, NOTE_COMMITMENT_TREE_DEPTH,
};
use pczt::{
    roles::{
        redactor::{orchard::OrchardRedactor, Redactor},
        updater::Updater,
    },
    Pczt,
};
use zcash_transparent::pczt::Bip32Derivation;

/// A fixed valid rho for synthetic notes.
const SYNTHETIC_RHO_BYTES: [u8; 32] = {
    let mut bytes = [0; 32];
    bytes[0] = 1;
    bytes
};

/// Clears the spend witnesses and dummy spending keys that the wallet's full
/// signer view removes from the shielded pools.
pub(crate) fn redact_signer_view_full(pczt: Pczt) -> Pczt {
    fn redact(mut redactor: OrchardRedactor<'_>) {
        redactor.redact_actions(|mut action| {
            action.clear_spend_witness();
            action.clear_spend_dummy_sk();
        });
    }

    Redactor::new(pczt)
        .expect("valid PCZT")
        .redact_orchard_with(redact)
        .redact_ironwood_with(redact)
        .finish()
}

/// Stamps every transparent input with the wallet's signing-key locator.
pub(crate) fn stamp_transparent_input_derivations(
    pczt: Pczt,
    pubkey: [u8; 33],
    seed_fingerprint: [u8; 32],
    path: &[u32],
) -> Pczt {
    Updater::new(pczt)
        .expect("valid PCZT")
        .update_transparent_with(|mut updater| {
            let count = updater.bundle().inputs().len();
            for index in 0..count {
                let derivation = Bip32Derivation::parse(seed_fingerprint, path.to_vec())
                    .expect("valid derivation");
                updater.update_input_with(index, |mut input| {
                    input.set_bip32_derivation(pubkey, derivation);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .expect("transparent updater")
        .finish()
}

/// A note and a well-formed synthetic witness whose root is the bundle anchor.
pub(crate) fn synthetic_note(
    fvk: &FullViewingKey,
    value: NoteValue,
    version: NoteVersion,
) -> (Note, MerklePath, Anchor) {
    let recipient = fvk.address_at(0u32, Scope::External);

    let rho = Option::<Rho>::from(Rho::from_bytes(&SYNTHETIC_RHO_BYTES)).expect("valid rho");

    let note = (0..=u8::MAX)
        .find_map(|seed| {
            let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes([seed; 32], &rho))?;
            Option::<Note>::from(Note::from_parts(recipient, value, rho, rseed, version))
        })
        .expect("a valid note exists for some rseed");

    let empty = Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(&[0; 32]))
        .expect("zero is a valid Pallas base");
    let merkle_path = MerklePath::from_parts(0, [empty; NOTE_COMMITMENT_TREE_DEPTH]);
    let anchor = merkle_path.root(note.commitment().into());

    (note, merkle_path, anchor)
}
