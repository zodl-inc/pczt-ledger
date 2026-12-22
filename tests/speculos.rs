//! Signing ceremonies against the Ledger Zcash app running in Speculos.
//!
//! The app parses and reviews each transaction. Once it signs,
//! `LedgerSignSession::finish` verifies the signatures and applies them to the
//! PCZT through the Signer role.
//!
//! The live cases cover NU7 and NU8 V5/V6 signing, split Ironwood change,
//! verified Unified Addresses, sibling-account consent, and refusal paths.
//!
//! With the pinned app running in [Speculos] on a Nano S Plus, set both
//! endpoints to run the live tests:
//!
//! ```text
//! SPECULOS_APDU_ADDR=127.0.0.1:9999 SPECULOS_API_ADDR=127.0.0.1:5000 \
//!     cargo test --locked --features transport-speculos --test speculos
//! ```
//!
//! Live tests skip if both variables are unset. Setting either one requires
//! both to be present and nonblank.
//!
//! Start a fresh Speculos instance before each full run. The firmware limits
//! Orchard key derivations over the life of the app, so reusing an instance
//! across runs can cause `NotEnoughMemorySpace`.
//!
//! # Firmware build
//!
//! In a checkout of `LedgerHQ/app-zcash` at
//! `3cabb65494fa76b496f0886828a092c7883c1737`, build the default mainnet
//! Nano S Plus ELF. Point `LEDGER_SDK` at a `LedgerHQ/ledger-secure-sdk`
//! checkout at v27.5.1 (`fac961d258861473ee1511216a9c61e7afb1a5d9`).
//! The Ledger builder 5.9.5 image below pins the `nightly-2026-09-15`
//! toolchain and Speculos 0.27.8.
//!
//! ```text
//! builder=ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools@sha256:b5eda45ec6c25c4a93bdd3efcc7895780efb6b659c685620a0c761027821144a
//! docker run --rm --platform linux/amd64 -v "$PWD:/app" \
//!     -v "$LEDGER_SDK:/opt/ledger-secure-sdk:ro" \
//!     -e LEDGER_SDK_PATH=/opt/ledger-secure-sdk \
//!     "$builder" cargo ledger build nanosplus -- --locked
//! docker run --rm --platform linux/amd64 -v "$PWD:/app:ro" \
//!     -p 127.0.0.1:9999:9999 -p 127.0.0.1:5000:5000 \
//!     "$builder" speculos --display headless --model nanosp \
//!     --apdu-port 9999 --api-port 5000 /app/target/nanosplus/release/zcash
//! ```
//!
//! Use Speculos's default seed. Each case probes the device version and
//! verifies its identity against a key derived from that seed.
//!
//! [Speculos]: https://github.com/LedgerHQ/speculos
#![cfg(feature = "transport-speculos")]

use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs},
    num::{NonZeroU32, NonZeroU64},
    sync::{mpsc, Mutex, MutexGuard},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use orchard::{
    bundle::BundleVersion,
    keys::{FullViewingKey, OutgoingViewingKey, Scope, SpendingKey},
    note::NoteVersion,
    value::NoteValue,
};
use pczt::{
    roles::{
        creator::Creator, io_finalizer::IoFinalizer, spend_finalizer::SpendFinalizer,
        updater::Updater, verifier::Verifier,
    },
    Pczt,
};
use zcash_address::unified::{Address, Container, Encoding, Fvk, Receiver, Revision, Ufvk, Uitem};
use zcash_keys::keys::transparent::{
    AccountPrivKey, AccountPubKey, NonHardenedChildIndex, TransparentKeyScope,
};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding, PcztResult},
    fees::zip317,
    TxVersion,
};
use zcash_protocol::{
    consensus::{BlockHeight, MainNetwork, NetworkType, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::{Zatoshis, COIN},
};
use zcash_transparent::{
    address::{Script, TransparentAddress},
    bundle::{OutPoint, TxOut},
    sighash::SighashPolicy,
};
use zeroize::Zeroizing;
use zip32::{fingerprint::SeedFingerprint, AccountId};

use pczt_ledger::{
    apdu::{encode::OutputExtension, Ins},
    ceremony::{self, CeremonyError},
    limits::{DeviceCaps, V5_TX_VERSION, V6_TX_VERSION},
    pairing::{self, DeviceIdentity},
    session::{
        Deadline, LedgerSignSession, Network, SessionError, SessionParams, Stage, UserAction,
    },
    shape::{ChangeInfo, TRANSPARENT_INTERNAL_SCOPE},
    transport::{
        speculos::{SpeculosTransport, SPECULOS_ADDR_ENV},
        Transport, TransportError,
    },
    viewing::{AccountViewingKeys, OtherAccount, TransparentAccountKey},
};

mod common;

use self::common::{redact_signer_view_full, stamp_transparent_input_derivations, synthetic_note};

/// The 64-byte BIP 39 seed of Speculos's default mnemonic (`DEFAULT_SEED` in
/// `speculos/main.py`: "glory promote mansion idle axis finger extra february
/// uncover one trip resource lawn turtle enact monster seven myth punch hobby
/// comfort wild raise skin"), as the emulator hands it to the OS.
const SEED_HEX: &str = "b11997faff420a331bb4a4ffdc8bdc8ba7c01732a99a30d83dbbebd469666c84\
                        b47d09d3f5f472b3b9384ac634beba2a440ba36ec7661144132f35e206873564";

/// The UFVK the app exports for account 0 of that seed, as
/// `tests/standalone/test_pubkey_cmd.py` in `LedgerHQ/app-zcash`
/// records it (`REF_UFVK_ACC_0`): the firmware's own derivation, captured
/// under Speculos.
const FIRMWARE_UFVK_ACCOUNT_0: &str = "uview1zkk7f8hp2m5v09kq7h29vkgngwhhvgy2ey32cy5j0kp69g7ju2vqjvnue03u99z382rtkgvj3f8vtqdtxfxvgjytezgt39dqc0lyt2sj084jdq4md69snc3wxdcl8uah8sxw3rrt9pnxnfl3r4xnczapts7gr4l0cuell7dcjv36gkdcsl4axps827xt6fgmfl78zlhddec72tn2p0eqnpkuy7a08puhj97v0ahxuqlyzmyqtldqnc0p3696d9ww8x6mpd56mz6w32twryevru2rx34lf8dtqsp50gar";

/// The app's default build is mainnet.
const NETWORK: Network = Network::Main;
const COIN_TYPE: u32 = NETWORK.coin_type();
const ACCOUNT: AccountId = AccountId::ZERO;
/// The app release built by the commands above.
const APP_VERSION: (u8, u8, u8) = (3, 12, 0);

/// The second account of the same emulator seed, to which the V6 fixture pays.
const SIBLING: AccountId = AccountId::const_from_u32(1);
/// Two notes to one account exercise its once-per-transaction confirmation.
const SIBLING_PAYMENTS: usize = 2;

/// The first receiving address and change address.
const ADDRESS_INDEX: NonHardenedChildIndex =
    NonHardenedChildIndex::from_index(0).expect("the index is unhardened");
/// Value of the transparent input and each spent shielded note.
const INPUT_VALUE: Zatoshis = Zatoshis::const_from_u64(1_000_000);
/// The fixture's synthetic P2PKH prevout.
const PREVOUT: OutPoint = OutPoint::new([1; 32], 0);
/// A visible payment of one milli-ZEC.
const PAYMENT: Zatoshis = Zatoshis::const_from_u64(100_000);
/// V5 has two transparent outputs and two Orchard actions.
const V5_LOGICAL_ACTIONS: usize = 4;
/// V6 has one transparent input and one action per recipient or change note.
const V6_TRANSPARENT_ACTIONS: usize = 1;
/// An Ironwood withdrawal with one internal change note.
const SINGLE_CHANGE: NonZeroU32 = NonZeroU32::MIN;
/// Split change returns value to two distinct internal diversifiers.
const SPLIT_CHANGE: NonZeroU32 = NonZeroU32::new(2).expect("two notes");

fn fee(height: BlockHeight, actions: usize) -> Zatoshis {
    (zip317::marginal_fee(&MainNetwork, height) * actions)
        .expect("the fixture's ZIP 317 fee is in range")
}

fn v6_fee(height: BlockHeight, change_notes: NonZeroU32, payments: usize) -> Zatoshis {
    fee(
        height,
        V6_TRANSPARENT_ACTIONS + change_notes.get() as usize + payments,
    )
}

fn transparent_change(height: BlockHeight) -> Zatoshis {
    (INPUT_VALUE - PAYMENT - fee(height, V5_LOGICAL_ACTIONS))
        .expect("the Orchard spend funds payment and change")
}

fn display_amount(amount: Zatoshis) -> String {
    let value = amount.into_u64();
    format!("{}.{:08} ZEC", value / COIN, value % COIN)
}

fn seed() -> [u8; 64] {
    hex::decode(SEED_HEX)
        .expect("SEED_HEX is hex")
        .try_into()
        .expect("SEED_HEX is 64 bytes")
}

/// Keys for an account of the default emulator seed.
struct AccountKeys {
    orchard_fvk: FullViewingKey,
    account_pubkey: AccountPubKey,
    fingerprint: [u8; 32],
}

impl AccountKeys {
    fn derive(account: AccountId) -> Self {
        let seed = seed();
        let orchard_sk =
            SpendingKey::from_zip32_seed(&seed, COIN_TYPE, account).expect("Orchard key derives");
        let account_sk =
            AccountPrivKey::from_seed(&MainNetwork, &seed, account).expect("BIP 44 key derives");
        AccountKeys {
            orchard_fvk: FullViewingKey::from(&orchard_sk),
            account_pubkey: account_sk.to_account_pubkey(),
            fingerprint: SeedFingerprint::from_seed(&seed)
                .expect("a 64-byte seed has a fingerprint")
                .to_bytes(),
        }
    }

    /// The key at `m/44'/133'/0'/0/ADDRESS_INDEX`, which the device signs a
    /// transparent input with.
    fn external_pubkey(&self) -> secp256k1::PublicKey {
        self.account_pubkey
            .derive_address_pubkey(TransparentKeyScope::EXTERNAL, ADDRESS_INDEX)
            .expect("external key derives")
    }

    /// The key at `m/44'/133'/0'/1/ADDRESS_INDEX`, which the change output
    /// pays.
    fn change_pubkey(&self) -> secp256k1::PublicKey {
        self.account_pubkey
            .derive_address_pubkey(TransparentKeyScope::INTERNAL, ADDRESS_INDEX)
            .expect("internal key derives")
    }

    /// The identity the session must see: `HASH(pubkey at m/44'/133'/0'/0/0)`,
    /// derived here from the account key rather than read from the device.
    fn expected_identity(&self) -> DeviceIdentity {
        DeviceIdentity::from_compressed_pubkey(&self.external_pubkey().serialize())
    }

    fn session_params(
        &self,
        identity: DeviceIdentity,
        change: Option<ChangeInfo>,
    ) -> SessionParams {
        SessionParams::new(NETWORK, identity, ACCOUNT)
            .with_seed_fingerprint(Some(self.fingerprint))
            .with_change(change)
            .with_transparent_account_key(Some(TransparentAccountKey::from_account_pubkey(
                self.account_pubkey.clone(),
            )))
            .with_viewing_keys(Some(AccountViewingKeys::from_orchard_fvk(
                self.orchard_fvk.clone(),
            )))
    }
}

/// The host derives both components of the firmware's account-0 UFVK.
#[test]
fn host_keys_match_the_firmwares_ufvk() {
    let keys = AccountKeys::derive(ACCOUNT);
    let (network, _revision, ufvk) =
        Ufvk::decode(FIRMWARE_UFVK_ACCOUNT_0).expect("the recorded UFVK decodes");
    assert_eq!(
        network,
        NetworkType::Main,
        "the app's default build is mainnet"
    );

    let mut orchard = None;
    let mut p2pkh = None;
    for item in ufvk.items() {
        match item {
            Fvk::Orchard(bytes) => orchard = Some(bytes),
            Fvk::P2pkh(bytes) => p2pkh = Some(bytes),
            _ => {}
        }
    }
    assert!(
        orchard.expect("an Orchard item") == keys.orchard_fvk.to_bytes(),
        "SpendingKey::from_zip32_seed over the BIP 39 seed is the firmware's Orchard derivation",
    );
    assert!(
        p2pkh.expect("a P2PKH item").as_slice() == keys.account_pubkey.serialize(),
        "AccountPrivKey::from_seed over the BIP 39 seed is the firmware's BIP 44 derivation",
    );
}

/// Builder parts → Creator → IO Finalizer → input stamping → redaction: the
/// PCZT a wallet hands the session.
fn finish_fixture(parts: PcztResult<MainNetwork>, keys: &AccountKeys) -> Pczt {
    let pczt = Creator::build_from_parts(parts.pczt_parts).expect("creator");
    let pczt = IoFinalizer::new(pczt)
        .finalize_io(rand::rng())
        .expect("io finalizer");
    let path = pairing::transparent_external_address_path(NETWORK, ACCOUNT, ADDRESS_INDEX)
        .expect("the input path encodes");
    let pczt = stamp_transparent_input_derivations(
        pczt,
        keys.external_pubkey().serialize(),
        keys.fingerprint,
        path.components(),
    );
    redact_signer_view_full(pczt)
}

/// V5: a withdrawal from Orchard under the post-NU6.3 rules, which prohibit
/// cross-address Orchard payments. The recipient and the change are both
/// transparent, so the review must show the change as a public withdrawal
/// even though it is not the transaction's only output.
fn v5_orchard_spend(keys: &AccountKeys, height: BlockHeight) -> (Pczt, ChangeInfo) {
    let fvk = &keys.orchard_fvk;
    let (note, merkle_path, anchor) = synthetic_note(
        fvk,
        NoteValue::from_raw(INPUT_VALUE.into_u64()),
        NoteVersion::V2,
    );
    let change_address = TransparentAddress::from_pubkey(&keys.change_pubkey());
    let recipient = v5_payment_address();

    let mut builder = Builder::new(
        MainNetwork,
        height,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: Some(anchor),
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<zip317::FeeError>(TxVersion::V5)
        .expect("V5 is supported on the fixture's branch");
    builder
        .add_orchard_spend::<zip317::FeeRule>(fvk.clone(), note, merkle_path)
        .expect("orchard spend");
    builder
        .add_transparent_output(&change_address, transparent_change(height))
        .expect("transparent change output");
    builder
        .add_transparent_output(&recipient, PAYMENT)
        .expect("transparent payment");
    let parts = builder
        .build_for_pczt(rand::rng(), &zip317::FeeRule::standard())
        .expect("build_for_pczt");

    let Script(change_script) = change_address.script().into();
    let change = ChangeInfo::derive(
        &keys.account_pubkey,
        TRANSPARENT_INTERNAL_SCOPE,
        ADDRESS_INDEX,
        0,
        &change_script.0,
    )
    .expect("the change hint derives against its own script");

    (finish_fixture(parts, keys), change)
}

/// V6: spend a V3 Ironwood note and a transparent coin, pay one recipient,
/// and return shielded change.
fn v6_ironwood_spend(
    keys: &AccountKeys,
    recipients: &[orchard::Address],
    ovk: Option<OutgoingViewingKey>,
    height: BlockHeight,
    change_notes: NonZeroU32,
) -> Pczt {
    let fvk = &keys.orchard_fvk;
    let (note, merkle_path, anchor) = synthetic_note(
        fvk,
        NoteValue::from_raw(INPUT_VALUE.into_u64()),
        NoteVersion::V3,
    );

    let mut builder = Builder::new(
        MainNetwork,
        height,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(anchor),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<zip317::FeeError>(TxVersion::V6)
        .expect("V6 is supported on the fixture's branch");
    builder
        .add_ironwood_spend::<zip317::FeeRule>(fvk.clone(), note, merkle_path)
        .expect("Ironwood spend");
    add_transparent_input(&mut builder, keys);
    for recipient in recipients {
        builder
            .add_ironwood_output::<zip317::FeeRule>(
                ovk.clone(),
                *recipient,
                PAYMENT,
                MemoBytes::empty(),
            )
            .expect("Ironwood payment");
    }
    let paid = (PAYMENT * recipients.len()).expect("the payments are in range");
    let change =
        (INPUT_VALUE + INPUT_VALUE - paid - v6_fee(height, change_notes, recipients.len()))
            .expect("the inputs fund payment and change");
    let per_note = change / NonZeroU64::from(change_notes);
    for diversifier in 0..change_notes.get() {
        builder
            .add_ironwood_output::<zip317::FeeRule>(
                Some(fvk.to_ovk(Scope::Internal)),
                fvk.address_at(diversifier, Scope::Internal),
                per_note,
                MemoBytes::empty(),
            )
            .expect("Ironwood change");
    }
    let parts = builder
        .build_for_pczt(rand::rng(), &zip317::FeeRule::standard())
        .expect("build_for_pczt");

    finish_fixture(parts, keys)
}

fn add_transparent_input(builder: &mut Builder<MainNetwork, ()>, keys: &AccountKeys) {
    let pubkey = keys.external_pubkey();
    let address = TransparentAddress::from_pubkey(&pubkey);
    builder
        .add_transparent_p2pkh_input(
            pubkey,
            PREVOUT,
            TxOut::new(INPUT_VALUE, address.script().into()),
        )
        .expect("transparent input");
}

/// The recipient's complete Unified Address, with two real receivers.
fn unified_address(recipient: &AccountKeys) -> String {
    let receiver = recipient.orchard_fvk.address_at(0u32, Scope::External);
    let TransparentAddress::PublicKeyHash(hash) =
        TransparentAddress::from_pubkey(&recipient.external_pubkey())
    else {
        unreachable!("a pubkey gives a P2PKH receiver");
    };
    Address::try_from_items(
        Revision::R0,
        vec![
            Uitem::Data(Receiver::Orchard(receiver.to_raw_address_bytes())),
            Uitem::Data(Receiver::P2pkh(hash)),
        ],
    )
    .expect("a valid Unified Address")
    .encode(&NetworkType::Main)
}

fn with_ironwood_user_address(pczt: Pczt, sibling: &AccountKeys) -> (Pczt, String) {
    let address = unified_address(sibling);
    let receiver = sibling.orchard_fvk.address_at(0u32, Scope::External);
    let payment_indices: Vec<_> = pczt
        .ironwood()
        .actions()
        .iter()
        .enumerate()
        .filter(|(_, action)| action.output().recipient() == &Some(receiver.to_raw_address_bytes()))
        .map(|(index, _)| index)
        .collect();
    assert!(!payment_indices.is_empty(), "the fixture pays the sibling");
    let pczt = Updater::new(pczt)
        .expect("a valid PCZT")
        .update_ironwood_with(|mut updater| {
            for index in payment_indices {
                updater.update_action_with(index, |mut action| {
                    action.set_output_user_address(address.clone());
                    Ok(())
                })?;
            }
            Ok(())
        })
        .expect("the updater records the user's address")
        .finish();
    (pczt, address)
}

fn target_height(upgrade: NetworkUpgrade) -> BlockHeight {
    MainNetwork
        .activation_height(upgrade)
        .expect("the mainnet upgrade has an activation height")
}

#[test]
fn fixtures_use_post_nu6_3_bundle_versions() {
    let keys = AccountKeys::derive(ACCOUNT);
    let sibling = AccountKeys::derive(SIBLING);
    for upgrade in [NetworkUpgrade::Nu7, NetworkUpgrade::Nu8] {
        let height = target_height(upgrade);
        let orchard = v5_orchard_spend(&keys, height).0;
        assert_eq!(
            *orchard.global().consensus_branch_id(),
            u32::from(upgrade.branch_id())
        );
        Verifier::new(orchard)
            .expect("valid V5 fixture")
            .with_orchard::<(), _>(|bundle| {
                assert_eq!(*bundle.bundle_version(), BundleVersion::orchard_v3());
                Ok(())
            })
            .expect("the Orchard bundle decodes");
        let ironwood = v6_ironwood_spend(
            &keys,
            &[sibling.orchard_fvk.address_at(0u32, Scope::External)],
            Some(keys.orchard_fvk.to_ovk(Scope::External)),
            height,
            SINGLE_CHANGE,
        );
        let (ironwood, _) = with_ironwood_user_address(ironwood, &sibling);
        assert_eq!(
            *ironwood.global().consensus_branch_id(),
            u32::from(upgrade.branch_id())
        );
        Verifier::new(ironwood)
            .expect("valid V6 fixture")
            .with_ironwood::<(), _>(|bundle| {
                assert_eq!(*bundle.bundle_version(), BundleVersion::ironwood_v3());
                Ok(())
            })
            .expect("the Ironwood bundle decodes");
    }
}

fn session(
    pczt: Pczt,
    caps: DeviceCaps,
    params: SessionParams,
    upgrade: NetworkUpgrade,
    version: u32,
) -> LedgerSignSession {
    let session = LedgerSignSession::new_from_pczt(pczt, caps, params)
        .expect("the fixture passes pre-flight");
    assert_eq!(
        session.plan().global().consensus_branch_id(),
        upgrade.branch_id()
    );
    assert_eq!(session.plan().global().tx_version(), version);
    session
}

/// The environment variable naming the emulator's REST API address.
const SPECULOS_API_ADDR_ENV: &str = "SPECULOS_API_ADDR";
/// The last approval screen on a Nano (`ui_display_tx`).
const SIGN_SCREEN: &str = "Sign transaction";
/// The final rejection page of Nano NBGL's transaction review.
const REJECT_SCREEN: &str = "Reject transaction";
/// Right presses the review walker gives up after; a review of these fixtures
/// is a few pages.
const MAX_REVIEW_PAGES: usize = 200;
/// The polling interval for a screen change.
const SCREEN_SETTLE: Duration = Duration::from_millis(50);
/// How long a single screen change may take: the review's first page, which
/// the app draws once it has parsed the FINISHED packet, or the page after a
/// press.
const SCREEN_CHANGE_TIMEOUT: Duration = Duration::from_secs(60);
/// The first line of the review title (`ui_display_tx`).
const REVIEW_INTRO: &str = "Review transaction";
/// The first line of the optional warning (`ui_confirm_unverified_addresses`).
const UNVERIFIED_INTRO: &str = "Address cannot";
/// The first line of `REFUSED_OUTPUT_TITLE` on Nano NBGL.
const REFUSED_INTRO: &str = "Transaction cannot";
/// Acknowledges the refusal (`REFUSED_OUTPUT_CANCEL`).
const CLOSE_REFUSAL: &str = "Close";
/// The whole ceremony, streaming and review included, must finish within
/// this; the review exchange itself has no timeout by design.
const CEREMONY_TIMEOUT: Duration = Duration::from_secs(180);
/// A text the app's idle screen shows (`"Zcash" / "app is ready"`).
const IDLE_SCREEN: &str = "app is ready";
/// How long a REST request can wait for the emulator's HTTP server.
const REST_TIMEOUT: Duration = Duration::from_secs(10);

/// The emulator is one device: ceremonies must not overlap.
static EMULATOR: Mutex<()> = Mutex::new(());

/// Speculos's REST API, enough of it to read the screen and press buttons.
struct SpeculosApi {
    host: String,
    endpoints: Vec<SocketAddr>,
    deadline: Instant,
}

fn time_left(deadline: Instant) -> Duration {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .expect("the emulator must respond before the deadline")
}

impl SpeculosApi {
    /// One HTTP/1.0 request; the server answers with a `Content-Length` and
    /// closes, so the body is everything after the header block.
    fn request(&self, method: &str, path: &str, body: &str, deadline: Instant) -> String {
        let deadline = deadline.min(Instant::now() + REST_TIMEOUT);
        let mut stream = self
            .endpoints
            .iter()
            .find_map(|endpoint| TcpStream::connect_timeout(endpoint, time_left(deadline)).ok())
            .unwrap_or_else(|| panic!("connecting to the Speculos API at {}", self.host));
        let request = format!(
            "{method} {path} HTTP/1.0\r\nHost: {}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.host,
            body.len(),
        );
        let mut pending = request.as_bytes();
        while !pending.is_empty() {
            stream
                .set_write_timeout(Some(time_left(deadline)))
                .expect("a write timeout can be set");
            let written = stream.write(pending).expect("the request is written");
            assert_ne!(written, 0, "the API socket closed while writing");
            pending = &pending[written..];
        }
        let mut response = Vec::new();
        // Read bounded chunks so a slow response cannot restart the timeout.
        const HTTP_READ_CHUNK: usize = 4096;
        let mut buffer = [0; HTTP_READ_CHUNK];
        loop {
            stream
                .set_read_timeout(Some(time_left(deadline)))
                .expect("a read timeout can be set");
            let received = stream.read(&mut buffer).expect("the response is read");
            if received == 0 {
                break;
            }
            response.extend_from_slice(&buffer[..received]);
        }
        let response = String::from_utf8(response).expect("the HTTP response is UTF-8");
        let (head, body) = response
            .split_once("\r\n\r\n")
            .expect("an HTTP response has a header block");
        let status = head.lines().next().unwrap_or_default();
        assert!(
            status.contains(" 200 "),
            "{method} {path} answered {status:?}"
        );
        body.to_string()
    }

    /// The text of every element on the current screen, top to bottom.
    fn current_screen(&self, deadline: Instant) -> Vec<String> {
        let body = self.request("GET", "/events?currentscreenonly=true", "", deadline);
        let events: serde_json::Value = serde_json::from_str(&body).expect("the events are JSON");
        events["events"]
            .as_array()
            .expect("Speculos reports an events array")
            .iter()
            .filter_map(|event| event["text"].as_str().map(str::to_string))
            .collect()
    }

    /// `right`, `left` or `both`, pressed and released.
    fn press(&self, button: &str) {
        self.request(
            "POST",
            &format!("/button/{button}"),
            r#"{"action":"press-and-release"}"#,
            self.deadline,
        );
    }
}

/// Polls the screen until `accept` holds of it, and returns that screen.
fn wait_for_screen(
    api: &SpeculosApi,
    what: &str,
    accept: impl Fn(&[String]) -> bool,
) -> Vec<String> {
    let deadline = api.deadline.min(Instant::now() + SCREEN_CHANGE_TIMEOUT);
    loop {
        let screen = api.current_screen(deadline);
        if accept(&screen) {
            return screen;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "the emulator did not show {what} before the deadline"
        );
        thread::sleep(SCREEN_SETTLE.min(remaining));
    }
}

/// Walks the review the way a user on a Nano does, and the way Ragger does:
/// waits for the review to be drawn, then presses right and waits for the
/// screen to change, page by page, until the screen is [`SIGN_SCREEN`], then
/// presses both to approve. Returns every screen text seen on the way, in
/// order.
fn answer_review(api: &SpeculosApi, choice: &str) -> Vec<String> {
    let screen = wait_for_screen(api, "the review or address warning", |screen| {
        has_prefix(screen, REVIEW_INTRO) || has_prefix(screen, UNVERIFIED_INTRO)
    });
    if has_prefix(&screen, UNVERIFIED_INTRO) {
        eprintln!("review warning observed: {UNVERIFIED_INTRO}; selecting Continue");
        let mut screens = walk_to(api, screen, "Continue");
        let review = wait_for_screen(api, "the review's first page", |screen| {
            has_prefix(screen, REVIEW_INTRO)
        });
        screens.extend(walk_to(api, review, choice));
        return screens;
    }
    walk_to(api, screen, choice)
}

fn has_prefix(screen: &[String], prefix: &str) -> bool {
    screen.iter().any(|text| text.starts_with(prefix))
}

/// Presses right until the requested choice is visible, then presses both.
fn walk_to(api: &SpeculosApi, mut screen: Vec<String>, choice: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for _ in 0..MAX_REVIEW_PAGES {
        seen.extend(screen.iter().cloned());
        if screen.iter().any(|text| text == choice) {
            api.press("both");
            return seen;
        }
        api.press("right");
        let previous = screen;
        screen = wait_for_screen(api, "the next page", |screen| {
            !screen.is_empty() && screen != previous.as_slice()
        });
    }
    panic!("the emulator never showed {choice:?} in {MAX_REVIEW_PAGES} pages");
}

/// APDUs sent behind the transaction status screen are lost; wait for home.
fn wait_for_idle(api: &SpeculosApi) {
    wait_for_screen(api, "the app's idle screen", |screen| {
        screen.iter().any(|text| text == IDLE_SCREEN)
    });
}

/// Asserts that every text in `expected` appeared on the review, in that
/// order, with [`SIGN_SCREEN`] after all of them.
fn assert_review_shows(screens: &[String], expected: &[&str]) {
    let mut from = 0;
    for text in expected.iter().chain([&SIGN_SCREEN]) {
        match screens[from..].iter().position(|shown| shown == text) {
            Some(offset) => from += offset + 1,
            None => panic!("the review did not show {text:?} (after position {from})"),
        }
    }
    eprintln!("review observed in order: {}", expected.join(" | "));
}

/// Nano NBGL abbreviates and repeats the heading above long address pages.
/// Collect the lowercase Bech32 text between the preceding value and Fees.
fn assert_full_address(screens: &[String], preceding_field_value: &str, expected: &str) {
    let start = screens
        .iter()
        .position(|text| text == preceding_field_value)
        .expect("the review shows the field before the address");
    let displayed: String = screens[start + 1..]
        .iter()
        .take_while(|text| text.as_str() != "Fees")
        .filter(|text| {
            text.chars().all(|character| {
                character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || character.is_whitespace()
            })
        })
        .flat_map(|text| text.chars().filter(|character| !character.is_whitespace()))
        .collect();
    assert!(
        displayed == expected,
        "the review must show the complete {}-character Unified Address (read {} characters)",
        expected.len(),
        displayed.len()
    );
    assert!(
        !has_prefix(screens, UNVERIFIED_INTRO),
        "the verified address needs no warning"
    );
    eprintln!("review showed the complete Unified Address across Nano pages");
}

/// A single test's exclusive connection to the emulator.
struct Emulator {
    transport: SpeculosTransport,
    apdu_socket: TcpStream,
    api: SpeculosApi,
    caps: DeviceCaps,
    identity: DeviceIdentity,
    _exclusive: MutexGuard<'static, ()>,
}

fn emulator(keys: &AccountKeys) -> Option<Emulator> {
    if std::env::var_os(SPECULOS_ADDR_ENV).is_none()
        && std::env::var_os(SPECULOS_API_ADDR_ENV).is_none()
    {
        eprintln!("skipped: {SPECULOS_ADDR_ENV} and {SPECULOS_API_ADDR_ENV} are unset");
        return None;
    }
    let apdu_addr = required_endpoint(SPECULOS_ADDR_ENV);
    let exclusive = EMULATOR
        .lock()
        .expect("no earlier test left the emulator busy");
    let host = required_endpoint(SPECULOS_API_ADDR_ENV);
    let endpoints = host
        .to_socket_addrs()
        .expect("resolve the Speculos API")
        .collect();
    let api = SpeculosApi {
        host,
        endpoints,
        deadline: Instant::now() + SCREEN_CHANGE_TIMEOUT,
    };
    wait_for_idle(&api);
    let apdu_socket =
        TcpStream::connect(&apdu_addr).expect("the Speculos APDU port accepts a connection");
    let mut transport =
        SpeculosTransport::from_stream(apdu_socket.try_clone().expect("clone the APDU socket"))
            .expect("the Speculos APDU socket is usable");
    let (caps, identity) = probe(&mut transport);
    assert_eq!(
        identity,
        keys.expected_identity(),
        "the emulator uses the default seed"
    );
    Some(Emulator {
        transport,
        apdu_socket,
        api,
        caps,
        identity,
        _exclusive: exclusive,
    })
}

fn required_endpoint(name: &str) -> String {
    let addr = std::env::var(name).unwrap_or_else(|error| panic!("set {name}: {error}"));
    assert!(!addr.trim().is_empty(), "{name} must not be blank");
    addr.trim().to_owned()
}

/// The two probes a session opens with, run here so the caps and identity the
/// session is built against are the connected emulator's own.
fn probe(transport: &mut dyn Transport) -> (DeviceCaps, DeviceIdentity) {
    let caps = ceremony::query(
        transport,
        &pairing::firmware_version_apdu(),
        Deadline::Normal,
        Ins::GetFirmwareVersion,
        pairing::device_caps,
    )
    .expect("GET_FIRMWARE_VERSION");
    assert_eq!(caps.version(), APP_VERSION, "use the pinned firmware ELF");
    let identity = ceremony::query(
        transport,
        &pairing::device_identity_apdu(NETWORK).expect("the identity path encodes"),
        Deadline::Normal,
        Ins::GetWalletPublicKey,
        pairing::parse_device_identity_response,
    )
    .expect("GET_WALLET_PUBLIC_KEY at the identity path");
    (caps, identity)
}

/// Events from the thread whose APDU exchange blocks on the user's answer.
enum CeremonyEvent {
    Prompt(UserAction),
    Finished(Result<(), CeremonyError>, Box<LedgerSignSession>, bool),
}

/// Records whether a signature request crossed the APDU transport.
struct SigningTrace {
    transport: SpeculosTransport,
    requested_signature: bool,
}

impl Transport for SigningTrace {
    fn exchange_with(
        &mut self,
        apdu: &[u8],
        deadline: Deadline,
    ) -> Result<Zeroizing<Vec<u8>>, TransportError> {
        // ISO 7816 command header: CLA, INS, P1, P2.
        if let [_, ins, ..] = apdu {
            self.requested_signature |= [
                Ins::PcztSignTransparent,
                Ins::PcztSignOrchard,
                Ins::PcztSignIronwood,
            ]
            .iter()
            .any(|command| command.code() == *ins);
        }
        self.transport.exchange_with(apdu, deadline)
    }

    fn describe(&self) -> String {
        self.transport.describe()
    }
}

/// Ensures a failing UI assertion or timeout cannot leave an APDU exchange
/// running after the emulator guard is dropped.
struct CeremonyWorker {
    socket: TcpStream,
    worker: Option<JoinHandle<()>>,
}

impl Drop for CeremonyWorker {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = self.socket.shutdown(Shutdown::Both);
            let _ = worker.join();
        }
    }
}

/// Drives the ceremony while the APDU exchange blocks on the emulator UI.
fn run_on_emulator(
    emulator: Emulator,
    mut session: LedgerSignSession,
    mut respond: impl FnMut(&SpeculosApi, UserAction) -> Vec<String>,
) -> (Result<(), CeremonyError>, LedgerSignSession, Vec<String>) {
    let Emulator {
        transport,
        apdu_socket,
        mut api,
        _exclusive,
        ..
    } = emulator;
    let deadline = Instant::now() + CEREMONY_TIMEOUT;
    api.deadline = deadline;
    let (send, receive) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut trace = SigningTrace {
            transport,
            requested_signature: false,
        };
        let result = ceremony::run_session_with_user_action(&mut trace, &mut session, |action| {
            let _ = send.send(CeremonyEvent::Prompt(action));
        });
        let _ = send.send(CeremonyEvent::Finished(
            result,
            Box::new(session),
            trace.requested_signature,
        ));
    });
    let mut worker = CeremonyWorker {
        socket: apdu_socket,
        worker: Some(worker),
    };
    let mut screens = Vec::new();
    loop {
        match receive
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("the ceremony finishes within the timeout")
        {
            CeremonyEvent::Prompt(action) => screens.extend(respond(&api, action)),
            CeremonyEvent::Finished(result, session, requested_signature) => {
                worker
                    .worker
                    .take()
                    .unwrap()
                    .join()
                    .expect("the APDU worker completed");
                wait_for_idle(&api);
                if matches!(
                    result,
                    Err(CeremonyError::Session {
                        source: SessionError::UserRejected { .. },
                        ..
                    })
                ) {
                    assert!(
                        !requested_signature,
                        "a declined ceremony sends no signing APDU"
                    );
                }
                return (result, *session, screens);
            }
        }
    }
}

/// The device signs a real Orchard withdrawal and displays the transparent
/// payment and change.
#[test]
fn nu7_v5() {
    approve_v5(NetworkUpgrade::Nu7);
}

#[test]
fn nu8_v5() {
    approve_v5(NetworkUpgrade::Nu8);
}

fn v5_payment_address() -> TransparentAddress {
    let payee = AccountKeys::derive(SIBLING);
    TransparentAddress::from_pubkey(&payee.external_pubkey())
}

fn approve_v5(upgrade: NetworkUpgrade) {
    let keys = AccountKeys::derive(ACCOUNT);
    let Some(emulator) = emulator(&keys) else {
        return;
    };

    let height = target_height(upgrade);
    let (pczt, change) = v5_orchard_spend(&keys, height);
    let session = session(
        pczt,
        emulator.caps,
        keys.session_params(emulator.identity, Some(change)),
        upgrade,
        V5_TX_VERSION,
    );
    let [real_spend] = session.plan().orchard_real_spends() else {
        panic!("expected exactly one real Orchard spend");
    };
    let real_spend = *real_spend;
    assert_eq!(session.plan().displayed_shielded_outputs(), 0);
    assert!(session.plan().displayed_count_is_exact());
    assert!(session.shaped_pczt().orchard().actions()[real_spend]
        .spend()
        .spend_auth_sig()
        .is_none());

    let (result, mut session, screens) = run_on_emulator(emulator, session, |api, action| {
        assert_eq!(action, UserAction::ReviewTransaction);
        answer_review(api, SIGN_SCREEN)
    });
    result.expect("the ceremony completed");
    let outcome = session.finish().expect("all device signatures verify");

    assert_review_shows(
        &screens,
        &[
            "Output #1 amount",
            &display_amount(transparent_change(height)),
            "Output #1 privacy",
            "Public (transparent)",
            "Output #1 account",
            "1st Account",
            "Output #2 amount",
            &display_amount(PAYMENT),
            "Output #2 privacy",
            "Public (transparent)",
            "Output #2 address",
            "Fees",
            &display_amount(fee(height, V5_LOGICAL_ACTIONS)),
        ],
    );
    let amount_rows: Vec<_> = screens
        .iter()
        .filter(|text| text.starts_with("Output #") && text.ends_with(" amount"))
        .map(String::as_str)
        .collect();
    assert_eq!(amount_rows, ["Output #1 amount", "Output #2 amount"]);
    let destination = zcash_keys::address::Address::from(v5_payment_address()).encode(&MainNetwork);
    let before_fees: String = screens
        .iter()
        .skip_while(|text| text.as_str() != "Output #2 privacy")
        .take_while(|text| text.as_str() != "Fees")
        .flat_map(|text| text.chars().filter(|character| !character.is_whitespace()))
        .collect();
    assert!(
        before_fees.contains(&destination),
        "the complete V5 payment destination is shown"
    );
    assert_eq!(outcome.orchard_sigs().len(), 1);
    assert_eq!(outcome.orchard_sigs()[0].0, real_spend);
    assert!(outcome.ironwood_sigs().is_empty());
    assert!(outcome.transparent_sigs().is_empty());

    // `apply` already verified the signature against the action's `rk`; this
    // is that it landed on the action the device was asked to sign.
    let signed = Pczt::parse(outcome.pczt_with_sigs()).expect("the signed PCZT parses");
    assert_eq!(
        signed.orchard().actions()[real_spend]
            .spend()
            .spend_auth_sig()
            .expect("the real spend is signed"),
        outcome.orchard_sigs()[0].1,
    );
}

#[test]
fn nu7_v6() {
    approve_v6(NetworkUpgrade::Nu7, SINGLE_CHANGE);
}

#[test]
fn nu8_v6() {
    approve_v6(NetworkUpgrade::Nu8, SINGLE_CHANGE);
}

#[test]
fn split_ironwood_change_stays_hidden() {
    approve_v6(NetworkUpgrade::Nu8, SPLIT_CHANGE);
}

fn approve_v6(upgrade: NetworkUpgrade, change_notes: NonZeroU32) {
    let keys = AccountKeys::derive(ACCOUNT);
    let Some(emulator) = emulator(&keys) else {
        return;
    };
    let sibling = AccountKeys::derive(SIBLING);

    let height = target_height(upgrade);
    let pczt = v6_ironwood_spend(
        &keys,
        &[sibling.orchard_fvk.address_at(0u32, Scope::External)],
        Some(keys.orchard_fvk.to_ovk(Scope::External)),
        height,
        change_notes,
    );
    let (pczt, address) = with_ironwood_user_address(pczt, &sibling);
    let session = session(
        pczt,
        emulator.caps,
        keys.session_params(emulator.identity, None),
        upgrade,
        V6_TX_VERSION,
    );
    assert!(session.plan().orchard_real_spends().is_empty());
    let [real_spend] = session.plan().ironwood_real_spends() else {
        panic!("expected exactly one real Ironwood spend");
    };
    let real_spend = *real_spend;
    assert_eq!(session.plan().stream().transparent_inputs().len(), 1);
    assert!(session.shaped_pczt().ironwood().actions()[real_spend]
        .spend()
        .spend_auth_sig()
        .is_none());
    assert_eq!(
        session.plan().shielded_change_outputs(),
        Some(change_notes.get() as usize)
    );
    assert_eq!(session.plan().displayed_shielded_outputs(), 1);
    assert!(session.plan().displayed_count_is_exact());

    let (result, mut session, screens) = run_on_emulator(emulator, session, |api, action| {
        assert_eq!(action, UserAction::ReviewTransaction);
        answer_review(api, SIGN_SCREEN)
    });
    result.expect("the ceremony completed");
    assert_ironwood_and_transparent_signed(&mut session, real_spend);

    // What the device showed: the Ironwood output as the one output, and the
    // fee; the transparent input is not an output.
    assert_review_shows(
        &screens,
        &[
            "Output #1 amount",
            &display_amount(PAYMENT),
            "Output #1 privacy",
            "Private (shielded)",
            "Fees",
            &display_amount(v6_fee(height, change_notes, 1)),
        ],
    );
    assert!(
        !screens.iter().any(|text| text.starts_with("Output #2")),
        "shielded change was shown on the review"
    );
    assert_full_address(&screens, "Private (shielded)", &address);
}

fn assert_ironwood_and_transparent_signed(session: &mut LedgerSignSession, real_spend: usize) {
    let outcome = session.finish().expect("all device signatures verify");
    assert!(outcome.orchard_sigs().is_empty());
    assert_eq!(outcome.ironwood_sigs().len(), 1);
    assert_eq!(outcome.ironwood_sigs()[0].0, real_spend);
    assert_eq!(outcome.transparent_sigs().len(), 1);
    assert_eq!(outcome.transparent_sigs()[0].0, 0);

    let signed = Pczt::parse(outcome.pczt_with_sigs()).expect("the signed PCZT parses");
    assert_eq!(
        signed.ironwood().actions()[real_spend]
            .spend()
            .spend_auth_sig(),
        &Some(outcome.ironwood_sigs()[0].1),
    );
    assert_transparent_signed(signed);
}

fn assert_transparent_signed(signed: Pczt) {
    let status = signed
        .transparent_signature_status(SighashPolicy::ALL_ONLY)
        .expect("the transparent signature verifies against the input");
    let [status] = status.as_slice() else {
        panic!("expected one transparent input");
    };
    assert_eq!(status.signatures(), 1);
    assert!(status.is_complete());

    // And the Spend Finalizer, the next role downstream, assembles a
    // `script_sig` from it.
    let finalized = SpendFinalizer::new(signed)
        .finalize_spends()
        .expect("the Spend Finalizer assembles the script_sig");
    Updater::new(finalized)
        .expect("a valid PCZT")
        .update_transparent_with(|updater| {
            assert!(updater.bundle().inputs()[0].script_sig().is_some());
            Ok(())
        })
        .expect("transparent updater");
}

#[test]
fn sibling_account_and_full_address_are_reviewed_after_one_check() {
    sibling_account_ceremony(AccountDecision::Allow);
}

#[test]
fn declined_sibling_account_does_not_sign() {
    sibling_account_ceremony(AccountDecision::Reject);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountDecision {
    Allow,
    Reject,
}

fn sibling_account_ceremony(decision: AccountDecision) {
    let keys = AccountKeys::derive(ACCOUNT);
    let Some(emulator) = emulator(&keys) else {
        return;
    };
    let sibling = AccountKeys::derive(SIBLING);
    let upgrade = NetworkUpgrade::Nu8;
    let height = target_height(upgrade);
    let recipients = [sibling.orchard_fvk.address_at(0u32, Scope::External); SIBLING_PAYMENTS];
    let pczt = v6_ironwood_spend(&keys, &recipients, None, height, SINGLE_CHANGE);
    let (pczt, address) = with_ironwood_user_address(pczt, &sibling);
    let sibling_keys =
        OtherAccount::new(SIBLING, sibling.orchard_fvk).expect("a valid sibling account");
    let params = keys
        .session_params(emulator.identity, None)
        .with_viewing_keys(Some(
            AccountViewingKeys::from_orchard_fvk(keys.orchard_fvk.clone())
                .with_other_accounts(vec![sibling_keys])
                .expect("the destination account mapping is unique"),
        ));
    let session = session(pczt, emulator.caps, params, upgrade, V6_TX_VERSION);
    let [real_spend] = session.plan().ironwood_real_spends() else {
        panic!("expected exactly one real Ironwood spend");
    };
    let real_spend = *real_spend;
    let declarations = session
        .plan()
        .stream()
        .ironwood_actions()
        .expect("a V6 Ironwood bundle")
        .iter()
        .filter(|action| {
            action.extension() == Some(&OutputExtension::DestinationAccount(u32::from(SIBLING)))
        })
        .count();
    assert_eq!(declarations, SIBLING_PAYMENTS);

    let check = UserAction::CheckAccount { account: SIBLING };
    let review = UserAction::ReviewTransaction;
    let account_choice = match decision {
        AccountDecision::Allow => "Allow",
        AccountDecision::Reject => "Reject",
    };
    let mut prompts = Vec::new();
    let (result, mut session, screens) = run_on_emulator(emulator, session, |api, action| {
        prompts.push(action);
        if action == check {
            assert_eq!(prompts, [check], "the sibling prompt appears once");
            const CHECK_SIBLING: &str = "Check 2nd Account?";
            let screen = wait_for_screen(api, CHECK_SIBLING, |screen| {
                screen.join(" ").starts_with(CHECK_SIBLING)
            });
            eprintln!("account prompt observed: {CHECK_SIBLING}; selecting {account_choice}");
            walk_to(api, screen, account_choice)
        } else {
            assert_eq!(prompts, [check, review]);
            assert_eq!(
                decision,
                AccountDecision::Allow,
                "declining skips transaction review"
            );
            answer_review(api, SIGN_SCREEN)
        }
    });

    if decision == AccountDecision::Reject {
        assert_eq!(prompts, [check], "no transaction review follows rejection");
        assert!(!session.is_past_review());
        assert_denied(result, &mut session);
        return;
    }
    assert_eq!(prompts, [check, review]);
    result.expect("the ceremony completed");
    assert_ironwood_and_transparent_signed(&mut session, real_spend);
    assert_review_shows(
        &screens,
        &[
            "Output #1 amount",
            &display_amount(PAYMENT),
            "Output #1 account",
            "2nd Account",
            "Output #2 amount",
            &display_amount(PAYMENT),
            "Output #2 account",
            "2nd Account",
            "Fees",
            &display_amount(v6_fee(height, SINGLE_CHANGE, SIBLING_PAYMENTS)),
        ],
    );
    let second_payment = screens
        .iter()
        .position(|text| text == "Output #2 amount")
        .expect("the review shows the second payment");
    assert_full_address(&screens[..second_payment], "2nd Account", &address);
    assert_full_address(&screens[second_payment..], "2nd Account", &address);
    assert!(!has_prefix(&screens, "Output #3"), "change stays hidden");
}

#[test]
fn transparent_only_signs() {
    let keys = AccountKeys::derive(ACCOUNT);
    let Some(emulator) = emulator(&keys) else {
        return;
    };
    let upgrade = NetworkUpgrade::Nu8;
    let height = target_height(upgrade);
    let mut builder = Builder::new(
        MainNetwork,
        height,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<zip317::FeeError>(TxVersion::V5)
        .expect("V5 is supported on NU8");
    add_transparent_input(&mut builder, &keys);
    let sibling = AccountKeys::derive(SIBLING);
    let recipient = TransparentAddress::from_pubkey(&sibling.external_pubkey());
    let fee = zip317::minimum_fee(&MainNetwork, height);
    let payment = (INPUT_VALUE - fee).expect("the input covers the fee");
    builder
        .add_transparent_output(&recipient, payment)
        .expect("transparent payment");
    let parts = builder
        .build_for_pczt(rand::rng(), &zip317::FeeRule::standard())
        .expect("build_for_pczt");
    let address = unified_address(&sibling);
    let pczt = Updater::new(finish_fixture(parts, &keys))
        .expect("a valid PCZT")
        .update_transparent_with(|mut updater| {
            updater.update_output_with(0, |mut output| {
                output.set_user_address(address.clone());
                Ok(())
            })
        })
        .expect("the updater records the user's address")
        .finish();
    let session = session(
        pczt,
        emulator.caps,
        keys.session_params(emulator.identity, None),
        upgrade,
        V5_TX_VERSION,
    );
    let (result, mut session, screens) = run_on_emulator(emulator, session, |api, action| {
        assert_eq!(action, UserAction::ReviewTransaction);
        answer_review(api, SIGN_SCREEN)
    });
    result.expect("the ceremony completed");
    let outcome = session.finish().expect("the device signature verifies");
    assert!(outcome.orchard_sigs().is_empty());
    assert!(outcome.ironwood_sigs().is_empty());
    assert_eq!(outcome.transparent_sigs().len(), 1);
    assert_eq!(outcome.transparent_sigs()[0].0, 0);
    assert_transparent_signed(
        Pczt::parse(outcome.pczt_with_sigs()).expect("the signed PCZT parses"),
    );
    assert_review_shows(
        &screens,
        &[
            "Output #1 amount",
            &display_amount(payment),
            "Output #1 privacy",
            "Public (transparent)",
            "Fees",
            &display_amount(fee),
        ],
    );
    assert_full_address(&screens, "Public (transparent)", &address);
}

#[test]
fn rejected_review_yields_no_signed_pczt() {
    let keys = AccountKeys::derive(ACCOUNT);
    let Some(emulator) = emulator(&keys) else {
        return;
    };

    let upgrade = NetworkUpgrade::Nu8;
    let (pczt, change) = v5_orchard_spend(&keys, target_height(upgrade));
    let session = session(
        pczt,
        emulator.caps,
        keys.session_params(emulator.identity, Some(change)),
        upgrade,
        V5_TX_VERSION,
    );
    let (result, mut session, screens) = run_on_emulator(emulator, session, |api, action| {
        assert_eq!(action, UserAction::ReviewTransaction);
        answer_review(api, REJECT_SCREEN)
    });
    assert!(screens.iter().any(|text| text == REJECT_SCREEN));
    eprintln!("review choice observed and selected: {REJECT_SCREEN}");
    assert_denied(result, &mut session);
}

/// A valid payment made without an outgoing viewing key cannot be opened by
/// the device under the spending account. Without cached viewing keys the
/// host leaves that determination to firmware.
#[test]
fn unverifiable_output_is_refused_by_firmware() {
    let keys = AccountKeys::derive(ACCOUNT);
    let Some(emulator) = emulator(&keys) else {
        return;
    };
    let recipient = AccountKeys::derive(SIBLING)
        .orchard_fvk
        .address_at(0u32, Scope::External);
    let upgrade = NetworkUpgrade::Nu8;
    let pczt = v6_ironwood_spend(
        &keys,
        &[recipient],
        None,
        target_height(upgrade),
        SINGLE_CHANGE,
    );
    let session = session(
        pczt,
        emulator.caps,
        keys.session_params(emulator.identity, None)
            .with_viewing_keys(None),
        upgrade,
        V6_TX_VERSION,
    );
    let (result, mut session, screens) = run_on_emulator(emulator, session, |api, action| {
        assert_eq!(action, UserAction::ReviewTransaction);
        let screen = wait_for_screen(api, "the firmware's refusal", |screen| {
            has_prefix(screen, REFUSED_INTRO)
        });
        walk_to(api, screen, CLOSE_REFUSAL)
    });
    assert!(screens.iter().any(|text| text == CLOSE_REFUSAL));
    assert_denied(result, &mut session);
}

fn assert_denied(result: Result<(), CeremonyError>, session: &mut LedgerSignSession) {
    assert!(
        matches!(
            result,
            Err(CeremonyError::Session {
                source: SessionError::UserRejected {
                    stage: Stage::Streaming
                },
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(session.stage(), Stage::Failed);
    assert!(session.finish().is_err());
}
