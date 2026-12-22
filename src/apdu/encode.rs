//! Wire-record encoders, one per `PCZT_*` record in `docs/PCZT_APDU.md`
//! (`LedgerHQ/app-zcash` @ `3cabb654`).
//!
//! These take *plain* records of raw fields. Nothing here parses a PCZT: the
//! session layer maps `pczt`-crate types (via the Verifier role) into the
//! structs below, and this module only turns them into bytes.
//!
//! # Byte order
//!
//! Every integer is little-endian, matching `ReadBytesExt` in
//! `src/parser/reader.rs` (`read_u32_le` / `read_u64_le`). The one exception is
//! a derivation path: `Bip32Path::from_dpath` in `src/utils/bip32_path.rs` uses
//! `u32::from_be_bytes`, so path components are **big-endian**.
//!
//! # Packet groups
//!
//! Each builder returns a `Vec<Vec<u8>>` of *groups*. A group must occupy whole
//! APDU packets — see [`super::pack_groups`] for why the device's parser
//! requires this — so the caller hands the groups to [`super::chunk_command`]
//! rather than concatenating them.
//!
//! # Secrets in the records
//!
//! A [`ShieldedActionRecord`] carries `alpha`, which links the action's
//! published `rk` back to the account's `ak`; `rcv`, which opens the value
//! commitment; and both `rseed`s, which open the note commitments. It is
//! wiped when dropped, its `Debug` form redacts those fields along with the
//! two addresses. User-address extensions are also redacted and wiped. The
//! `*_apdus` builders wipe the intermediate group buffers they encode from;
//! the caller owns any buffers returned by the `*_groups` builders.

use alloc::{vec, vec::Vec};

use zcash_address::unified::{Address, Container, Receiver, Revision, Uitem};
use zcash_encoding::CompactSize;
use zcash_transparent::address::{Script, TransparentAddress};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zip32::AccountId;

use super::{chunk_command, chunk_command_with_group_ends, p1, p2, Apdu, Finish, Ins};

/// The `Debug` form of a field whose value must not appear in a log.
const REDACTED: &str = "[redacted]";

/// Raw Orchard payment address length, `ORCHARD_RAW_ADDRESS_SIZE`.
pub const ORCHARD_RAW_ADDRESS_SIZE: usize = 43;
/// `ORCHARD_ENC_CIPHERTEXT_SIZE`; the device rejects any other length
/// (`"Bad PCZT orchard enc_ciphertext size"`).
pub const ENC_CIPHERTEXT_SIZE: usize = 580;
/// `ORCHARD_OUT_CIPHERTEXT_SIZE`; likewise fixed.
pub const OUT_CIPHERTEXT_SIZE: usize = 80;
/// Compressed secp256k1 public key length in a `bip32_derivation` entry.
pub const COMPRESSED_PUBKEY_SIZE: usize = 33;
/// ZIP 32 seed fingerprint length.
pub const SEED_FINGERPRINT_SIZE: usize = 32;
/// `SIGHASH_ALL`, the only sighash type the device accepts
/// (`src/consts.rs`, and `parse_transparent_input_sighash_type`).
pub const SIGHASH_ALL: u8 = 0x01;
/// PCZT magic bytes (`MAGIC_BYTES` in `src/parser/pczt.rs`).
pub const PCZT_MAGIC: [u8; 4] = *b"PCZT";
/// `PCZT_VERSION_1` — required for a V5 (Orchard) transaction.
pub const PCZT_VERSION_V5: u32 = 1;
/// `PCZT_VERSION_2` — required for a V6 (Ironwood) transaction.
pub const PCZT_VERSION_V6: u32 = 2;
/// `NOTE_VERSION_IRONWOOD` — the only `notePlaintextVersion` the Ironwood pool
/// accepts.
pub const NOTE_VERSION_IRONWOOD: u8 = 0x03;

/// `PCZT_OUTPUT_EXTENSION_ACCOUNT` in the firmware's `parse_output_extensions`.
pub const OUTPUT_EXTENSION_DESTINATION_ACCOUNT: u8 = 0x01;
/// `MAX_ACCOUNT_INDEX` in `parse_output_extensions` and `check_bip44_compliance`.
pub const MAX_DECLARED_ACCOUNT_INDEX: u32 = 100;
/// Length of the little-endian account index in the extension value.
const DESTINATION_ACCOUNT_VALUE_SIZE: usize = size_of::<u32>();

/// Output extension tag for the recipient's Unified Address.
///
/// `PCZT_OUTPUT_EXTENSION_USER_ADDRESS` in the firmware's `parse_output_extensions`.
pub const OUTPUT_EXTENSION_USER_ADDRESS: u8 = 0x02;
/// Bytes for the tag and length that precede an output extension's value.
const OUTPUT_EXTENSION_HEADER_SIZE: usize = 2;
/// Receiver typecodes accepted by `parse_user_address_receivers`.
const UA_P2PKH: u8 = 0x00;
const UA_P2SH: u8 = 0x01;
const UA_SAPLING: u8 = 0x02;
const UA_ORCHARD: u8 = 0x03;
/// At most two 43-byte receivers, each preceded by its one-byte typecode.
const MAX_USER_ADDRESS_VALUE_SIZE: usize = 2 * (1 + ORCHARD_RAW_ADDRESS_SIZE);
/// Size of shielded output metadata before the optional version and extensions.
const SHIELDED_OUTPUT_METADATA_SIZE: usize = ORCHARD_RAW_ADDRESS_SIZE + 8 + 32 + 32;

// The largest metadata packet is Ironwood's, including its version and both TLVs.
const _: () = assert!(
    SHIELDED_OUTPUT_METADATA_SIZE
        + 1
        + 2 * OUTPUT_EXTENSION_HEADER_SIZE
        + DESTINATION_ACCOUNT_VALUE_SIZE
        + MAX_USER_ADDRESS_VALUE_SIZE
        <= super::MAX_APDU_DATA
        && super::MAX_APDU_DATA <= u8::MAX as usize
);

/// A [ZIP 316](https://zips.z.cash/zip-0316) Revision 0 Unified Address
/// representable by the firmware's user-address extension.
///
/// The paid receiver is supplied by the output itself; this holds the other
/// receivers in wire order. Its bytes are redacted in `Debug` and wiped on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct UserAddress(Vec<u8>);

impl core::fmt::Debug for UserAddress {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("UserAddress").field(&REDACTED).finish()
    }
}

impl UserAddress {
    fn encoded_size(&self) -> usize {
        OUTPUT_EXTENSION_HEADER_SIZE + self.0.len()
    }

    fn write_extension(&self, group: &mut Vec<u8>) {
        // Construction emits at most MAX_USER_ADDRESS_VALUE_SIZE bytes,
        // which the metadata size assertion bounds by u8::MAX.
        group.extend_from_slice(&[OUTPUT_EXTENSION_USER_ADDRESS, self.0.len() as u8]);
        group.extend_from_slice(&self.0);
    }

    /// Mirrors `parse_user_address_receivers`. ZIP 316 already guarantees
    /// canonical typecode order, uniqueness and at most one transparent receiver.
    fn from_unified(address: &Address, paid: &Receiver) -> Option<Self> {
        if address.revision() != Revision::R0 {
            return None;
        }

        let mut value = Self(Vec::with_capacity(MAX_USER_ADDRESS_VALUE_SIZE));
        let mut found_paid = false;
        let shielded = matches!(paid, Receiver::Orchard(_));
        for item in address.items_as_parsed() {
            let Uitem::Data(receiver) = item else {
                return None;
            };
            if receiver == paid {
                found_paid = true;
                continue;
            }
            let (typecode, bytes): (_, &[u8]) = match receiver {
                Receiver::P2pkh(bytes) if shielded => (UA_P2PKH, bytes),
                Receiver::P2sh(bytes) if shielded => (UA_P2SH, bytes),
                Receiver::Sapling(bytes) => (UA_SAPLING, bytes),
                Receiver::Orchard(bytes) if !shielded => (UA_ORCHARD, bytes),
                _ => return None,
            };
            value.0.push(typecode);
            value.0.extend_from_slice(bytes);
        }
        (found_paid && (shielded || !value.0.is_empty())).then_some(value)
    }
}

/// A typed metadata extension attached to an output record.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub enum OutputExtension {
    /// Declare the unhardened ZIP 32 destination account index of a shielded output.
    DestinationAccount(u32),
    /// Display the recipient's original Unified Address on the device.
    UserAddress(UserAddress),
}

impl core::fmt::Debug for OutputExtension {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DestinationAccount(_) => f
                .debug_tuple("DestinationAccount")
                .field(&REDACTED)
                .finish(),
            Self::UserAddress(address) => f.debug_tuple("UserAddress").field(address).finish(),
        }
    }
}

impl OutputExtension {
    pub(crate) const fn tag(&self) -> u8 {
        match self {
            Self::DestinationAccount(_) => OUTPUT_EXTENSION_DESTINATION_ACCOUNT,
            Self::UserAddress(_) => OUTPUT_EXTENSION_USER_ADDRESS,
        }
    }

    pub(crate) const fn destination_account(&self) -> Option<u32> {
        match self {
            Self::DestinationAccount(account) => Some(*account),
            Self::UserAddress(_) => None,
        }
    }

    fn encoded_size(&self) -> usize {
        match self {
            Self::DestinationAccount(_) => {
                OUTPUT_EXTENSION_HEADER_SIZE + DESTINATION_ACCOUNT_VALUE_SIZE
            }
            Self::UserAddress(address) => address.encoded_size(),
        }
    }

    /// Appends one `tag · length · value` entry to the current APDU group.
    fn write(&self, group: &mut Vec<u8>) {
        match self {
            Self::DestinationAccount(account) => {
                // The metadata size assertion bounds this fixed length by u8::MAX.
                group.extend_from_slice(&[self.tag(), DESTINATION_ACCOUNT_VALUE_SIZE as u8]);
                group.extend_from_slice(&account.to_le_bytes());
            }
            Self::UserAddress(address) => address.write_extension(group),
        }
    }
}

/// The shielded output's extension block. An additional user address can
/// accompany a primary destination-account declaration only.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub(crate) struct ShieldedOutputExtensions {
    primary: OutputExtension,
    additional_user_address: Option<UserAddress>,
}

impl ShieldedOutputExtensions {
    fn encoded_size(&self) -> usize {
        self.primary.encoded_size()
            + self
                .additional_user_address
                .as_ref()
                .map_or(0, UserAddress::encoded_size)
    }

    /// Writes the destination-account tag before the optional user address.
    fn write(&self, group: &mut Vec<u8>) {
        self.primary.write(group);
        if let Some(address) = &self.additional_user_address {
            address.write_extension(group);
        }
    }
}

/// The transaction format a PCZT describes, which fixes the PCZT wire-format
/// revision the device requires and which bundle command carries the FINISHED
/// marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxFormat {
    /// A V5 transaction: PCZT version `1`, no Ironwood bundle, and the review
    /// on the `PCZT_ORCHARD_ACTION` command.
    V5,
    /// A V6 transaction: PCZT version `2`, an Ironwood bundle (possibly
    /// empty) whose command carries the FINISHED marker.
    V6,
}

impl TxFormat {
    /// The PCZT wire-format revision the device requires: [`PCZT_VERSION_V5`]
    /// or [`PCZT_VERSION_V6`].
    pub const fn pczt_version(self) -> u32 {
        match self {
            TxFormat::V5 => PCZT_VERSION_V5,
            TxFormat::V6 => PCZT_VERSION_V6,
        }
    }
}

/// Errors a record can carry that make it unencodable.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// A `value_sum` magnitude outside `i64`, which
    /// `finish_orchard_value_sum_sign` rejects with `"value_sum out of range"`.
    ValueSumOutOfRange(i128),
    /// A derivation path longer than `MAX_ZCASH_BIP32_PATH` (10).
    PathTooLong(usize),
    /// `GET_SHIELD_ADDR` was asked to display a raw Orchard receiver.
    ///
    /// `handler_get_shielded_addr` @ `22dc385` answers P1 `0x01` with P2
    /// `0x01` with `WrongP1P2` (`0x6B00`), before any derivation: "A raw
    /// Orchard receiver is thirty-odd bytes with no encoding the user could
    /// read back against their wallet, so this mode has no screen to show."
    ///
    /// Refused here so the APDU is never built.
    OrchardAddressCannotBeDisplayed,
    /// A shielded output extension was paired with the wrong pool's note prefix.
    OutputExtensionNoteVersion {
        /// The pool command requested for the record.
        pool: ShieldedPool,
    },
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EncodeError::ValueSumOutOfRange(v) => {
                write!(f, "value_sum {v} does not fit in i64")
            }
            EncodeError::PathTooLong(n) => {
                write!(
                    f,
                    "derivation path has {n} components, device maximum is {MAX_PATH_COMPONENTS}"
                )
            }
            EncodeError::OrchardAddressCannotBeDisplayed => write!(
                f,
                "a raw Orchard receiver has no screen to show: GET_SHIELD_ADDR P2 0x01 \
                 accepts P1 0x00 only"
            ),
            EncodeError::OutputExtensionNoteVersion { pool } => {
                write!(f, "invalid {pool:?} note version before output extension")
            }
        }
    }
}

impl core::error::Error for EncodeError {}

/// Maximum path components the device stores (`MAX_ZCASH_BIP32_PATH`).
pub const MAX_PATH_COMPONENTS: usize = 10;

// ---------------------------------------------------------------------------
// Primitive writers
// ---------------------------------------------------------------------------

/// Appends a Zcash `CompactSize`.
///
/// The encoding is [`zcash_encoding::CompactSize`], the codec the device's
/// PCZT parser reads every count and byte length with (`CompactSize::read_t`),
/// and this writes it with that crate rather than mirroring it.
///
/// Infallible: `CompactSize::write_unbounded` reports only what its writer
/// reports, and writing to a `Vec<u8>` appends and cannot fail. It is the
/// unbounded variant deliberately: `CompactSize::write` refuses a value above
/// `MAX_COMPACT_SIZE` (32 MiB) by returning an error and writing nothing,
/// which here would leave a gap in the stream rather than a value. Every count
/// and length this crate writes is far below that bound, and a larger one is
/// still refused by the device's reader, which enforces it.
pub fn write_compact_size(out: &mut Vec<u8>, n: usize) {
    // `write_unbounded` returns the writer's result; a `Vec<u8>` never returns
    // an error and never stops short, so there is nothing to propagate and
    // nothing is left half-written.
    let _ = CompactSize::write_unbounded(out, n as u64);
}

/// Appends an `Option<u32>` as the device's 1-byte tag plus optional LE value.
///
/// `read_optional_u32` in `src/parser/pczt/common.rs`: tag `0` is `None`,
/// tag `1` is `Some(u32 LE)`, anything else is
/// `"Bad PCZT Option<u32> tag"`.
pub fn write_optional_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        None => out.push(0),
        Some(x) => {
            out.push(1);
            out.extend_from_slice(&x.to_le_bytes());
        }
    }
}

/// A BIP 32 / ZIP 32 derivation path, components already hardened by the
/// caller (hardening is the high bit, `0x8000_0000`).
///
/// At most [`MAX_PATH_COMPONENTS`] components, the firmware's
/// `MAX_ZCASH_BIP32_PATH`; [`DerivationPath::new`] enforces the bound.
#[derive(Debug, Clone, PartialEq, Eq, Default, Zeroize)]
pub struct DerivationPath(pub(crate) Vec<u32>);

impl DerivationPath {
    /// Wraps raw path components, refusing more than
    /// [`MAX_PATH_COMPONENTS`] of them.
    ///
    /// # Errors
    ///
    /// [`EncodeError::PathTooLong`] for more than [`MAX_PATH_COMPONENTS`]
    /// components.
    pub fn new(components: Vec<u32>) -> Result<Self, EncodeError> {
        if components.len() > MAX_PATH_COMPONENTS {
            return Err(EncodeError::PathTooLong(components.len()));
        }
        Ok(DerivationPath(components))
    }

    /// The raw path components, hardening bits included.
    pub fn components(&self) -> &[u32] {
        &self.0
    }
    /// Wire encoding: `path_len u8` then that many **big-endian** `u32`s.
    ///
    /// `docs/APDU.md`: "`path_len u8`, `path_len` big-endian `u32` path
    /// components". Confirmed by `Bip32Path::from_dpath`.
    ///
    /// # Errors
    ///
    /// [`EncodeError::PathTooLong`] for more than [`MAX_PATH_COMPONENTS`]
    /// components.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if self.0.len() > MAX_PATH_COMPONENTS {
            return Err(EncodeError::PathTooLong(self.0.len()));
        }
        out.push(self.0.len() as u8);
        for c in &self.0 {
            out.extend_from_slice(&c.to_be_bytes());
        }
        Ok(())
    }

    /// The encoding as a standalone buffer.
    ///
    /// # Errors
    ///
    /// As [`DerivationPath::write`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::with_capacity(1 + 4 * self.0.len());
        self.write(&mut out)?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// PCZT_HEADER (INS 0x52)
// ---------------------------------------------------------------------------

/// `PCZT_HEADER` payload: the `Pczt` header plus `common::Global`.
///
/// `docs/PCZT_APDU.md#pczt_header`, cross-checked against
/// `parse_pczt_header` + `parse_global` in `src/parser/pczt/common.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderRecord {
    /// PCZT wire-format revision: [`PCZT_VERSION_V5`] (1) for a V5
    /// transaction, [`PCZT_VERSION_V6`] (2) for V6. The device rejects a
    /// mismatch with `tx_version`.
    pub(crate) pczt_version: u32,
    /// `tx_version` — 5 or 6.
    pub(crate) tx_version: u32,
    /// `version_group_id` — `0x26A7270A` (V5) or `0xD884B698` (V6,
    /// `V6_VERSION_GROUP_ID` in `src/consts.rs`).
    pub(crate) version_group_id: u32,
    /// `consensus_branch_id`.
    pub(crate) consensus_branch_id: u32,
    /// `fallback_lock_time` — encoded with the 1-byte `Option` tag.
    pub(crate) fallback_lock_time: Option<u32>,
    /// `expiry_height`.
    pub(crate) expiry_height: u32,
    /// `coin_type` — must equal the app build's `ZCASH_BIP44_COIN_TYPE`
    /// (133 mainnet, 1 testnet) or the device answers
    /// `"Unsupported PCZT coin_type"`.
    pub(crate) coin_type: u32,
    /// `tx_modifiable` flags byte.
    pub(crate) tx_modifiable: u8,
}

impl HeaderRecord {
    /// A header record from its raw fields, in wire order.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pczt_version: u32,
        tx_version: u32,
        version_group_id: u32,
        consensus_branch_id: u32,
        fallback_lock_time: Option<u32>,
        expiry_height: u32,
        coin_type: u32,
        tx_modifiable: u8,
    ) -> Self {
        HeaderRecord {
            pczt_version,
            tx_version,
            version_group_id,
            consensus_branch_id,
            fallback_lock_time,
            expiry_height,
            coin_type,
            tx_modifiable,
        }
    }

    /// The PCZT wire-format revision, `1` for V5 and `2` for V6.
    pub fn pczt_version(&self) -> u32 {
        self.pczt_version
    }

    /// `tx_version`.
    pub fn tx_version(&self) -> u32 {
        self.tx_version
    }

    /// `version_group_id`.
    pub fn version_group_id(&self) -> u32 {
        self.version_group_id
    }

    /// `consensus_branch_id`, raw.
    pub fn consensus_branch_id(&self) -> u32 {
        self.consensus_branch_id
    }

    /// `fallback_lock_time`.
    pub fn fallback_lock_time(&self) -> Option<u32> {
        self.fallback_lock_time
    }

    /// `expiry_height`, raw.
    pub fn expiry_height(&self) -> u32 {
        self.expiry_height
    }

    /// SLIP 44 coin type.
    pub fn coin_type(&self) -> u32 {
        self.coin_type
    }

    /// The `tx_modifiable` flags byte.
    pub fn tx_modifiable(&self) -> u8 {
        self.tx_modifiable
    }

    /// Serializes the single-packet `PCZT_HEADER` payload.
    ///
    /// Field order is exactly the read order in `parse_pczt_header` then
    /// `parse_global`: magic, PCZT version, `tx_version`,
    /// `version_group_id`, `consensus_branch_id`, `fallback_lock_time`,
    /// `expiry_height`, `coin_type`, `tx_modifiable`. The device rejects any
    /// trailing byte (`"Unexpected PCZT header data after global fields"`).
    pub fn payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(30);
        out.extend_from_slice(&PCZT_MAGIC);
        out.extend_from_slice(&self.pczt_version.to_le_bytes());
        out.extend_from_slice(&self.tx_version.to_le_bytes());
        out.extend_from_slice(&self.version_group_id.to_le_bytes());
        out.extend_from_slice(&self.consensus_branch_id.to_le_bytes());
        write_optional_u32(&mut out, self.fallback_lock_time);
        out.extend_from_slice(&self.expiry_height.to_le_bytes());
        out.extend_from_slice(&self.coin_type.to_le_bytes());
        out.push(self.tx_modifiable);
        out
    }
}

/// The `PCZT_HEADER` APDU.
///
/// `docs/APDU.md`: INS `0x52`, P1 `0x00`, P2 `0x00`, single packet — and
/// `Instruction::try_from` accepts nothing else for this INS.
pub fn header_apdu(header: &HeaderRecord) -> Apdu {
    Apdu::new(
        Ins::PcztHeader,
        p1::FIRST,
        p2::PCZT_CONTINUE,
        header.payload(),
    )
}

// ---------------------------------------------------------------------------
// PCZT_TRANSPARENT_INPUT (INS 0x53) / PCZT_TRANSPARENT_OUTPUT (INS 0x54)
// ---------------------------------------------------------------------------

/// A transparent `bip32_derivation` entry.
///
/// The device reads a `CompactSize` entry count, then treats the *rest of the
/// packet* as one entry: 33-byte compressed pubkey, 32-byte seed fingerprint,
/// `Bip32Path` (`finish_transparent_input_bip32_derivation`).
///
/// The pubkey names a transparent address, so `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct TransparentDerivation {
    /// Compressed secp256k1 public key.
    pub(crate) pubkey: [u8; COMPRESSED_PUBKEY_SIZE],
    /// ZIP 32 seed fingerprint.
    pub(crate) seed_fingerprint: [u8; SEED_FINGERPRINT_SIZE],
    /// Derivation path.
    pub(crate) path: DerivationPath,
}

impl core::fmt::Debug for TransparentDerivation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The fingerprint is a stable identifier of the wallet's seed, the
        // same on every PCZT the wallet ever produces.
        f.debug_struct("TransparentDerivation")
            .field("pubkey", &REDACTED)
            .field("seed_fingerprint", &REDACTED)
            .field("path", &self.path)
            .finish()
    }
}

impl TransparentDerivation {
    /// A derivation entry from its parts.
    pub fn new(
        pubkey: [u8; COMPRESSED_PUBKEY_SIZE],
        seed_fingerprint: [u8; SEED_FINGERPRINT_SIZE],
        path: DerivationPath,
    ) -> Self {
        TransparentDerivation {
            pubkey,
            seed_fingerprint,
            path,
        }
    }

    /// The compressed pubkey the entry is keyed by.
    pub fn pubkey(&self) -> &[u8; COMPRESSED_PUBKEY_SIZE] {
        &self.pubkey
    }

    /// The ZIP 32 seed fingerprint.
    pub fn seed_fingerprint(&self) -> &[u8; SEED_FINGERPRINT_SIZE] {
        &self.seed_fingerprint
    }

    /// The BIP 44 path.
    pub fn path(&self) -> &DerivationPath {
        &self.path
    }

    fn write_entry(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.pubkey);
        out.extend_from_slice(&self.seed_fingerprint);
        self.path.write(out)
    }
}

/// One `transparent::Input`.
///
/// `docs/PCZT_APDU.md#pczt_transparent_input`. The `script_pubkey` is the
/// spent coin's address, so `Debug` shows only its length.
#[derive(Clone, PartialEq, Eq)]
pub struct TransparentInputRecord {
    /// `prevout_txid [u8; 32]`.
    pub(crate) prevout_txid: [u8; 32],
    /// `prevout_index u32`.
    pub(crate) prevout_index: u32,
    /// `sequence Option<u32>`; `None` means the device's `DEFAULT_SEQUENCE`
    /// (`0xFFFF_FFFF`).
    pub(crate) sequence: Option<u32>,
    /// `value u64`, in zatoshis.
    pub(crate) value: u64,
    /// `script_pubkey`, raw (no length prefix — the encoder adds the
    /// `CompactSize`). At most 252 bytes.
    pub(crate) script_pubkey: Vec<u8>,
    /// `sighash_type u8`; must be [`SIGHASH_ALL`].
    pub(crate) sighash_type: u8,
    /// The single `bip32_derivation` entry; the device requires exactly one.
    pub(crate) derivation: TransparentDerivation,
}

impl core::fmt::Debug for TransparentInputRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The outpoint is one chain lookup from the address the script
        // redaction below withholds.
        f.debug_struct("TransparentInputRecord")
            .field("prevout_txid", &REDACTED)
            .field("prevout_index", &self.prevout_index)
            .field("sequence", &self.sequence)
            .field("value", &self.value)
            .field("script_pubkey", &Redacted(self.script_pubkey.len()))
            .field("sighash_type", &self.sighash_type)
            .field("derivation", &self.derivation)
            .finish()
    }
}

impl TransparentInputRecord {
    /// An input record from its raw fields, in wire order.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        prevout_txid: [u8; 32],
        prevout_index: u32,
        sequence: Option<u32>,
        value: u64,
        script_pubkey: Vec<u8>,
        sighash_type: u8,
        derivation: TransparentDerivation,
    ) -> Self {
        TransparentInputRecord {
            prevout_txid,
            prevout_index,
            sequence,
            value,
            script_pubkey,
            sighash_type,
            derivation,
        }
    }

    /// The previous output's transaction id, in wire byte order.
    pub fn prevout_txid(&self) -> &[u8; 32] {
        &self.prevout_txid
    }

    /// The previous output's index.
    pub fn prevout_index(&self) -> u32 {
        self.prevout_index
    }

    /// `sequence`, as the PCZT carries it.
    pub fn sequence(&self) -> Option<u32> {
        self.sequence
    }

    /// The value in zatoshis.
    pub fn value(&self) -> u64 {
        self.value
    }

    /// The `scriptPubKey` being spent.
    pub fn script_pubkey(&self) -> &[u8] {
        &self.script_pubkey
    }

    /// The sighash type, always [`SIGHASH_ALL`].
    pub fn sighash_type(&self) -> u8 {
        self.sighash_type
    }

    /// The signing-key locator.
    pub fn derivation(&self) -> &TransparentDerivation {
        &self.derivation
    }
}

/// One `transparent::Output`.
///
/// `docs/PCZT_APDU.md#pczt_transparent_output`. The `script_pubkey` is the
/// recipient's address, so `Debug` shows only its length.
#[derive(Clone, PartialEq, Eq)]
pub struct TransparentOutputRecord {
    /// `value u64`, in zatoshis.
    pub(crate) value: u64,
    /// `script_pubkey`, raw. Must be a standard P2PKH or P2SH script.
    pub(crate) script_pubkey: Vec<u8>,
    /// Optional `bip32_derivation`; `Some` marks the output as change, and the
    /// device then verifies the pubkey against its own derivation.
    pub(crate) derivation: Option<TransparentDerivation>,
    extension: Option<OutputExtension>,
}

impl core::fmt::Debug for TransparentOutputRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransparentOutputRecord")
            .field("value", &self.value)
            .field("script_pubkey", &Redacted(self.script_pubkey.len()))
            .field("derivation", &self.derivation)
            .field("extension", &REDACTED)
            .finish()
    }
}

impl TransparentOutputRecord {
    /// An output record from its raw fields, in wire order.
    pub fn new(
        value: u64,
        script_pubkey: Vec<u8>,
        derivation: Option<TransparentDerivation>,
    ) -> Self {
        TransparentOutputRecord {
            value,
            script_pubkey,
            derivation,
            extension: None,
        }
    }

    /// Adds a representable address if it pays this non-change output.
    pub(crate) fn with_user_address(mut self, address: &Address, paid: TransparentAddress) -> Self {
        if self.derivation.is_none() && self.value != 0 {
            let Script(script) = Script::from(paid.script());
            let script = Zeroizing::new(script.0);
            if *script == self.script_pubkey {
                let paid = match paid {
                    TransparentAddress::PublicKeyHash(bytes) => Receiver::P2pkh(bytes),
                    TransparentAddress::ScriptHash(bytes) => Receiver::P2sh(bytes),
                };
                self.extension =
                    UserAddress::from_unified(address, &paid).map(OutputExtension::UserAddress);
            }
        }
        self
    }

    pub(crate) fn extension(&self) -> Option<&OutputExtension> {
        self.extension.as_ref()
    }

    /// Reuses the extension of the same output before shaping, unless shaping
    /// marked it as change.
    pub(crate) fn with_previous_extension(mut self, previous: Option<&OutputExtension>) -> Self {
        if self.derivation.is_none() {
            self.extension = previous.cloned();
        }
        self
    }

    pub(crate) fn take_extension(&mut self) -> Option<OutputExtension> {
        self.extension.take()
    }

    /// The value in zatoshis.
    pub fn value(&self) -> u64 {
        self.value
    }

    /// The `scriptPubKey` paid.
    pub fn script_pubkey(&self) -> &[u8] {
        &self.script_pubkey
    }

    /// The change marking, if the output is the account's change.
    pub fn derivation(&self) -> Option<&TransparentDerivation> {
        self.derivation.as_ref()
    }
}

/// The `Debug` form of a redacted byte field: its length, never its bytes.
struct Redacted(usize);

impl core::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "[redacted; {} bytes]", self.0)
    }
}

/// Encodes a length-prefixed script as its own packet group.
///
/// `docs/PCZT_APDU.md`: "first packet: CompactSize byte length + script bytes;
/// continuation packets: script bytes only" — which is what a single group
/// handed to [`super::pack_groups`] produces.
fn script_group(script: &[u8]) -> Vec<u8> {
    let mut g = Vec::with_capacity(1 + script.len());
    write_compact_size(&mut g, script.len());
    g.extend_from_slice(script);
    g
}

/// Packet groups for the whole `PCZT_TRANSPARENT_INPUT` command.
///
/// Always sent, including with `inputs = []` — the payload is then the single
/// `CompactSize` `0` count packet.
///
/// # Errors
///
/// [`EncodeError::PathTooLong`] for a derivation path longer than
/// [`MAX_PATH_COMPONENTS`].
pub fn transparent_input_groups(
    inputs: &[TransparentInputRecord],
) -> Result<Vec<Vec<u8>>, EncodeError> {
    let mut groups = Vec::new();

    // 1. Count packet.
    let mut count = Vec::new();
    write_compact_size(&mut count, inputs.len());
    groups.push(count);

    for input in inputs {
        // 2a. Small input packet. `parse_transparent_input` requires the
        //     packet to end here ("scriptPubKey must start in a separate
        //     APDU").
        let mut small = Vec::with_capacity(49);
        small.extend_from_slice(&input.prevout_txid);
        small.extend_from_slice(&input.prevout_index.to_le_bytes());
        write_optional_u32(&mut small, input.sequence);
        small.extend_from_slice(&input.value.to_le_bytes());
        groups.push(small);

        // 2b. script_pubkey packet sequence.
        groups.push(script_group(&input.script_pubkey));

        // 2c. Signing data packet: sighash_type then the complete
        //     bip32_derivation. `parse_transparent_input_sighash_type`
        //     requires bytes to follow in the same packet, and
        //     `parse_transparent_input_bip32_derivation` consumes the rest of
        //     it as one entry — so this is exactly one packet.
        let mut signing = Vec::new();
        signing.push(input.sighash_type);
        write_compact_size(&mut signing, 1);
        input.derivation.write_entry(&mut signing)?;
        groups.push(signing);
    }

    Ok(groups)
}

/// Packet groups for the whole `PCZT_TRANSPARENT_OUTPUT` command.
///
/// A user-address extension, if present, shares the group with the empty
/// `bip32_derivation` count (`parse_transparent_output_bip32_derivation`).
///
/// # Errors
///
/// [`EncodeError::PathTooLong`] for a change derivation path longer than
/// [`MAX_PATH_COMPONENTS`].
pub fn transparent_output_groups(
    outputs: &[TransparentOutputRecord],
) -> Result<Vec<Vec<u8>>, EncodeError> {
    let mut groups = Zeroizing::new(Vec::new());

    let mut count = Vec::new();
    write_compact_size(&mut count, outputs.len());
    groups.push(count);

    for output in outputs {
        // Value packet; `parse_transparent_output` requires it to end here.
        groups.push(output.value.to_le_bytes().to_vec());

        groups.push(script_group(&output.script_pubkey));

        // bip32_derivation packet: CompactSize count 0 or 1, then the entry.
        let mut deriv = match &output.derivation {
            None => {
                Vec::with_capacity(1 + output.extension().map_or(0, OutputExtension::encoded_size))
            }
            Some(_) => Vec::new(),
        };
        match &output.derivation {
            None => write_compact_size(&mut deriv, 0),
            Some(d) => {
                write_compact_size(&mut deriv, 1);
                d.write_entry(&mut deriv)?;
            }
        }
        if let Some(extension) = output.extension() {
            extension.write(&mut deriv);
        }
        groups.push(deriv);
    }

    Ok(core::mem::take(&mut *groups))
}

/// The `PCZT_TRANSPARENT_INPUT` APDUs. P2 is always `P2_PCZT_CONTINUE`:
/// `Instruction::try_from` accepts no other P2 on this INS.
///
/// # Errors
///
/// As [`transparent_input_groups`].
pub fn transparent_input_apdus(
    inputs: &[TransparentInputRecord],
) -> Result<Vec<Apdu>, EncodeError> {
    let groups = Zeroizing::new(transparent_input_groups(inputs)?);
    Ok(chunk_command(
        Ins::PcztTransparentInput,
        &groups,
        Finish::Continue,
    ))
}

/// The `PCZT_TRANSPARENT_OUTPUT` APDUs.
///
/// # Errors
///
/// As [`transparent_output_groups`].
pub fn transparent_output_apdus(
    outputs: &[TransparentOutputRecord],
) -> Result<Vec<Apdu>, EncodeError> {
    let groups = Zeroizing::new(transparent_output_groups(outputs)?);
    Ok(chunk_command(
        Ins::PcztTransparentOutput,
        &groups,
        Finish::Continue,
    ))
}

// ---------------------------------------------------------------------------
// PCZT_ORCHARD_ACTION (0x56) / PCZT_IRONWOOD_ACTION (0x58)
// ---------------------------------------------------------------------------

/// A shielded `zip32_derivation`.
///
/// Unlike the transparent one this carries **no** entry count and no pubkey:
/// `parse_orchard_zip32_derivation` takes the whole packet as
/// `seed_fingerprint[32] || Bip32Path`.
///
/// `Debug` withholds the fingerprint, a stable identifier of the wallet's
/// seed; the path is shown.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub struct Zip32Derivation {
    /// ZIP 32 seed fingerprint.
    pub(crate) seed_fingerprint: [u8; SEED_FINGERPRINT_SIZE],
    /// Derivation path.
    pub(crate) path: DerivationPath,
}

impl core::fmt::Debug for Zip32Derivation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Zip32Derivation")
            .field("seed_fingerprint", &REDACTED)
            .field("path", &self.path)
            .finish()
    }
}

impl Zip32Derivation {
    /// A derivation from its parts.
    pub fn new(seed_fingerprint: [u8; SEED_FINGERPRINT_SIZE], path: DerivationPath) -> Self {
        Zip32Derivation {
            seed_fingerprint,
            path,
        }
    }

    /// The ZIP 32 seed fingerprint.
    pub fn seed_fingerprint(&self) -> &[u8; SEED_FINGERPRINT_SIZE] {
        &self.seed_fingerprint
    }

    /// The ZIP 32 path.
    pub fn path(&self) -> &DerivationPath {
        &self.path
    }
}

/// One shielded action, Orchard or Ironwood.
///
/// `docs/PCZT_APDU.md#pczt_orchard_action`; the Ironwood per-action layout is
/// declared identical ("the same packet types in the same order") apart from
/// the optional `notePlaintextVersion` before any metadata extension.
///
/// Wiped on drop, and `Debug` redacts `alpha`, `rcv`, both `rseed`s and both
/// addresses; see the module docs.
///
/// Built only by [`crate::plan::build_plan`] from a parsed PCZT: there is no
/// public constructor, and the fields that are secrets — `alpha`, `rcv`, both
/// `rseed`s, `spend_rho` and the two addresses — have no accessor either, so
/// nothing can copy them out from under the wipe on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ShieldedActionRecord {
    /// `cv_net [u8; 32]`.
    pub(crate) cv_net: [u8; 32],
    /// `nullifier [u8; 32]`.
    pub(crate) nullifier: [u8; 32],
    /// `rk [u8; 32]`; recomputed on device from the signing key and `alpha`.
    pub(crate) rk: [u8; 32],
    /// `spend_recipient [u8; 43]`, raw Orchard payment address.
    pub(crate) spend_recipient: [u8; ORCHARD_RAW_ADDRESS_SIZE],
    /// `spend_value u64`. Zero marks a dummy spend, which the device parses
    /// without the `rk`/nullifier checks and refuses to sign.
    pub(crate) spend_value: u64,
    /// `spend_rho [u8; 32]`.
    pub(crate) spend_rho: [u8; 32],
    /// `spend_rseed [u8; 32]`.
    pub(crate) spend_rseed: [u8; 32],
    /// `alpha [u8; 32]`, the spend-auth randomizer.
    pub(crate) alpha: [u8; 32],
    /// `zip32_derivation`, its own packet.
    pub(crate) zip32_derivation: Zip32Derivation,
    /// `cmx [u8; 32]`.
    pub(crate) cmx: [u8; 32],
    /// `ephemeral_key [u8; 32]`.
    pub(crate) ephemeral_key: [u8; 32],
    /// `enc_ciphertext`. Fixed-length: the device rejects any other size,
    /// and `orchard` hands it over as an array of exactly this length.
    pub(crate) enc_ciphertext: [u8; ENC_CIPHERTEXT_SIZE],
    /// `out_ciphertext`, likewise fixed-length.
    pub(crate) out_ciphertext: [u8; OUT_CIPHERTEXT_SIZE],
    /// Output `recipient [u8; 43]`, raw Orchard payment address.
    pub(crate) recipient: [u8; ORCHARD_RAW_ADDRESS_SIZE],
    /// Output `value u64`.
    pub(crate) value: u64,
    /// Output `rseed [u8; 32]`.
    pub(crate) rseed: [u8; 32],
    /// `rcv [u8; 32]`. The device rejects the 83-byte metadata packet that
    /// omits it (`"Missing PCZT orchard rcv"`).
    pub(crate) rcv: [u8; 32],
    /// Ironwood only: the `notePlaintextVersion` byte, required before any
    /// extension. When there is no extension, omitting the byte implies
    /// [`NOTE_VERSION_IRONWOOD`] (`0x03`).
    pub(crate) note_plaintext_version: Option<u8>,
    pub(crate) extension: Option<ShieldedOutputExtensions>,
}

impl core::fmt::Debug for ShieldedActionRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // What is shown is exactly what the chain publishes for this action:
        // `cv_net`, the nullifier, `rk`, `cmx` and the ephemeral key.
        // Everything else is redacted — the secrets that open the notes, the
        // addresses, the two values (which the chain never publishes), and
        // `spend_rho`, which is the nullifier of the action that created the
        // spent note and so links this action to that transaction.
        f.debug_struct("ShieldedActionRecord")
            .field("cv_net", &self.cv_net)
            .field("nullifier", &self.nullifier)
            .field("rk", &self.rk)
            .field("spend_recipient", &REDACTED)
            .field("spend_value", &REDACTED)
            .field("spend_rho", &REDACTED)
            .field("spend_rseed", &REDACTED)
            .field("alpha", &REDACTED)
            .field("zip32_derivation", &self.zip32_derivation)
            .field("cmx", &self.cmx)
            .field("ephemeral_key", &self.ephemeral_key)
            .field("enc_ciphertext", &Redacted(self.enc_ciphertext.len()))
            .field("out_ciphertext", &Redacted(self.out_ciphertext.len()))
            .field("recipient", &REDACTED)
            .field("value", &REDACTED)
            .field("rseed", &REDACTED)
            .field("rcv", &REDACTED)
            .field("note_plaintext_version", &self.note_plaintext_version)
            .field("extension", &REDACTED)
            .finish()
    }
}

impl ShieldedActionRecord {
    /// Attaches an authenticated sibling destination. The optional UA is
    /// supplied only for an external-scope match on firmware that supports
    /// both tags. Omit an address the firmware cannot represent.
    pub(crate) fn with_destination_account(
        mut self,
        account: AccountId,
        user_address: Option<&Address>,
    ) -> Self {
        if self.value == 0 {
            return self;
        }
        let additional_user_address = user_address.and_then(|address| {
            UserAddress::from_unified(address, &Receiver::Orchard(self.recipient))
        });
        self.extension = Some(ShieldedOutputExtensions {
            primary: OutputExtension::DestinationAccount(u32::from(account)),
            additional_user_address,
        });
        self
    }

    /// Adds a representable address if it pays this confirmed displayed output.
    ///
    /// The caller has already opened the output with the outgoing viewing key
    /// after ruling out change with the incoming viewing key. Legacy firmware
    /// can also display an authenticated zero-valued output.
    pub(crate) fn with_user_address(mut self, pool: ShieldedPool, address: &Address) -> Self {
        if let Some(address) =
            UserAddress::from_unified(address, &Receiver::Orchard(self.recipient))
        {
            self.note_plaintext_version = match pool {
                ShieldedPool::Orchard => None,
                ShieldedPool::Ironwood => Some(NOTE_VERSION_IRONWOOD),
            };
            self.extension = Some(ShieldedOutputExtensions {
                primary: OutputExtension::UserAddress(address),
                additional_user_address: None,
            });
        }
        self
    }

    fn check_extension_note_version(&self, pool: ShieldedPool) -> Result<(), EncodeError> {
        match (pool, self.note_plaintext_version) {
            (ShieldedPool::Orchard, None)
            | (ShieldedPool::Ironwood, Some(NOTE_VERSION_IRONWOOD)) => Ok(()),
            _ => Err(EncodeError::OutputExtensionNoteVersion { pool }),
        }
    }

    /// The primary extension sent with the output metadata, if any. For a
    /// paired block this is the destination account.
    pub fn extension(&self) -> Option<&OutputExtension> {
        self.extension
            .as_ref()
            .map(|extensions| &extensions.primary)
    }

    pub(crate) fn has_combined_extensions(&self) -> bool {
        self.extension
            .as_ref()
            .is_some_and(|extensions| extensions.additional_user_address.is_some())
    }

    /// `cv_net`, the action's value commitment.
    pub fn cv_net(&self) -> &[u8; 32] {
        &self.cv_net
    }

    /// The spend's nullifier.
    pub fn nullifier(&self) -> &[u8; 32] {
        &self.nullifier
    }

    /// The spend's randomized verification key.
    pub fn rk(&self) -> &[u8; 32] {
        &self.rk
    }

    /// The spent note's value: `0` for a padding dummy, which is what the
    /// device keys on.
    pub fn spend_value(&self) -> u64 {
        self.spend_value
    }

    /// The signing-key locator.
    pub fn zip32_derivation(&self) -> &Zip32Derivation {
        &self.zip32_derivation
    }

    /// The output's note commitment.
    pub fn cmx(&self) -> &[u8; 32] {
        &self.cmx
    }

    /// The output's ephemeral key.
    pub fn ephemeral_key(&self) -> &[u8; 32] {
        &self.ephemeral_key
    }

    /// The output's `enc_ciphertext`.
    pub fn enc_ciphertext(&self) -> &[u8] {
        &self.enc_ciphertext
    }

    /// The output's `out_ciphertext`.
    pub fn out_ciphertext(&self) -> &[u8] {
        &self.out_ciphertext
    }

    /// The output's value in zatoshis.
    pub fn value(&self) -> u64 {
        self.value
    }

    /// The Ironwood note-plaintext lead byte, `None` on an Orchard action.
    pub fn note_plaintext_version(&self) -> Option<u8> {
        self.note_plaintext_version
    }
}

/// A bundle trailer, sent only when the action count is greater than zero.
///
/// `docs/PCZT_APDU.md`: `flags u8`, `value_sum` magnitude `u64`, `value_sum`
/// negative-sign flag `u8`, `anchor [u8; 32]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleTrailerRecord {
    /// `flags u8`. The device re-reads this through
    /// `orchard_component::read_flags` for the pool's `BundleVersion`
    /// (`orchard_insecure_v1` for V5 Orchard, `orchard_v3` for V6 Orchard,
    /// `ironwood_v3` for Ironwood), so an out-of-range bit is rejected.
    pub(crate) flags: u8,
    /// The signed `value_sum` / `value_balance`, split into magnitude and sign
    /// on the wire. Must fit in `i64`.
    pub(crate) value_sum: i64,
    /// `anchor [u8; 32]`. For a V6 transaction this is committed to the
    /// authorizing-data digest rather than the txid sighash, but it is sent
    /// either way.
    pub(crate) anchor: [u8; 32],
}

impl BundleTrailerRecord {
    /// A trailer from its raw fields.
    pub fn new(flags: u8, value_sum: i64, anchor: [u8; 32]) -> Self {
        BundleTrailerRecord {
            flags,
            value_sum,
            anchor,
        }
    }

    /// The bundle flags byte.
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// The bundle's net value.
    pub fn value_sum(&self) -> i64 {
        self.value_sum
    }

    /// The bundle anchor.
    pub fn anchor(&self) -> &[u8; 32] {
        &self.anchor
    }
}

impl BundleTrailerRecord {
    /// The trailer packet.
    ///
    /// Sign encoding from `finish_orchard_value_sum_sign`: byte `0` means
    /// `+magnitude`, byte `1` means `-magnitude`, anything else is
    /// `"Bad PCZT orchard value_sum sign"`.
    ///
    /// # Errors
    ///
    /// [`EncodeError::ValueSumOutOfRange`] when the value sum is outside what
    /// the wire field carries.
    pub fn payload(&self) -> Result<Vec<u8>, EncodeError> {
        let magnitude = self.value_sum.unsigned_abs();
        // The device converts the magnitude back with `i64::try_from`, so a
        // magnitude above `i64::MAX` is unrepresentable. `i64::MIN` is the
        // only input that produces one.
        if magnitude > i64::MAX as u64 {
            return Err(EncodeError::ValueSumOutOfRange(self.value_sum as i128));
        }
        let sign = u8::from(self.value_sum < 0);

        let mut out = Vec::with_capacity(42);
        out.push(self.flags);
        out.extend_from_slice(&magnitude.to_le_bytes());
        out.push(sign);
        out.extend_from_slice(&self.anchor);
        Ok(out)
    }
}

/// Which shielded pool a bundle command addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldedPool {
    /// `PCZT_ORCHARD_ACTION`, INS `0x56`.
    Orchard,
    /// `PCZT_IRONWOOD_ACTION`, INS `0x58`.
    Ironwood,
}

impl ShieldedPool {
    /// The instruction byte for this pool's bundle command.
    pub const fn bundle_ins(self) -> Ins {
        match self {
            ShieldedPool::Orchard => Ins::PcztOrchardAction,
            ShieldedPool::Ironwood => Ins::PcztIronwoodAction,
        }
    }

    /// The instruction byte for this pool's signing command.
    pub const fn sign_ins(self) -> Ins {
        match self {
            ShieldedPool::Orchard => Ins::PcztSignOrchard,
            ShieldedPool::Ironwood => Ins::PcztSignIronwood,
        }
    }
}

/// Packet groups for a shielded bundle command.
///
/// The trailer is sent only when `actions` is non-empty, per
/// `docs/PCZT_APDU.md`: "Bundle trailer packet, only when Orchard action count
/// is greater than `0`" and, for Ironwood, "An empty bundle has no trailer, so
/// its count packet carries the marker instead."
///
/// # Errors
///
/// [`EncodeError::PathTooLong`] for a `zip32_derivation` path longer than
/// [`MAX_PATH_COMPONENTS`]. The groups
/// built before the refusal carry `alpha`, `rcv` and `rseed`, so they are
/// accumulated in a [`Zeroizing`] buffer and wiped on the error path as on
/// the success path.
pub fn shielded_action_groups(
    actions: &[ShieldedActionRecord],
    trailer: Option<&BundleTrailerRecord>,
) -> Result<Zeroizing<Vec<Vec<u8>>>, EncodeError> {
    shielded_action_groups_with_metadata(actions, trailer, |_, _| {})
}

fn shielded_action_groups_with_metadata(
    actions: &[ShieldedActionRecord],
    trailer: Option<&BundleTrailerRecord>,
    mut metadata_group: impl FnMut(usize, &ShieldedActionRecord),
) -> Result<Zeroizing<Vec<Vec<u8>>>, EncodeError> {
    let mut groups = Zeroizing::new(Vec::new());

    // 1. Count packet.
    let mut count = Vec::new();
    write_compact_size(&mut count, actions.len());
    groups.push(count);

    for a in actions {
        // 2a. Spend small fields — 243 bytes, one packet.
        let mut spend = Vec::with_capacity(243);
        spend.extend_from_slice(&a.cv_net);
        spend.extend_from_slice(&a.nullifier);
        spend.extend_from_slice(&a.rk);
        spend.extend_from_slice(&a.spend_recipient);
        spend.extend_from_slice(&a.spend_value.to_le_bytes());
        spend.extend_from_slice(&a.spend_rho);
        spend.extend_from_slice(&a.spend_rseed);
        spend.extend_from_slice(&a.alpha);
        groups.push(spend);

        // 2b. zip32_derivation packet: fingerprint then path, nothing else.
        let mut zip32 = Vec::with_capacity(SEED_FINGERPRINT_SIZE + 1 + 40);
        zip32.extend_from_slice(&a.zip32_derivation.seed_fingerprint);
        a.zip32_derivation.path.write(&mut zip32)?;
        groups.push(zip32);

        // 2c. Output small fields — cmx and ephemeral_key.
        let mut output = Vec::with_capacity(64);
        output.extend_from_slice(&a.cmx);
        output.extend_from_slice(&a.ephemeral_key);
        groups.push(output);

        // 2d/2e. The two ciphertexts, each its own packet sequence.
        let mut enc = Vec::with_capacity(3 + ENC_CIPHERTEXT_SIZE);
        write_compact_size(&mut enc, ENC_CIPHERTEXT_SIZE);
        enc.extend_from_slice(&a.enc_ciphertext);
        groups.push(enc);

        let mut out_ct = Vec::with_capacity(1 + OUT_CIPHERTEXT_SIZE);
        write_compact_size(&mut out_ct, OUT_CIPHERTEXT_SIZE);
        out_ct.extend_from_slice(&a.out_ciphertext);
        groups.push(out_ct);

        // 2f. Output metadata, including the Ironwood note version (if
        //     present) and the extension block, all in the same packet.
        let mut meta = Vec::with_capacity(
            SHIELDED_OUTPUT_METADATA_SIZE
                + usize::from(a.note_plaintext_version.is_some())
                + a.extension
                    .as_ref()
                    .map_or(0, ShieldedOutputExtensions::encoded_size),
        );
        meta.extend_from_slice(&a.recipient);
        meta.extend_from_slice(&a.value.to_le_bytes());
        meta.extend_from_slice(&a.rseed);
        meta.extend_from_slice(&a.rcv);
        if let Some(v) = a.note_plaintext_version {
            meta.push(v);
        }
        if let Some(extensions) = &a.extension {
            extensions.write(&mut meta);
        }
        metadata_group(groups.len(), a);
        groups.push(meta);
    }

    if !actions.is_empty() {
        if let Some(t) = trailer {
            groups.push(t.payload()?);
        }
    }

    Ok(groups)
}

/// The APDUs for a shielded bundle command.
///
/// `finish` places the `P2_PCZT_FINISHED` marker: [`Finish::Finished`] on the
/// Orchard command for a V5 transaction, and on the Ironwood command — never
/// the Orchard one — for a V6 transaction.
///
/// # Errors
///
/// As [`shielded_action_groups`], or [`EncodeError::OutputExtensionNoteVersion`]
/// if an output extension's note prefix does not match `pool`.
pub fn shielded_action_apdus(
    pool: ShieldedPool,
    actions: &[ShieldedActionRecord],
    trailer: Option<&BundleTrailerRecord>,
    finish: Finish,
) -> Result<Vec<Apdu>, EncodeError> {
    let mut apdus = Vec::new();
    append_shielded_action_apdus(&mut apdus, pool, actions, trailer, finish, |_, _| {})?;
    Ok(apdus)
}

/// Appends one shielded bundle and reports the stream packet that carries each
/// account declaration. Indices come from the actual packed field groups.
fn append_shielded_action_apdus(
    apdus: &mut Vec<Apdu>,
    pool: ShieldedPool,
    actions: &[ShieldedActionRecord],
    trailer: Option<&BundleTrailerRecord>,
    finish: Finish,
    mut account_declaration: impl FnMut(usize, AccountId),
) -> Result<(), EncodeError> {
    for action in actions.iter().filter(|action| action.extension().is_some()) {
        action.check_extension_note_version(pool)?;
    }
    let mut declaring_groups = Vec::new();
    let groups = shielded_action_groups_with_metadata(actions, trailer, |group, action| {
        let account = action
            .extension()
            .and_then(OutputExtension::destination_account)
            .and_then(|index| AccountId::try_from(index).ok());
        if let Some(account) = account {
            declaring_groups.push((group, account));
        }
    })?;

    if declaring_groups.is_empty() {
        apdus.extend(chunk_command(pool.bundle_ins(), &groups, finish));
    } else {
        let offset = apdus.len();
        let mut declarations = declaring_groups.into_iter().peekable();
        apdus.extend(chunk_command_with_group_ends(
            pool.bundle_ins(),
            &groups,
            finish,
            |group, packet| {
                if let Some((_, account)) = declarations.next_if(|&(index, _)| index == group) {
                    account_declaration(offset + packet, account);
                }
            },
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Signing commands
// ---------------------------------------------------------------------------

/// `PCZT_SIGN_TRANSPARENT` (`0x55`), P1 `0x00`, P2 = input index, empty data.
///
/// `Instruction::try_from` requires `p2 < MAX_PCZT_TRANSPARENT_INPUTS_NUMBER`
/// (32 at `22dc385`; 10 before v3.9.3 — see
/// [`crate::limits::DeviceBounds`]) and answers `WrongP1P2` otherwise.
pub fn sign_transparent_apdu(input_index: u8) -> Apdu {
    Apdu::new(Ins::PcztSignTransparent, 0x00, input_index, Vec::new())
}

/// `PCZT_SIGN_ORCHARD` (`0x57`) or `PCZT_SIGN_IRONWOOD` (`0x59`), P1 `0x00`,
/// P2 = action index, empty data.
pub fn sign_shielded_apdu(pool: ShieldedPool, action_index: u8) -> Apdu {
    Apdu::new(pool.sign_ins(), 0x00, action_index, Vec::new())
}

// ---------------------------------------------------------------------------
// Key / address / version commands
// ---------------------------------------------------------------------------

/// `INS_GET_FIRMWARE_VERSION` (`0xC4`), P1 = P2 = `0x00`, empty data.
pub fn get_firmware_version_apdu() -> Apdu {
    Apdu::new(Ins::GetFirmwareVersion, 0x00, 0x00, Vec::new())
}

/// `INS_GET_WALLET_PUBLIC_KEY` (`0x40`): derive one transparent public key.
///
/// Data is a single length-prefixed path, written by the same
/// [`DerivationPath::write`] every other command uses — `handler_get_public_key`
/// reads it with one `Bip32Path::try_from` over the whole `data` slice, so a
/// trailing byte is `WrongApduLength`.
///
/// P2 is always [`p2::WALLET_PUBLIC_KEY`] (`0x00`); P1 selects the screen.
/// With `display = false` the device answers silently and leaves no status
/// screen behind, which is what makes this usable as a probe in the middle of
/// another ceremony. With `display = true` it shows the transparent address and
/// answers `Deny` (`0x6985`) if the user refuses, and after either answer puts
/// up a status screen during which the next command is lost
/// (`show_status_and_home_if_needed`, `src/main.rs` @ `22dc385`).
///
/// See [`Ins::GetWalletPublicKey`] for the path rule (`PrefixOnly`), and
/// [`super::decode::parse_wallet_public_key`] for the reply.
///
/// # Errors
///
/// [`EncodeError::PathTooLong`] when `path` cannot be encoded.
pub fn get_wallet_public_key_apdu(
    path: &DerivationPath,
    display: bool,
) -> Result<Apdu, EncodeError> {
    Ok(Apdu::new(
        Ins::GetWalletPublicKey,
        if display { p1::DISPLAY } else { p1::NO_DISPLAY },
        p2::WALLET_PUBLIC_KEY,
        path.to_bytes()?,
    ))
}

/// `INS_GET_VK` (`0x50`) P2 `0x00`: the unified full viewing key.
///
/// `docs/APDU.md`: "Orchard BIP32 account path followed by transparent BIP32
/// account path" — two length-prefixed paths in one payload, which
/// `parse_vk_paths` reads with two successive
/// `Bip32Path::from_prefixed_bytes` calls and then requires nothing to remain.
///
/// Both must be three-component account paths (`m/32'/coin'/account'` and
/// `m/44'/coin'/account'`) with matching account indices, or the device
/// answers `IncorrectData`.
///
/// # Errors
///
/// [`EncodeError::PathTooLong`] when either path cannot be encoded.
pub fn get_ufvk_apdu(
    orchard_account_path: &DerivationPath,
    transparent_account_path: &DerivationPath,
) -> Result<Apdu, EncodeError> {
    let mut data = orchard_account_path.to_bytes()?;
    transparent_account_path.write(&mut data)?;
    Ok(Apdu::new(Ins::GetVk, p1::NO_DISPLAY, p2::VK_UFVK, data))
}

/// `INS_GET_VK` P2 `0x01`: raw Orchard FVK bytes, one path only.
///
/// # Errors
///
/// [`EncodeError::PathTooLong`] when `path` cannot be encoded.
pub fn get_orchard_fvk_apdu(orchard_account_path: &DerivationPath) -> Result<Apdu, EncodeError> {
    Ok(Apdu::new(
        Ins::GetVk,
        p1::NO_DISPLAY,
        p2::VK_ORCHARD_FVK,
        orchard_account_path.to_bytes()?,
    ))
}

/// `INS_GET_VK` with P1 `0x80`: request the next response chunk.
///
/// The device requires empty data on a continuation
/// (`handler_get_vk`: `if !data.is_empty() { WrongApduLength }`). `mode` must
/// repeat the P2 of the request that started the response.
pub fn get_vk_continue_apdu(mode: u8) -> Apdu {
    Apdu::new(Ins::GetVk, p1::GET_VK_CONTINUE, mode, Vec::new())
}

/// `INS_GET_SHIELD_ADDR` (`0x51`) P2 `0x00`: the unified address, as a string
/// response.
///
/// Data is the Orchard account path followed by the transparent **address**
/// path (a full BIP 44 path, not an account path — `handler_get_shielded_addr`
/// checks it with `Bip44CheckMode::Full { is_change_path: false }`).
///
/// With `display = true`, as with [`get_wallet_public_key_apdu`], the app puts
/// up a status screen after answering, and the next command waits for the
/// home screen.
///
/// # Errors
///
/// [`EncodeError::PathTooLong`] when either path cannot be encoded.
pub fn get_unified_address_apdu(
    orchard_account_path: &DerivationPath,
    transparent_address_path: &DerivationPath,
    display: bool,
) -> Result<Apdu, EncodeError> {
    let mut data = orchard_account_path.to_bytes()?;
    transparent_address_path.write(&mut data)?;
    Ok(Apdu::new(
        Ins::GetShieldAddr,
        if display { p1::DISPLAY } else { p1::NO_DISPLAY },
        p2::ADDR_UNIFIED,
        data,
    ))
}

/// `INS_GET_SHIELD_ADDR` P2 `0x01`: raw Orchard address bytes.
///
/// `display` must be `false`: from `22dc385` the handler refuses the
/// combination with `WrongP1P2` before deriving anything. A `display = true`
/// request fails here with [`EncodeError::OrchardAddressCannotBeDisplayed`]
/// rather than being silently downgraded to a derivation with no review.
///
/// # Errors
///
/// [`EncodeError::OrchardAddressCannotBeDisplayed`] when `display` is set, a
/// combination the device answers `WrongP1P2` to, and
/// [`EncodeError::PathTooLong`] when `path` cannot be encoded.
pub fn get_orchard_address_apdu(
    orchard_account_path: &DerivationPath,
    display: bool,
) -> Result<Apdu, EncodeError> {
    if display {
        return Err(EncodeError::OrchardAddressCannotBeDisplayed);
    }
    Ok(Apdu::new(
        Ins::GetShieldAddr,
        p1::NO_DISPLAY,
        p2::ADDR_ORCHARD,
        orchard_account_path.to_bytes()?,
    ))
}

// ---------------------------------------------------------------------------
// Whole-transaction plan
// ---------------------------------------------------------------------------

/// Every record needed to stream one transaction, in wire order.
///
/// [`crate::plan::build_plan`] fills this from a PCZT. It is a plain data
/// holder: nothing here validates the records, and
/// [`StreamPlan::to_apdus`] encodes whatever it is given.
///
/// # Not a substitute for a session
///
/// The checks that make a stream safe to send live above this type, in
/// [`crate::plan::validate_plan`] and
/// [`crate::session::LedgerSignSession`]: the device bounds, the derivation
/// path rules and the account binding, the version and identity probes that
/// precede the first transaction byte. A pump built from [`StreamPlan::to_apdus`]
/// alone sends an unvalidated transaction to whatever device is attached.
/// An embedding that cannot use the session's runner still drives
/// [`crate::session::LedgerSignSession::next_step`] and
/// [`crate::session::LedgerSignSession::process_response`], not this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPlan {
    /// The `PCZT_HEADER` record.
    pub(crate) header: HeaderRecord,
    /// Transparent inputs, possibly empty.
    pub(crate) transparent_inputs: Vec<TransparentInputRecord>,
    /// Transparent outputs, possibly empty.
    pub(crate) transparent_outputs: Vec<TransparentOutputRecord>,
    /// Orchard actions, possibly empty.
    pub(crate) orchard_actions: Vec<ShieldedActionRecord>,
    /// The Orchard bundle trailer; required when `orchard_actions` is
    /// non-empty and forbidden otherwise.
    pub(crate) orchard_trailer: Option<BundleTrailerRecord>,
    /// Ironwood actions. `None` for a V5 transaction (the command is not sent
    /// at all); `Some(vec![])` for a V6 transaction with an empty Ironwood
    /// bundle, which the device accepts and which is what triggers its review.
    pub(crate) ironwood_actions: Option<Vec<ShieldedActionRecord>>,
    /// The Ironwood bundle trailer, on the same rule as the Orchard one.
    pub(crate) ironwood_trailer: Option<BundleTrailerRecord>,
}

impl StreamPlan {
    /// A plan from its records. `ironwood_actions` is `Some` exactly for a V6
    /// transaction, empty or not, since the command is sent either way.
    pub fn new(
        header: HeaderRecord,
        transparent_inputs: Vec<TransparentInputRecord>,
        transparent_outputs: Vec<TransparentOutputRecord>,
        orchard_actions: Vec<ShieldedActionRecord>,
        orchard_trailer: Option<BundleTrailerRecord>,
        ironwood_actions: Option<Vec<ShieldedActionRecord>>,
        ironwood_trailer: Option<BundleTrailerRecord>,
    ) -> Self {
        StreamPlan {
            header,
            transparent_inputs,
            transparent_outputs,
            orchard_actions,
            orchard_trailer,
            ironwood_actions,
            ironwood_trailer,
        }
    }

    /// The `PCZT_HEADER` record.
    pub fn header(&self) -> &HeaderRecord {
        &self.header
    }

    /// The transparent inputs, in stream order.
    pub fn transparent_inputs(&self) -> &[TransparentInputRecord] {
        &self.transparent_inputs
    }

    /// The transparent outputs, in stream order.
    pub fn transparent_outputs(&self) -> &[TransparentOutputRecord] {
        &self.transparent_outputs
    }

    /// The Orchard actions, in stream order.
    pub fn orchard_actions(&self) -> &[ShieldedActionRecord] {
        &self.orchard_actions
    }

    /// The Orchard trailer, absent for an empty bundle.
    pub fn orchard_trailer(&self) -> Option<&BundleTrailerRecord> {
        self.orchard_trailer.as_ref()
    }

    /// The Ironwood actions, `None` on a V5 transaction.
    pub fn ironwood_actions(&self) -> Option<&[ShieldedActionRecord]> {
        self.ironwood_actions.as_deref()
    }

    /// The Ironwood trailer, absent on V5 and for an empty bundle.
    pub fn ironwood_trailer(&self) -> Option<&BundleTrailerRecord> {
        self.ironwood_trailer.as_ref()
    }

    /// The transaction format this plan streams: V6 iff it sends
    /// `PCZT_IRONWOOD_ACTION`, which is then where the FINISHED marker goes.
    pub fn format(&self) -> TxFormat {
        if self.ironwood_actions.is_some() {
            TxFormat::V6
        } else {
            TxFormat::V5
        }
    }

    /// The full APDU stream for the PCZT payload, header through the packet
    /// carrying `P2_PCZT_FINISHED`.
    ///
    /// Command order is fixed (`docs/PCZT_APDU.md`, "Common rules"):
    /// `PCZT_HEADER`, `PCZT_TRANSPARENT_INPUT`, `PCZT_TRANSPARENT_OUTPUT`,
    /// `PCZT_ORCHARD_ACTION`, and for a V6 transaction
    /// `PCZT_IRONWOOD_ACTION`. The three bundle commands are always sent, even
    /// when their count is zero.
    ///
    /// This encodes; it does not validate, and it issues no probe. See the
    /// type docs: the stream is only safe to send from a
    /// [`crate::session::LedgerSignSession`]. Any extension already attached
    /// to an output record is encoded with the record.
    ///
    /// # Errors
    ///
    /// Any [`EncodeError`] a record encoder raises: an over-long path, a
    /// ciphertext of the wrong length, a value sum the trailer cannot carry. A
    /// plan that passed [`crate::limits::validate_records`] raises none.
    pub fn to_apdus(&self) -> Result<Vec<Apdu>, EncodeError> {
        self.to_apdus_with_declarations(|_, _| {})
    }

    /// Reports each declaration by absolute index in the returned PCZT stream.
    pub(crate) fn to_apdus_with_declarations(
        &self,
        mut account_declaration: impl FnMut(usize, AccountId),
    ) -> Result<Vec<Apdu>, EncodeError> {
        let mut apdus = vec![header_apdu(&self.header)];
        apdus.extend(transparent_input_apdus(&self.transparent_inputs)?);
        apdus.extend(transparent_output_apdus(&self.transparent_outputs)?);

        let orchard_finish = match self.format() {
            TxFormat::V6 => Finish::Continue,
            TxFormat::V5 => Finish::Finished,
        };
        append_shielded_action_apdus(
            &mut apdus,
            ShieldedPool::Orchard,
            &self.orchard_actions,
            self.orchard_trailer.as_ref(),
            orchard_finish,
            &mut account_declaration,
        )?;

        if let Some(ironwood) = &self.ironwood_actions {
            append_shielded_action_apdus(
                &mut apdus,
                ShieldedPool::Ironwood,
                ironwood,
                self.ironwood_trailer.as_ref(),
                Finish::Finished,
                &mut account_declaration,
            )?;
        }

        Ok(apdus)
    }
}

#[cfg(test)]
mod tests;
