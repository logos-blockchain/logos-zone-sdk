//! The checkpoint's byte format: a magic, a version and a bincode payload in
//! that version's layout. Bytes without the magic are version 0, the layout
//! written before the envelope existed.
//!
//! A version's layout is frozen once released: a change to what the
//! checkpoint holds is a new version with a conversion from the ones before
//! it, so every checkpoint ever written stays readable.

use lb_binary_codec::{
    bincode::{self, DeserializeOp as _, SerializeOp as _},
    canonical::DecodeError,
};
use lb_core::mantle::transactions::TxHash;
use thiserror::Error;

use super::types::SequencerCheckpoint;

/// The first bytes of every versioned checkpoint.
const MAGIC: [u8; 4] = *b"LZCP";
/// The version [`to_bytes`] writes.
const CURRENT_VERSION: u16 = 1;

/// Why checkpoint bytes could not be written or read.
#[derive(Debug, Error)]
pub enum CheckpointError {
    #[error("encoding the checkpoint: {0}")]
    Encode(#[source] bincode::Error),
    #[error("decoding a version {version} checkpoint: {source}")]
    Decode {
        version: u16,
        #[source]
        source: bincode::Error,
    },
    /// Written by a newer SDK than the one reading it.
    #[error("checkpoint version {0} is newer than this SDK reads")]
    UnknownVersion(u16),
    #[error("decoding pending tx {tx_hash}: {source}")]
    Transaction {
        tx_hash: TxHash,
        #[source]
        source: DecodeError,
    },
}

/// Encode `checkpoint` in the current version, behind the envelope.
pub(super) fn to_bytes(checkpoint: &SequencerCheckpoint) -> Result<Vec<u8>, CheckpointError> {
    let payload = v1::Checkpoint::from(checkpoint)
        .to_bytes()
        .map_err(CheckpointError::Encode)?;
    let mut bytes = Vec::with_capacity(MAGIC.len() + size_of::<u16>() + payload.len());
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&CURRENT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&payload);
    Ok(bytes)
}

/// Decode bytes written by any version of [`to_bytes`], or by the SDKs before
/// the envelope existed.
pub(super) fn from_bytes(bytes: &[u8]) -> Result<SequencerCheckpoint, CheckpointError> {
    let Some((version, payload)) = envelope(bytes) else {
        return from_v0_bytes(bytes);
    };
    // A version 0 checkpoint starts with its first message id, which may spell
    // the magic by chance: it is tried once the versioned read has failed.
    from_versioned_payload(version, payload)
        .or_else(|error| from_v0_bytes(bytes).map_err(|_| error))
}

/// The version and payload behind the magic, if `bytes` carry it.
fn envelope(bytes: &[u8]) -> Option<(u16, &[u8])> {
    let (magic, rest) = bytes.split_at_checked(MAGIC.len())?;
    if magic != MAGIC {
        return None;
    }
    let (version, payload) = rest.split_at_checked(size_of::<u16>())?;
    let &[low, high] = version else {
        return None;
    };
    Some((u16::from_le_bytes([low, high]), payload))
}

fn from_versioned_payload(
    version: u16,
    payload: &[u8],
) -> Result<SequencerCheckpoint, CheckpointError> {
    match version {
        1 => v1::Checkpoint::from_bytes(payload)
            .map_err(|source| CheckpointError::Decode { version, source })?
            .try_into(),
        _ => Err(CheckpointError::UnknownVersion(version)),
    }
}

fn from_v0_bytes(bytes: &[u8]) -> Result<SequencerCheckpoint, CheckpointError> {
    v0::Checkpoint::from_bytes(bytes)
        .map(Into::into)
        .map_err(|source| CheckpointError::Decode { version: 0, source })
}

/// Version 0: the layout written before the envelope existed, as the
/// checkpoint's own serde derive produced it. Read only.
mod v0 {
    use lb_common_http_client::Slot;
    use lb_core::{
        header::HeaderId,
        mantle::{
            SignedOps, Value,
            ledger::{NoteId, verification_mode::StandardMode},
            ops::channel::MsgId,
            transactions::{MantleTxBuilder, TxHash, states::Unverified},
        },
    };
    use lb_key_management_system_service::keys::ZkPublicKey;
    use serde::{Deserialize, Serialize};

    use crate::sequencer::types;

    #[derive(Deserialize)]
    pub(super) struct Checkpoint {
        pub last_msg_id: MsgId,
        pub pending_txs: Vec<(TxHash, SignedOps<Unverified, StandardMode>)>,
        pub lib: HeaderId,
        pub lib_slot: Slot,
        pub channel_notes: Vec<ChannelNote>,
        pub finalized_config: MsgId,
        pub funding: Vec<PendingFunding>,
    }

    #[derive(Serialize, Deserialize)]
    pub(super) struct ChannelNote {
        pub note_id: NoteId,
        pub value: Value,
        pub pk: ZkPublicKey,
        pub slot: Slot,
    }

    #[derive(Serialize, Deserialize)]
    pub(super) struct PendingFunding {
        pub tx_hash: TxHash,
        pub funded_at: Slot,
        pub pre_fund: Option<MantleTxBuilder>,
    }

    impl From<Checkpoint> for types::SequencerCheckpoint {
        fn from(checkpoint: Checkpoint) -> Self {
            Self {
                last_msg_id: checkpoint.last_msg_id,
                pending_txs: checkpoint.pending_txs,
                lib: checkpoint.lib,
                lib_slot: checkpoint.lib_slot,
                channel_notes: checkpoint
                    .channel_notes
                    .into_iter()
                    .map(Into::into)
                    .collect(),
                finalized_config: checkpoint.finalized_config,
                funding: checkpoint.funding.into_iter().map(Into::into).collect(),
            }
        }
    }

    impl From<ChannelNote> for types::ChannelNote {
        fn from(note: ChannelNote) -> Self {
            Self {
                note_id: note.note_id,
                value: note.value,
                pk: note.pk,
                slot: note.slot,
            }
        }
    }

    impl From<&types::ChannelNote> for ChannelNote {
        fn from(note: &types::ChannelNote) -> Self {
            Self {
                note_id: note.note_id,
                value: note.value,
                pk: note.pk,
                slot: note.slot,
            }
        }
    }

    impl From<PendingFunding> for types::PendingFunding {
        fn from(funding: PendingFunding) -> Self {
            Self {
                tx_hash: funding.tx_hash,
                funded_at: funding.funded_at,
                pre_fund: funding.pre_fund,
            }
        }
    }

    impl From<&types::PendingFunding> for PendingFunding {
        fn from(funding: &types::PendingFunding) -> Self {
            Self {
                tx_hash: funding.tx_hash,
                funded_at: funding.funded_at,
                pre_fund: funding.pre_fund.clone(),
            }
        }
    }
}

/// Version 1: pending txs as their canonical encoding, which the node's
/// decoder reads whatever its own type layout becomes. Notes and fundings
/// keep version 0's layout.
mod v1 {
    use lb_binary_codec::canonical::{BinaryDecode as _, BinaryEncode as _};
    use lb_common_http_client::Slot;
    use lb_core::{
        header::HeaderId,
        mantle::{
            SignedOps,
            ledger::verification_mode::StandardMode,
            ops::channel::MsgId,
            transactions::{TxHash, states::Unverified},
        },
    };
    use serde::{Deserialize, Serialize};

    use super::{
        CheckpointError,
        v0::{ChannelNote, PendingFunding},
    };
    use crate::sequencer::types;

    #[derive(Serialize, Deserialize)]
    pub(super) struct Checkpoint {
        pub last_msg_id: MsgId,
        /// Each pending tx's hash and canonical encoding.
        pub pending_txs: Vec<(TxHash, Vec<u8>)>,
        pub lib: HeaderId,
        pub lib_slot: Slot,
        pub channel_notes: Vec<ChannelNote>,
        pub finalized_config: MsgId,
        pub funding: Vec<PendingFunding>,
    }

    impl From<&types::SequencerCheckpoint> for Checkpoint {
        fn from(checkpoint: &types::SequencerCheckpoint) -> Self {
            Self {
                last_msg_id: checkpoint.last_msg_id,
                pending_txs: checkpoint
                    .pending_txs
                    .iter()
                    .map(|(hash, tx)| (*hash, tx.encode_to_vec()))
                    .collect(),
                lib: checkpoint.lib,
                lib_slot: checkpoint.lib_slot,
                channel_notes: checkpoint.channel_notes.iter().map(Into::into).collect(),
                finalized_config: checkpoint.finalized_config,
                funding: checkpoint.funding.iter().map(Into::into).collect(),
            }
        }
    }

    impl TryFrom<Checkpoint> for types::SequencerCheckpoint {
        type Error = CheckpointError;

        fn try_from(checkpoint: Checkpoint) -> Result<Self, Self::Error> {
            // The sequencer admitted these txs under the limits of their day,
            // so none is applied on the way back.
            let pending_txs = checkpoint
                .pending_txs
                .into_iter()
                .map(|(tx_hash, bytes)| {
                    SignedOps::<Unverified, StandardMode>::decode_all(&bytes, &u32::MAX)
                        .map(|tx| (tx_hash, tx))
                        .map_err(|source| CheckpointError::Transaction { tx_hash, source })
                })
                .collect::<Result<_, _>>()?;
            Ok(Self {
                last_msg_id: checkpoint.last_msg_id,
                pending_txs,
                lib: checkpoint.lib,
                lib_slot: checkpoint.lib_slot,
                channel_notes: checkpoint
                    .channel_notes
                    .into_iter()
                    .map(Into::into)
                    .collect(),
                finalized_config: checkpoint.finalized_config,
                funding: checkpoint.funding.into_iter().map(Into::into).collect(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use lb_common_http_client::Slot;
    use lb_core::mantle::{
        Op,
        ledger::NoteId,
        ops::channel::{ChannelId, MsgId},
        traits::Hashable as _,
        transactions::MantleTxBuilder,
    };
    use lb_groth16::Fr;

    use super::*;
    use crate::{
        sequencer::types::{ChannelNote, PendingFunding},
        test_support::{header_id, inscribe_op, unverified_tx_with_ops},
    };

    /// The checkpoint every byte fixture encodes, under `last_msg_id`.
    fn fixture(last_msg_id: MsgId) -> SequencerCheckpoint {
        let op = inscribe_op(ChannelId::from([7; 32]), MsgId::root(), b"fixture");
        let finalized_config = op.id();
        let tx = unverified_tx_with_ops(vec![Op::ChannelInscribe(op)]);
        let tx_hash = tx.hash();
        SequencerCheckpoint {
            last_msg_id,
            pending_txs: vec![(tx_hash, tx)],
            lib: header_id(3),
            lib_slot: Slot::from(42),
            channel_notes: vec![ChannelNote {
                note_id: NoteId::from(Fr::from(5u64)),
                value: 10,
                pk: Fr::from(9u64).into(),
                slot: Slot::from(7),
            }],
            finalized_config,
            funding: vec![
                PendingFunding {
                    tx_hash,
                    funded_at: Slot::from(40),
                    pre_fund: Some(MantleTxBuilder::new()),
                },
                PendingFunding {
                    tx_hash: TxHash([0x11; 32]),
                    funded_at: Slot::from(41),
                    pre_fund: None,
                },
            ],
        }
    }

    fn assert_is_fixture(checkpoint: &SequencerCheckpoint, last_msg_id: MsgId) {
        let expected = fixture(last_msg_id);
        assert_eq!(checkpoint.last_msg_id, expected.last_msg_id);
        assert_eq!(checkpoint.lib, expected.lib);
        assert_eq!(checkpoint.lib_slot, expected.lib_slot);
        assert_eq!(checkpoint.channel_notes, expected.channel_notes);
        assert_eq!(checkpoint.finalized_config, expected.finalized_config);
        assert_eq!(checkpoint.pending_txs.len(), 1);
        assert_eq!(checkpoint.pending_txs[0].0, expected.pending_txs[0].0);
        assert_eq!(
            checkpoint.pending_txs[0].1.hash(),
            expected.pending_txs[0].1.hash()
        );
        assert_eq!(checkpoint.funding.len(), 2);
        assert_eq!(checkpoint.funding[0].tx_hash, expected.funding[0].tx_hash);
        assert_eq!(checkpoint.funding[0].funded_at, Slot::from(40));
        assert!(checkpoint.funding[0].pre_fund.is_some());
        assert_eq!(checkpoint.funding[1].tx_hash, TxHash([0x11; 32]));
        assert_eq!(checkpoint.funding[1].funded_at, Slot::from(41));
        assert!(checkpoint.funding[1].pre_fund.is_none());
    }

    fn fixture_bytes(hex: &str) -> Vec<u8> {
        hex::decode(hex.trim()).expect("fixture is hex")
    }

    /// Written by the SDK before the envelope existed, from `fixture`.
    const V0: &str = include_str!("checkpoint/fixtures/v0.hex");
    /// The same, with a first message id that spells the magic.
    const V0_MAGIC_PREFIX: &str = include_str!("checkpoint/fixtures/v0_magic_prefix.hex");
    /// Written by version 1 of `to_bytes`, from `fixture`.
    const V1: &str = include_str!("checkpoint/fixtures/v1.hex");

    #[test]
    fn version_0_bytes_decode() {
        let checkpoint = from_bytes(&fixture_bytes(V0)).unwrap();
        assert_is_fixture(&checkpoint, MsgId::from([0x42; 32]));
    }

    #[test]
    fn version_0_bytes_spelling_the_magic_decode() {
        let checkpoint = from_bytes(&fixture_bytes(V0_MAGIC_PREFIX)).unwrap();
        assert_is_fixture(
            &checkpoint,
            MsgId::from(*b"LZCP\x01\x00AAAAAAAAAAAAAAAAAAAAAAAAAA"),
        );
    }

    #[test]
    fn version_1_bytes_decode() {
        let checkpoint = from_bytes(&fixture_bytes(V1)).unwrap();
        assert_is_fixture(&checkpoint, MsgId::from([0x42; 32]));
    }

    #[test]
    fn current_bytes_carry_the_envelope_and_round_trip() {
        let bytes = to_bytes(&fixture(MsgId::from([0x42; 32]))).unwrap();
        assert_eq!(&bytes[..4], b"LZCP");
        assert_eq!(bytes[4..6], CURRENT_VERSION.to_le_bytes());

        let decoded = from_bytes(&bytes).unwrap();
        assert_is_fixture(&decoded, MsgId::from([0x42; 32]));
        assert_eq!(to_bytes(&decoded).unwrap(), bytes);
    }

    #[test]
    fn a_newer_version_is_refused() {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&9u16.to_le_bytes());
        bytes.extend_from_slice(&[0; 8]);
        assert!(matches!(
            from_bytes(&bytes),
            Err(CheckpointError::UnknownVersion(9))
        ));
    }

    #[test]
    fn bytes_of_no_version_are_refused() {
        assert!(matches!(
            from_bytes(&[0xff; 7]),
            Err(CheckpointError::Decode { version: 0, .. })
        ));
    }

    #[test]
    fn a_pending_tx_that_does_not_decode_is_an_error() {
        let tx_hash = TxHash([0x22; 32]);
        let mut checkpoint = v1::Checkpoint::from(&fixture(MsgId::root()));
        checkpoint.pending_txs = vec![(tx_hash, vec![0xff; 3])];
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&CURRENT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&checkpoint.to_bytes().unwrap());

        assert!(matches!(
            from_bytes(&bytes),
            Err(CheckpointError::Transaction { tx_hash: hash, .. }) if hash == tx_hash
        ));
    }
}
