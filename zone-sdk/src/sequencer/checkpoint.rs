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

const MAGIC: [u8; 4] = *b"LZCP";
const CURRENT_VERSION: u16 = 1;

/// Why checkpoint bytes could not be written or read.
#[derive(Debug, Error)]
pub enum CheckpointError {
    #[error("encoding for the checkpoint: {0}")]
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
    #[error("decoding the pre-fund of {tx_hash}: {source}")]
    PreFund {
        tx_hash: TxHash,
        #[source]
        source: DecodeError,
    },
    /// A pre-fund carries channel ops alone: the node adds the fee transfer
    /// and its inputs when it funds them.
    #[error("the pre-fund of {tx_hash} is not channel ops alone")]
    PreFundNotChannelOps { tx_hash: TxHash },
}

/// Encode `checkpoint` in the current version, behind the envelope.
pub(super) fn to_bytes(checkpoint: &SequencerCheckpoint) -> Result<Vec<u8>, CheckpointError> {
    let payload = v1::Checkpoint::try_from(checkpoint)?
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
}

/// Version 1: pending txs and pre-funds as canonical encodings, which the
/// node's decoder reads whatever its own type layout becomes. A pre-fund is
/// its channel ops alone: the node adds the fee transfer and its inputs when
/// it funds them. Notes keep version 0's layout.
mod v1 {
    use lb_binary_codec::canonical::{BinaryDecode as _, BinaryEncode as _};
    use lb_common_http_client::Slot;
    use lb_core::{
        era::ForkDigest,
        header::HeaderId,
        mantle::{
            Op, OpRef, SignedOps,
            ledger::verification_mode::StandardMode,
            ops::channel::MsgId,
            traits::MantleTx as _,
            transactions::{MantleTxBuilder, TxHash, states::Unverified},
        },
    };
    use serde::{Deserialize, Serialize};

    use super::{CheckpointError, v0::ChannelNote};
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

    #[derive(Serialize, Deserialize)]
    pub(super) struct PendingFunding {
        pub tx_hash: TxHash,
        pub funded_at: Slot,
        /// The pre-fund's channel ops, each in its canonical encoding.
        pub pre_fund: Option<Vec<Vec<u8>>>,
    }

    impl TryFrom<&types::SequencerCheckpoint> for Checkpoint {
        type Error = CheckpointError;

        fn try_from(checkpoint: &types::SequencerCheckpoint) -> Result<Self, Self::Error> {
            Ok(Self {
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
                funding: checkpoint
                    .funding
                    .iter()
                    .map(PendingFunding::try_from)
                    .collect::<Result<_, _>>()?,
            })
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
                funding: checkpoint
                    .funding
                    .into_iter()
                    .map(TryInto::try_into)
                    .collect::<Result<_, _>>()?,
            })
        }
    }

    impl TryFrom<&types::PendingFunding> for PendingFunding {
        type Error = CheckpointError;

        fn try_from(funding: &types::PendingFunding) -> Result<Self, Self::Error> {
            Ok(Self {
                tx_hash: funding.tx_hash,
                funded_at: funding.funded_at,
                pre_fund: funding
                    .pre_fund
                    .as_ref()
                    .map(|builder| channel_ops(funding.tx_hash, builder))
                    .transpose()?,
            })
        }
    }

    impl TryFrom<PendingFunding> for types::PendingFunding {
        type Error = CheckpointError;

        fn try_from(funding: PendingFunding) -> Result<Self, Self::Error> {
            Ok(Self {
                tx_hash: funding.tx_hash,
                funded_at: funding.funded_at,
                pre_fund: funding
                    .pre_fund
                    .map(|ops| builder_of(funding.tx_hash, &ops))
                    .transpose()?,
            })
        }
    }

    /// The canonical encoding of each of `builder`'s ops, which must be
    /// channel ops alone.
    fn channel_ops(
        tx_hash: TxHash,
        builder: &MantleTxBuilder,
    ) -> Result<Vec<Vec<u8>>, CheckpointError> {
        let not_channel_ops = || CheckpointError::PreFundNotChannelOps { tx_hash };
        if !builder.ledger_inputs().is_empty() || !builder.channel_multi_sig_proofs().is_empty() {
            return Err(not_channel_ops());
        }
        // The digest is not part of what is stored: the ops are encoded one
        // by one, and a transfer is the fee the node adds, never a pre-fund.
        let tx = builder
            .clone()
            .build(ForkDigest::from([0; 32]))
            .map_err(|_| not_channel_ops())?;
        tx.op_refs()
            .into_iter()
            .map(|op| match op {
                OpRef::Transfer(_) => Err(not_channel_ops()),
                op => Ok(op.encode_to_vec()),
            })
            .collect()
    }

    fn builder_of(tx_hash: TxHash, ops: &[Vec<u8>]) -> Result<MantleTxBuilder, CheckpointError> {
        // Admitted under the limits of their day, so none is applied on the
        // way back.
        let ops = ops
            .iter()
            .map(|bytes| {
                Op::decode_all(bytes, &u32::MAX)
                    .map_err(|source| CheckpointError::PreFund { tx_hash, source })
            })
            .collect::<Result<Vec<_>, _>>()?;
        MantleTxBuilder::new()
            .extend_ops(ops)
            .map_err(|_| CheckpointError::PreFundNotChannelOps { tx_hash })
    }
}

#[cfg(test)]
mod tests;
