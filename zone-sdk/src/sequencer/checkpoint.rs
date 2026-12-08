//! The checkpoint's byte format: a bincode enum whose variant is the version
//! and whose payload is that version's layout.
//!
//! A version's layout is frozen once released: a change to what the
//! checkpoint holds is a new variant with a conversion from the ones before
//! it, so every checkpoint ever written stays readable.

use lb_binary_codec::{
    bincode::{self, DeserializeOp as _, SerializeOp as _},
    canonical::DecodeError,
};
use lb_core::mantle::transactions::TxHash;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::types::SequencerCheckpoint;

/// Every version of the checkpoint, written as its variant index and payload.
#[derive(Serialize, Deserialize)]
enum Checkpoint {
    V1(v1::Checkpoint),
}

/// Why checkpoint bytes could not be written or read.
#[derive(Debug, Error)]
pub enum CheckpointError {
    #[error("encoding the checkpoint: {0}")]
    Encode(#[source] bincode::Error),
    /// Also a checkpoint written by a newer SDK, whose version is a variant
    /// this one does not know, or one stored before checkpoints were versioned.
    #[error("decoding the checkpoint: {0}")]
    Decode(#[source] bincode::Error),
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

/// Encode `checkpoint` in the current version.
pub(super) fn to_bytes(checkpoint: &SequencerCheckpoint) -> Result<Vec<u8>, CheckpointError> {
    Checkpoint::V1(v1::Checkpoint::try_from(checkpoint)?)
        .to_bytes()
        .map(Vec::from)
        .map_err(CheckpointError::Encode)
}

/// Decode bytes written by any version of [`to_bytes`].
pub(super) fn from_bytes(bytes: &[u8]) -> Result<SequencerCheckpoint, CheckpointError> {
    match Checkpoint::from_bytes(bytes).map_err(CheckpointError::Decode)? {
        Checkpoint::V1(checkpoint) => checkpoint.try_into(),
    }
}

/// Version 1: pending txs and pre-funds as canonical encodings, which the
/// node's decoder reads whatever its own type layout becomes. A pre-fund is
/// its channel ops alone: the node adds the fee transfer and its inputs when
/// it funds them.
mod v1 {
    use lb_binary_codec::canonical::{BinaryDecode as _, BinaryEncode as _};
    use lb_common_http_client::Slot;
    use lb_core::{
        era::ForkDigest,
        header::HeaderId,
        mantle::{
            Op, OpRef, SignedOps, Value,
            ledger::{NoteId, verification_mode::StandardMode},
            ops::channel::MsgId,
            traits::MantleTx as _,
            transactions::{MantleTxBuilder, TxDecodeContext, TxHash, states::Unverified},
        },
    };
    use lb_key_management_system_service::keys::ZkPublicKey;
    use serde::{Deserialize, Serialize};

    use super::CheckpointError;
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
            // Canonical bytes are in the master layout. The sequencer admitted
            // these txs under the limits of their day, so none is applied on
            // the way back.
            let pending_txs = checkpoint
                .pending_txs
                .into_iter()
                .map(|(tx_hash, bytes)| {
                    SignedOps::<Unverified, StandardMode>::decode_all(
                        &bytes,
                        &TxDecodeContext::UNBOUNDED,
                    )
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
        // Canonical bytes are in the master layout, admitted under the limits
        // of their day, so none is applied on the way back.
        let ops = ops
            .iter()
            .map(|bytes| {
                Op::decode_all(bytes, &TxDecodeContext::UNBOUNDED)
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
