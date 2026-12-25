//! The channel's notes (the ledger's `channel_notes` entries for our
//! channel): extracting a block's note changes for
//! [`super::block_states::BlockStates`] to track.

use lb_common_http_client::Slot;
use lb_core::mantle::{
    SignedOps,
    ledger::verification_mode::StandardMode,
    ops::{OpId as _, OpRef, channel::ChannelId},
    traits::Hashable as _,
    transactions::states::Unverified,
};

use super::{block_states::NoteOp, types::ChannelNote};
use crate::adapter::{DepositEvents, DepositOpKey};

/// Extract the channel-note ops of a block's transactions for `channel_id`,
/// in tx-then-op (execution) order.
///
/// `deposit_events` must be the validated per-block lookup from
/// `fetch_block_deposit_events` — it is guaranteed to contain every channel
/// deposit op of these transactions.
pub(super) fn note_ops_from_txs(
    transactions: &[SignedOps<Unverified, StandardMode>],
    channel_id: ChannelId,
    deposit_events: &DepositEvents,
    slot: Slot,
) -> Vec<NoteOp> {
    let mut ops = Vec::new();
    for tx in transactions {
        let tx_hash = tx.hash();
        for op in tx.op_refs() {
            match op {
                OpRef::ChannelDeposit(deposit) if deposit.channel_id == channel_id => {
                    let op_id = deposit.op_id();
                    let event = deposit_events.get(&DepositOpKey { tx_hash, op_id }).expect(
                        "deposit_events must contain every channel deposit op - \
                         fetch_block_deposit_events invariant",
                    );
                    for note in event.notes.iter() {
                        ops.push(NoteOp::Add(ChannelNote {
                            note_id: note.note_id,
                            value: note.value,
                            pk: note.pk,
                            slot,
                        }));
                    }
                }
                OpRef::ChannelTransfer(transfer) if transfer.channel_id == channel_id => {
                    ops.extend(transfer.inputs.iter().map(|id| NoteOp::Remove(*id)));
                    ops.extend(transfer.utxos().map(|utxo| {
                        NoteOp::Add(ChannelNote {
                            note_id: utxo.id(),
                            value: utxo.note.value,
                            pk: utxo.note.pk,
                            slot,
                        })
                    }));
                }
                OpRef::ChannelWithdraw(withdraw) if withdraw.channel_id == channel_id => {
                    ops.extend(withdraw.inputs.iter().map(|id| NoteOp::Remove(*id)));
                }
                _ => {}
            }
        }
    }
    ops
}

#[cfg(test)]
mod tests {
    use lb_core::{
        events::DepositNote,
        mantle::{
            Note, NoteId, Op, Value,
            ledger::{BoundedInputs, Outputs},
            ops::channel::{
                channel_transfer::ChannelTransferOp,
                deposit::{DepositOp, Metadata},
            },
        },
    };
    use lb_groth16::Fr;
    use lb_key_management_system_service::keys::ZkPublicKey;

    use super::*;

    fn note_id(seed: u64) -> NoteId {
        NoteId::from(Fr::from(seed))
    }

    fn zk_pk(seed: u64) -> ZkPublicKey {
        Fr::from(seed).into()
    }

    fn deposit_op(channel_id: ChannelId, input_seed: u64) -> DepositOp {
        DepositOp {
            channel_id,
            inputs: BoundedInputs::from(note_id(input_seed)).into(),
            metadata: Metadata::new_unchecked(b"m".to_vec()),
        }
    }

    fn dep_note(seed: u64, value: Value) -> DepositNote {
        DepositNote {
            note_id: note_id(seed),
            value,
            pk: zk_pk(seed),
        }
    }

    fn deposit_events_for(
        tx: &SignedOps<Unverified, StandardMode>,
        op: &DepositOp,
        amount: Value,
        notes: Vec<DepositNote>,
    ) -> DepositEvents {
        DepositEvents::from([(
            DepositOpKey {
                tx_hash: tx.hash(),
                op_id: op.op_id(),
            },
            crate::adapter::DepositEvent {
                amount,
                notes: notes.try_into().unwrap(),
            },
        )])
    }

    fn added(ops: &[NoteOp]) -> Vec<&ChannelNote> {
        ops.iter()
            .filter_map(|op| match op {
                NoteOp::Add(n) => Some(n),
                NoteOp::Remove(_) => None,
            })
            .collect()
    }

    fn removed(ops: &[NoteOp]) -> Vec<NoteId> {
        ops.iter()
            .filter_map(|op| match op {
                NoteOp::Remove(id) => Some(*id),
                NoteOp::Add(_) => None,
            })
            .collect()
    }

    #[test]
    fn single_input_deposit_yields_exact_value_note() {
        let channel_id = ChannelId::from([1u8; 32]);
        let op = deposit_op(channel_id, 1);
        let tx = crate::test_support::unverified_tx_with_ops(vec![Op::ChannelDeposit(op.clone())]);
        let events = deposit_events_for(&tx, &op, 50, vec![dep_note(10, 50)]);

        let ops = note_ops_from_txs(
            std::slice::from_ref(&tx),
            channel_id,
            &events,
            Slot::from(9),
        );

        let adds = added(&ops);
        assert_eq!(adds.len(), 1);
        assert_eq!(adds[0].note_id, note_id(10));
        assert_eq!(adds[0].value, 50);
        assert_eq!(adds[0].pk, zk_pk(10));
        assert_eq!(adds[0].slot, Slot::from(9));
        assert_eq!(removed(&ops), []);
    }

    #[test]
    fn multi_input_deposit_yields_exact_per_note_values() {
        let channel_id = ChannelId::from([1u8; 32]);
        let op = DepositOp {
            channel_id,
            inputs: BoundedInputs::try_from_iter([note_id(1), note_id(2)])
                .unwrap()
                .into(),
            metadata: Metadata::new_unchecked(b"m".to_vec()),
        };
        let tx = crate::test_support::unverified_tx_with_ops(vec![Op::ChannelDeposit(op.clone())]);
        let events = deposit_events_for(&tx, &op, 70, vec![dep_note(10, 30), dep_note(11, 40)]);

        let ops = note_ops_from_txs(
            std::slice::from_ref(&tx),
            channel_id,
            &events,
            Slot::from(9),
        );

        let adds = added(&ops);
        assert_eq!(adds.len(), 2);
        assert_eq!(adds[0].note_id, note_id(10));
        assert_eq!(adds[0].value, 30);
        assert_eq!(adds[0].pk, zk_pk(10));
        assert_eq!(adds[0].slot, Slot::from(9));
        assert_eq!(adds[1].note_id, note_id(11));
        assert_eq!(adds[1].value, 40);
        assert_eq!(adds[1].pk, zk_pk(11));
        assert_eq!(adds[1].slot, Slot::from(9));
    }

    #[test]
    fn transfer_swaps_inputs_for_exact_outputs() {
        let channel_id = ChannelId::from([1u8; 32]);
        let op = ChannelTransferOp {
            channel_id,
            inputs: BoundedInputs::from(note_id(10)).into(),
            outputs: Outputs::new([Note::new(30, zk_pk(7)), Note::new(20, zk_pk(8))]),
        };
        let expected_ids: Vec<NoteId> = op.utxos().map(|u| u.id()).collect();
        let tx = crate::test_support::unverified_tx_with_ops(vec![Op::ChannelTransfer(op)]);

        let ops = note_ops_from_txs(
            std::slice::from_ref(&tx),
            channel_id,
            &DepositEvents::new(),
            Slot::from(9),
        );

        assert_eq!(removed(&ops), vec![note_id(10)]);
        let adds = added(&ops);
        assert_eq!(adds.len(), 2);
        assert_eq!(adds[0].note_id, expected_ids[0]);
        assert_eq!(adds[0].value, 30);
        assert_eq!(adds[0].pk, zk_pk(7));
        assert_eq!(adds[0].slot, Slot::from(9));
        assert_eq!(adds[1].value, 20);
    }

    #[test]
    fn withdraw_removes_inputs_and_foreign_channels_are_ignored() {
        let channel_id = ChannelId::from([1u8; 32]);
        let other = ChannelId::from([2u8; 32]);
        let withdraw = lb_core::mantle::ops::channel::withdraw::ChannelWithdrawOp {
            channel_id,
            inputs: BoundedInputs::from(note_id(10)).into(),
        };
        let foreign = lb_core::mantle::ops::channel::withdraw::ChannelWithdrawOp {
            channel_id: other,
            inputs: BoundedInputs::from(note_id(11)).into(),
        };
        let tx = crate::test_support::unverified_tx_with_ops(vec![
            Op::ChannelWithdraw(withdraw),
            Op::ChannelWithdraw(foreign),
        ]);

        let ops = note_ops_from_txs(
            std::slice::from_ref(&tx),
            channel_id,
            &DepositEvents::new(),
            Slot::from(9),
        );

        assert_eq!(removed(&ops), vec![note_id(10)]);
        assert_eq!(added(&ops), Vec::<&ChannelNote>::new());
    }
}
