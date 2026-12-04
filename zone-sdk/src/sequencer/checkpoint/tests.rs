use lb_common_http_client::Slot;
use lb_core::mantle::{
    Note, Op, Utxo,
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

/// The checkpoint every byte fixture encodes, under `last_msg_id`. Every
/// field is set, so a change in the layout of any type it holds fails the
/// byte fixtures.
fn fixture(last_msg_id: MsgId) -> SequencerCheckpoint {
    let op = inscribe_op(ChannelId::from([7; 32]), MsgId::root(), b"fixture");
    let finalized_config = op.id();
    let tx = unverified_tx_with_ops(vec![Op::ChannelInscribe(op.clone())]);
    let tx_hash = tx.hash();
    let note = Note::new(10, Fr::from(9u64).into());
    let pre_fund = MantleTxBuilder::new()
        .push_op(Op::ChannelInscribe(op))
        .unwrap()
        .add_ledger_input(Utxo {
            op_id: [8; 32],
            output_index: 1,
            note,
        })
        .unwrap()
        .add_ledger_output(note)
        .unwrap();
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
                pre_fund: Some(pre_fund),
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
    let pre_fund = checkpoint.funding[0].pre_fund.as_ref().unwrap();
    let expected_pre_fund = expected.funding[0].pre_fund.as_ref().unwrap();
    assert_eq!(
        pre_fund.to_bytes().unwrap(),
        expected_pre_fund.to_bytes().unwrap()
    );
    assert_eq!(checkpoint.funding[1].tx_hash, TxHash([0x11; 32]));
    assert_eq!(checkpoint.funding[1].funded_at, Slot::from(41));
    assert!(checkpoint.funding[1].pre_fund.is_none());
}

/// The bytes of `fixture` after its message id, the same in every version so
/// far.
const BODY: &str = "\
    010000000000000076f61375d81d2cddaecf88fc33ce8347c7218b7abbad1458\
    5053c6125a178767cd0000000000000011111111111111111111111111111111\
    1111111111111111111111111111111101110707070707070707070707070707\
    0707070707070707070707070707070707070700000066697874757265000000\
    00000000000000000000000000000000000000000000000000000000003b6a27\
    bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29000000\
    0000000000000000000000000000000000000000000000000000000000000000\
    0000000000000000000000000000000000000000000000000000000000030000\
    00000000000000000000000000000000000000000000000000000000002a0000\
    0000000000010000000000000005000000000000000000000000000000000000\
    000000000000000000000000000a000000000000000900000000000000000000\
    0000000000000000000000000000000000000000000700000000000000728587\
    04384c2a1f436750c409594eaec569e801254ed1c217bf9463b2d3bcc4020000\
    000000000076f61375d81d2cddaecf88fc33ce8347c7218b7abbad14585053c6\
    125a1787672800000000000000016d0000000000000001110707070707070707\
    0707070707070707070707070707070707070707070707070700000066697874\
    7572650000000000000000000000000000000000000000000000000000000000\
    0000003b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b\
    59da290100000000000000080808080808080808080808080808080808080808\
    080808080808080808080801000000000000000a000000000000000900000000\
    0000000000000000000000000000000000000000000000000000000100000000\
    000000e7171c91b2ac1784d381d3ee3bd479bb82b7e58db5e834147d5bd6d1e3\
    4fa30901000000000000000a0000000000000009000000000000000000000000\
    0000000000000000000000000000000000000000000000000000001111111111\
    1111111111111111111111111111111111111111111111111111112900000000\
    00000000";
const V1_ENVELOPE: &str = "4c5a43500100";
const MSG_ID_42: &str = "4242424242424242424242424242424242424242424242424242424242424242";
/// `b"LZCP\x01\x00AAAAAAAAAAAAAAAAAAAAAAAAAA"`, a message id that starts
/// with the magic and version 1.
const MSG_ID_SPELLING_THE_MAGIC: &str =
    "4c5a435001004141414141414141414141414141414141414141414141414141";

fn bytes(hex: &[&str]) -> Vec<u8> {
    hex::decode(hex.concat()).expect("fixture is hex")
}

fn v0_bytes(msg_id: &str) -> Vec<u8> {
    bytes(&[msg_id, BODY])
}

fn v1_bytes() -> Vec<u8> {
    bytes(&[V1_ENVELOPE, MSG_ID_42, BODY])
}

#[test]
fn version_0_bytes_decode() {
    let checkpoint = from_bytes(&v0_bytes(MSG_ID_42)).unwrap();
    assert_is_fixture(&checkpoint, MsgId::from([0x42; 32]));
}

#[test]
fn version_0_bytes_spelling_the_magic_decode() {
    let checkpoint = from_bytes(&v0_bytes(MSG_ID_SPELLING_THE_MAGIC)).unwrap();
    assert_is_fixture(
        &checkpoint,
        MsgId::from(*b"LZCP\x01\x00AAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
}

#[test]
fn version_1_bytes_decode() {
    let checkpoint = from_bytes(&v1_bytes()).unwrap();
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
