//! What a consumer has stored of the finalized stream, op by op, after crashes,
//! partial ranges, swapped nodes and checkpoints of earlier SDKs.

use std::time::Duration;

use lb_common_http_client::ApiBlock;
use lb_core::{
    crypto::Hash,
    events::{DepositNote, Events},
    mantle::{NoteId, ops::OpId as _},
};
use lb_groth16::Fr;

use super::*;
use crate::test_support::deposit_event;

const LIB: u8 = 5;
const LIB_SLOT: u64 = 60;
const WIDTHS: [u64; 5] = [1, 4, 9, 14, 100];

/// One finalized op as a consumer would key it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Deposit {
        slot: u64,
        tx: TxHash,
        op: Hash,
        amount: u64,
        note: NoteId,
    },
    Inscription {
        slot: u64,
        tx: TxHash,
        msg: MsgId,
        parent: MsgId,
    },
}

/// Finalized blocks under a live one, and the ops each has for the channel.
#[derive(Clone, Default)]
struct Chain {
    blocks: Vec<ApiBlock>,
    events: HashMap<HeaderId, Events>,
    items: Vec<(HeaderId, Vec<Item>)>,
}

fn channel_id() -> ChannelId {
    ChannelId::from([7; 32])
}

impl Chain {
    /// Blocks of `(id, parent, slot, has ops)`. One with ops has a tx with a
    /// deposit and an inscription, then a tx with another deposit.
    fn new(blocks: &[(u8, u8, u64, bool)]) -> Self {
        let mut chain = Self::default();
        let mut last_msg = MsgId::root();
        for &(id, parent, slot, has_ops) in blocks {
            let mut txs = Vec::new();
            let mut events = Events::new();
            let mut items = Vec::new();
            if has_ops {
                let inscription = inscribe_op(channel_id(), last_msg, &[id]);
                for (index, inscription) in [(1, Some(inscription)), (2, None)] {
                    let seed = u64::from(id) * 10 + index;
                    let deposit = DepositOp {
                        channel_id: channel_id(),
                        inputs: BoundedInputs::from(NoteId::from(Fr::from(seed))).into(),
                        metadata: Metadata::new_unchecked(vec![id]),
                    };
                    let mut ops = vec![Op::ChannelDeposit(deposit.clone())];
                    ops.extend(inscription.clone().map(Op::ChannelInscribe));
                    let tx = unverified_tx_with_ops(ops);
                    let note = DepositNote {
                        note_id: NoteId::from(Fr::from(1000 + seed)),
                        value: seed,
                        pk: ZkKey::from(BigUint::from(7u8)).to_public_key(),
                    };
                    items.push(Item::Deposit {
                        slot,
                        tx: tx.hash(),
                        op: deposit.op_id(),
                        amount: seed,
                        note: note.note_id,
                    });
                    events.extend(deposit_event(&tx, &deposit, seed, vec![note]));
                    if let Some(inscription) = inscription {
                        items.push(Item::Inscription {
                            slot,
                            tx: tx.hash(),
                            msg: inscription.id(),
                            parent: last_msg,
                        });
                        last_msg = inscription.id();
                    }
                    txs.push(tx);
                }
            }
            chain.blocks.push(api_block(id, parent, slot, txs));
            chain.events.insert(header_id(id), events);
            chain.items.push((header_id(id), items));
        }
        chain
    }

    /// Slots 21 and 22 are in one batch of most widths, and block 3 is empty.
    fn main() -> Self {
        Self::new(&[
            (1, 0, 10, true),
            (2, 1, 20, true),
            (3, 2, 21, false),
            (4, 3, 45, true),
            (LIB, 4, LIB_SLOT, true),
        ])
    }

    /// Another chain after block 2, with its LIB in the same slot.
    fn fork() -> Self {
        Self::new(&[
            (1, 0, 10, true),
            (2, 1, 20, true),
            (13, 2, 22, true),
            (14, 13, 46, true),
            (15, 14, LIB_SLOT, true),
        ])
    }

    fn items(&self) -> Vec<Item> {
        self.items_after(header_id(0))
    }

    fn items_after(&self, lib: HeaderId) -> Vec<Item> {
        let at = self.items.iter().position(|(id, _)| *id == lib);
        let after = &self.items[at.map_or(0, |at| at + 1)..];
        after.iter().flat_map(|(_, items)| items.clone()).collect()
    }

    fn has(&self, id: HeaderId) -> bool {
        id == header_id(0) || self.items.iter().any(|(own, _)| *own == id)
    }

    /// A node whose ranges leave `omitted` out. Its live block is on the LIB.
    fn node(&self, omitted: &[u8]) -> MockNode {
        let lib = self.blocks.last().expect("a chain has a LIB");
        let (id, slot) = (lib.header.id, lib.header.slot);
        let mut live = api_block(99, 0, LIB_SLOT + 1, Vec::new());
        live.header.parent_block = id;
        MockNode {
            lib: id,
            lib_slot: slot,
            tip: id,
            immutable: self
                .blocks
                .iter()
                .filter(|block| omitted.iter().all(|id| block.header.id != header_id(*id)))
                .cloned()
                .collect(),
            blocks: self.blocks.clone(),
            events: self.events.clone(),
            scripts: scripts(vec![StreamScript {
                events: vec![ProcessedBlockEvent {
                    lib: id,
                    lib_slot: slot,
                    ..live_event(&live)
                }],
                then: StreamEnd::Hang,
            }]),
            ..MockNode::default()
        }
    }
}

/// `other`'s ranges, with the LIB and the blocks by id of `node`.
fn with_ranges_of(node: &MockNode, other: &MockNode) -> MockNode {
    let mut mixed = MockNode {
        immutable: other.immutable.clone(),
        ..node.clone()
    };
    mixed.events.extend(other.events.clone());
    mixed
}

/// A consumer that stores the items of an event and its checkpoint together.
#[derive(Default, Clone)]
struct Store {
    items: Vec<Item>,
    checkpoint: Option<Vec<u8>>,
}

impl Store {
    fn checkpoint(&self) -> Option<SequencerCheckpoint> {
        self.checkpoint
            .as_deref()
            .map(|bytes| SequencerCheckpoint::from_bytes(bytes).expect("own bytes"))
    }

    /// The checkpoint's LIB and its slot.
    fn lib(&self) -> Option<(HeaderId, u64)> {
        self.checkpoint()
            .map(|checkpoint| (checkpoint.lib, checkpoint.lib_slot.into()))
    }

    fn start(&self, node: &MockNode, width: u64) -> ZoneSequencer<MockNode> {
        let config = SequencerConfig {
            reconnect_delay: Duration::from_millis(1),
            // The range is inclusive.
            backfill_batch_slots: width - 1,
            ..SequencerConfig::new(funding_config())
        };
        let key = Ed25519Key::from_bytes(&[0; 32]);
        ZoneSequencer::init_with_config(channel_id(), key, node.clone(), config, self.checkpoint())
    }

    fn commit(&mut self, checkpoint: &SequencerCheckpoint, finalized: Vec<FinalizedTx>) {
        self.checkpoint = Some(checkpoint.to_bytes().expect("a checkpoint encodes"));
        for tx in finalized {
            let slot = tx.l1_slot.into();
            for op in tx.ops {
                self.items.push(match op {
                    FinalizedOp::Deposit(deposit) => Item::Deposit {
                        slot,
                        tx: deposit.tx_hash,
                        op: deposit.op_id,
                        amount: deposit.amount,
                        note: deposit.notes.iter().next().expect("one note").note_id,
                    },
                    FinalizedOp::Inscription(info) => Item::Inscription {
                        slot,
                        tx: info.tx_hash,
                        msg: info.this_msg,
                        parent: info.parent_msg,
                    },
                    other => panic!("not on this channel: {other:?}"),
                });
            }
        }
    }

    /// Runs until the live block is in, or for `patience` without an event.
    /// Returns whether it got there.
    async fn run(&mut self, sequencer: &mut ZoneSequencer<MockNode>, patience: u64) -> bool {
        loop {
            match self.step(sequencer, patience).await {
                Some(true) => return true,
                Some(false) => {}
                None => return false,
            }
        }
    }

    /// The next event but turn changes. Returns whether it was `Ready`, `None`
    /// when there was none.
    async fn step(
        &mut self,
        sequencer: &mut ZoneSequencer<MockNode>,
        patience: u64,
    ) -> Option<bool> {
        let patience = Duration::from_millis(patience);
        loop {
            let event = tokio::time::timeout(patience, sequencer.next_event()).await;
            match event.ok()? {
                Event::Ready => return Some(true),
                Event::BlocksProcessed {
                    checkpoint,
                    finalized,
                    ..
                } => {
                    self.commit(&checkpoint, finalized);
                    return Some(false);
                }
                Event::TurnNotification { .. } => {}
            }
        }
    }
}

/// Every subset of the final blocks.
fn subsets() -> impl Iterator<Item = Vec<u8>> {
    (0u8..32).map(|bits| (1..=LIB).filter(|id| bits & (1 << (id - 1)) != 0).collect())
}

/// Whatever the ranges leave out, however wide the batches are and whichever
/// event the process dies at, stored or not, each op is stored once, in chain
/// order.
#[tokio::test]
async fn each_op_is_stored_once_and_in_order_whatever_crashes() {
    let chain = Chain::main();
    for omitted in subsets() {
        let node = chain.node(&omitted);
        for width in WIDTHS {
            for crash_at in 0..5 {
                let case = format!("without {omitted:?}, width {width}, crash at {crash_at}");
                let mut store = Store::default();
                let mut sequencer = store.start(&node, width);
                for _ in 0..crash_at {
                    store.step(&mut sequencer, 100).await;
                }
                // It dies with an event delivered and not stored.
                store.clone().step(&mut sequencer, 20).await;
                // Then after each event stored.
                let mut starts = 0;
                loop {
                    let mut sequencer = store.start(&node, width);
                    if store.step(&mut sequencer, 200).await != Some(false) {
                        break;
                    }
                    starts += 1;
                    assert!(starts < 100, "{case}: no end");
                }
                assert_eq!(store.items, chain.items(), "{case}");
                assert_eq!(store.lib(), Some((header_id(LIB), LIB_SLOT)), "{case}");
            }
        }
    }
}

/// A node on another chain, or one with ranges of another chain, takes over at
/// each point. What is stored stays a run of one chain, and is completed once
/// the first node is back.
#[tokio::test]
async fn a_swapped_node_mixes_no_two_chains() {
    let (main, fork) = (Chain::main(), Chain::fork());
    let node = main.node(&[]);
    let swapped = [
        ("fork", fork.node(&[])),
        ("ranges of the fork", with_ranges_of(&node, &fork.node(&[]))),
    ];
    for (name, other) in &swapped {
        for width in WIDTHS {
            for at in 0..5 {
                for restart in [false, true] {
                    let case = format!("{name}, width {width}, at {at}, restart {restart}");
                    let mut store = Store::default();
                    let mut sequencer = store.start(&node, width);
                    for _ in 0..at {
                        store.step(&mut sequencer, 100).await;
                    }
                    let before = store.clone();
                    if restart {
                        sequencer = store.start(other, width);
                    } else {
                        sequencer.node = other.clone();
                        sequencer.blocks_stream = None;
                    }
                    let ready = store.run(&mut sequencer, 25).await;

                    let on = |chain: &Chain| {
                        chain.items().starts_with(&store.items)
                            && store.lib().is_none_or(|(lib, _)| chain.has(lib))
                    };
                    assert!(on(&main) || on(&fork), "{case}: {:?}", store.items);
                    let is_past_fork = !before.items.is_empty()
                        && before.lib().is_some_and(|(lib, _)| !fork.has(lib));
                    if *name == "fork" && is_past_fork {
                        assert!(!ready, "{case}");
                        assert_eq!(store.items, before.items, "{case}");
                    }
                    if *name != "fork" {
                        assert!(on(&main), "{case}: {:?}", store.items);
                    }

                    let own = if on(&main) { &main } else { &fork };
                    let mut sequencer = store.start(&own.node(&[]), width);
                    assert!(store.run(&mut sequencer, 200).await, "{case}");
                    assert_eq!(store.items, own.items(), "{case}");
                }
            }
        }
    }
}

/// After `Ready` the LIB moves with live blocks, over a range that leaves some
/// out, or to a block of another chain.
#[tokio::test]
async fn a_live_lib_is_reached_whole_or_not_at_all() {
    let (main, fork) = (Chain::main(), Chain::fork());
    let started = |node: MockNode, to: u8| {
        let live = |id: u8, parent: u8, slot, lib: u8, lib_slot: u64| ProcessedBlockEvent {
            lib: header_id(lib),
            lib_slot: lib_slot.into(),
            ..live_event(&api_block(id, parent, slot, Vec::new()))
        };
        let end = StreamEnd::Hang;
        MockNode {
            lib: header_id(2),
            lib_slot: 20.into(),
            tip: header_id(2),
            scripts: scripts(vec![
                StreamScript {
                    events: vec![live(3, 2, 21, 2, 20), live(99, to, 61, to, LIB_SLOT)],
                    then: end,
                },
                StreamScript {
                    events: Vec::new(),
                    then: end,
                },
            ]),
            ..node
        }
    };
    for omitted in subsets() {
        let mut store = Store::default();
        let node = started(main.node(&omitted), LIB);
        let mut sequencer = store.start(&node, 100);
        while store.step(&mut sequencer, 20).await.is_some() {}
        assert_eq!(store.items, main.items(), "without {omitted:?}");
        assert_eq!(store.lib(), Some((header_id(LIB), LIB_SLOT)));
    }
    // The LIB is of one chain, the range of the other.
    let mut store = Store::default();
    let node = started(with_ranges_of(&main.node(&[]), &fork.node(&[])), LIB);
    let mut sequencer = store.start(&node, 100);
    while store.step(&mut sequencer, 20).await.is_some() {}
    let read = main.items().len() - main.items_after(header_id(2)).len();
    assert_eq!(store.items, main.items()[..read]);
    assert_eq!(store.lib(), Some((header_id(2), 20)));
}

/// Checkpoints as SDKs before this one wrote them, through their bytes. The
/// items under each were stored then, and only the rest follows.
#[tokio::test]
async fn a_stored_checkpoint_of_an_earlier_sdk_goes_on_from_what_it_read() {
    let chain = Chain::main();
    let written = |lib: u8, slot: u64, msg: MsgId| {
        let state = TxState::new(header_id(lib), msg);
        let checkpoint = build_checkpoint(&state, msg, slot.into());
        checkpoint.to_bytes().expect("a checkpoint encodes")
    };
    let read = MsgId::from([9; 32]);
    let cases = [
        // A block back from the LIB, at the LIB's slot: its range left the
        // LIB out.
        ("short of the LIB", written(4, LIB_SLOT, read), 4),
        ("between two blocks", written(3, 30, read), 3),
        ("at the LIB", written(LIB, LIB_SLOT, read), LIB),
        // Nothing of the channel read, the LIB block at its own slot.
        ("read, nothing in it", written(3, 21, MsgId::root()), 3),
        // A cold start that had read empty slots: the LIB is one to be read.
        ("cold, nothing read", written(LIB, 5, MsgId::root()), 0),
    ];
    for (name, bytes, at) in cases {
        for omitted in subsets() {
            for width in WIDTHS {
                let mut store = Store {
                    items: Vec::new(),
                    checkpoint: Some(bytes.clone()),
                };
                let mut sequencer = store.start(&chain.node(&omitted), width);
                let ready = store.run(&mut sequencer, 200).await;
                let case = format!("{name}, without {omitted:?}, width {width}");
                assert!(ready, "{case}");
                assert_eq!(store.items, chain.items_after(header_id(at)), "{case}");
            }
        }
    }
}

/// Without a block, or the event of one of its deposits, nothing that needs it
/// goes out. With it back, all does.
#[tokio::test]
async fn missing_evidence_holds_the_stream_until_it_is_back() {
    let chain = Chain::main();
    for width in WIDTHS {
        for missing in [2, 4, LIB] {
            let mut store = Store::default();
            let mut node = chain.node(&[]);
            node.events.remove(&header_id(missing));
            let mut sequencer = store.start(&node, width);
            let ready = store.run(&mut sequencer, 25).await;
            let case = format!("events of {missing}, width {width}");
            assert!(!ready, "{case}");
            let held = chain.items().len() - chain.items_after(header_id(missing - 1)).len();
            assert!(chain.items()[..held].starts_with(&store.items), "{case}");
            let mut sequencer = store.start(&chain.node(&[]), width);
            assert!(store.run(&mut sequencer, 200).await, "{case}");
            assert_eq!(store.items, chain.items(), "{case}");
        }
        for missing in [2, 3, 4, LIB] {
            // Block 1 was read, so nothing can be taken for genesis.
            let msg = MsgId::from([9; 32]);
            let state = TxState::new(header_id(1), msg);
            let mut store = Store::default();
            store.commit(&build_checkpoint(&state, msg, 10.into()), Vec::new());
            let node = chain.node(&[missing]);
            node.lost.lock().unwrap().insert(header_id(missing));
            let mut sequencer = store.start(&node, width);
            let ready = store.run(&mut sequencer, 25).await;
            let case = format!("block {missing}, width {width}");
            assert!(!ready, "{case}");
            assert_eq!(store.items, [], "{case}");
            assert_eq!(store.lib().map(|(lib, _)| lib), Some(header_id(1)));
            node.lost.lock().unwrap().clear();
            assert!(store.run(&mut sequencer, 200).await, "{case}");
            assert_eq!(store.items, chain.items_after(header_id(1)), "{case}");
        }
    }
}

/// A cold start has no block it knows to end at, only that the node keeps no
/// body of genesis. A lost block with others under it is not genesis.
#[tokio::test]
async fn a_cold_start_takes_no_lost_block_for_genesis() {
    let chain = Chain::main();
    for width in WIDTHS {
        for missing in [2, 3, 4, LIB] {
            let case = format!("block {missing}, width {width}");
            let mut store = Store::default();
            let node = chain.node(&[missing]);
            node.lost.lock().unwrap().insert(header_id(missing));
            let mut sequencer = store.start(&node, width);
            assert!(!store.run(&mut sequencer, 25).await, "{case}");
            assert_eq!((&store.items[..], store.lib()), (&[][..], None), "{case}");
            node.lost.lock().unwrap().clear();
            assert!(store.run(&mut sequencer, 200).await, "{case}");
            assert_eq!(store.items, chain.items(), "{case}");
        }
    }
}
