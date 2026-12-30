//! A checkpoint covers only blocks whose events were given out.
//!
//! The consumer here does what the documentation says: it stores the
//! checkpoint of an event with the event and that of a publish with the
//! publish, and publishes on [`Event::Ready`].

use std::time::Duration;

use lb_common_http_client::ApiBlock;
use lb_core::{
    crypto::Hash,
    events::Events,
    mantle::{ledger::NoteId, ops::OpId as _},
};
use lb_groth16::Fr;

use super::*;
use crate::test_support::deposit_event;

/// Slots of a backfill batch, less one. With 3 most batches are empty.
const WIDTHS: [u64; 2] = [3, 100];

/// One finalized op as a consumer would key it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Deposit {
        slot: u64,
        tx: TxHash,
        op: Hash,
        amount: u64,
    },
    Inscription {
        slot: u64,
        tx: TxHash,
        msg: MsgId,
        parent: MsgId,
    },
}

fn channel_id() -> ChannelId {
    ChannelId::from([7; 32])
}

/// Blocks 1 to 6, each on the one before. Those with ops have two txs with a
/// deposit each, and 1 to 3 have an inscription in the second.
#[derive(Clone)]
struct Chain {
    blocks: Vec<ApiBlock>,
    events: HashMap<HeaderId, Events>,
    items: Vec<Item>,
}

impl Chain {
    fn new() -> Self {
        let mut chain = Self {
            blocks: Vec::new(),
            events: HashMap::new(),
            items: Vec::new(),
        };
        let mut last_msg = MsgId::root();
        for (id, slot, has_ops) in [
            (1, 10, true),
            (2, 20, true),
            (3, 30, true),
            (4, 31, false),
            (5, 50, true),
            (6, 51, false),
        ] {
            let mut txs = Vec::new();
            let mut events = Events::new();
            for index in 0..if has_ops { 2u64 } else { 0 } {
                let amount = u64::from(id) * 10 + index;
                let deposit = DepositOp {
                    channel_id: channel_id(),
                    inputs: BoundedInputs::from(NoteId::from(Fr::from(amount))).into(),
                    metadata: Metadata::new_unchecked(vec![id]),
                };
                let inscription =
                    (index == 1 && id <= 3).then(|| inscribe_op(channel_id(), last_msg, &[id]));
                let mut ops = vec![Op::ChannelDeposit(deposit.clone())];
                ops.extend(inscription.clone().map(Op::ChannelInscribe));
                let tx = unverified_tx_with_ops(ops);
                chain.items.push(Item::Deposit {
                    slot,
                    tx: tx.hash(),
                    op: deposit.op_id(),
                    amount,
                });
                events.extend(deposit_event(&tx, &deposit, amount, Vec::new()));
                if let Some(inscription) = inscription {
                    chain.items.push(Item::Inscription {
                        slot,
                        tx: tx.hash(),
                        msg: inscription.id(),
                        parent: last_msg,
                    });
                    last_msg = inscription.id();
                }
                txs.push(tx);
            }
            chain.blocks.push(api_block(id, id - 1, slot, txs));
            chain.events.insert(header_id(id), events);
        }
        chain
    }

    fn block(&self, id: u8) -> &ApiBlock {
        &self.blocks[usize::from(id) - 1]
    }

    /// Block `id` arriving live, with the LIB at `lib`.
    fn live(&self, id: u8, lib: u8) -> ProcessedBlockEvent {
        ProcessedBlockEvent {
            lib: header_id(lib),
            lib_slot: self.block(lib).header.slot,
            ..live_event(self.block(id))
        }
    }

    /// A node with its LIB at `lib`, then `streams` of `(block, LIB)`, one per
    /// connection. The last stays open, and is served again after a restart.
    fn node(&self, lib: u8, streams: &[&[(u8, u8)]]) -> MockNode {
        let streams = streams.iter().enumerate().map(|(index, events)| {
            let events = events.iter().map(|(id, lib)| self.live(*id, *lib));
            StreamScript {
                events: events.collect(),
                then: if index + 1 == streams.len() {
                    StreamEnd::Hang
                } else {
                    StreamEnd::End
                },
            }
        });
        MockNode {
            lib: header_id(lib),
            lib_slot: self.block(lib).header.slot,
            tip: header_id(lib),
            immutable: self.blocks.clone(),
            blocks: self.blocks.clone(),
            events: self.events.clone(),
            scripts: scripts(streams.collect()),
            ..MockNode::default()
        }
    }

    /// The LIB is at block 1 when the backfill ends. The block that makes the
    /// sequencer ready moves it over 2 and 3, and the next one over 4 and 5.
    fn growing(&self) -> MockNode {
        self.node(1, &[&[(4, 3), (6, 5)]])
    }

    /// Another node, that is through with all of it.
    fn grown(&self) -> MockNode {
        self.node(5, &[&[(6, 5)]])
    }
}

fn items(finalized: &[FinalizedTx]) -> Vec<Item> {
    let ops = finalized
        .iter()
        .flat_map(|tx| tx.ops.iter().map(|op| (tx.l1_slot.into(), op)));
    ops.map(|(slot, op)| match op {
        FinalizedOp::Deposit(deposit) => Item::Deposit {
            slot,
            tx: deposit.tx_hash,
            op: deposit.op_id,
            amount: deposit.amount,
        },
        FinalizedOp::Inscription(info) => Item::Inscription {
            slot,
            tx: info.tx_hash,
            msg: info.this_msg,
            parent: info.parent_msg,
        },
        other => panic!("not on this channel: {other:?}"),
    })
    .collect()
}

/// When the consumer dies.
#[derive(Debug, Clone, Copy)]
struct Death {
    /// At which of its writes, an event's or a publish's.
    write: usize,
    /// Just after that write, or else just before.
    written: bool,
}

/// What the consumer has on disk.
#[derive(Default, Clone)]
struct Store {
    items: Vec<Item>,
    /// Every op it was ever given, whether or not it lived to store it.
    given: Vec<Item>,
    orphaned: Vec<TxHash>,
    published: Vec<TxHash>,
    checkpoint: Option<Vec<u8>>,
}

impl Store {
    fn checkpoint(&self) -> Option<SequencerCheckpoint> {
        let bytes = self.checkpoint.as_deref()?;
        Some(SequencerCheckpoint::from_bytes(bytes).expect("own bytes"))
    }

    fn pending(&self) -> Vec<TxHash> {
        let checkpoint = self.checkpoint().expect("one is stored");
        checkpoint
            .pending_txs
            .iter()
            .map(|(hash, _)| *hash)
            .collect()
    }

    fn start(&self, node: &MockNode, width: u64) -> ZoneSequencer<MockNode> {
        let config = SequencerConfig {
            reconnect_delay: Duration::from_millis(1),
            backfill_batch_slots: width,
            ..SequencerConfig::new(funding_config())
        };
        let key = Ed25519Key::from_bytes(&[0; 32]);
        ZoneSequencer::init_with_config(channel_id(), key, node.clone(), config, self.checkpoint())
    }

    fn write(&mut self, checkpoint: &SequencerCheckpoint) {
        self.checkpoint = Some(checkpoint.to_bytes().expect("a checkpoint encodes"));
    }

    fn write_event(&mut self, event: &Event) {
        let Event::BlocksProcessed {
            checkpoint,
            channel_update,
            finalized,
            ..
        } = event
        else {
            return;
        };
        self.write(checkpoint);
        let orphaned = channel_update.orphaned().iter();
        self.orphaned.extend(orphaned.map(ChannelUpdateTx::tx_hash));
        self.items.extend(items(finalized));
    }

    /// Makes one write, unless the consumer dies before it. Returns whether
    /// it lives on.
    fn commit(
        &mut self,
        writes: &mut usize,
        death: Option<Death>,
        write: impl FnOnce(&mut Self),
    ) -> bool {
        let dies = death.filter(|death| death.write == *writes);
        *writes += 1;
        if dies.is_none_or(|death| death.written) {
            write(self);
        }
        dies.is_none()
    }

    /// Runs until it dies or the node has nothing more. On its nth `Ready` it
    /// publishes as often as the nth of `publishes` says. Returns whether it
    /// lived.
    async fn run(
        &mut self,
        sequencer: &mut ZoneSequencer<MockNode>,
        publishes: &[u8],
        death: Option<Death>,
    ) -> bool {
        let mut writes = 0;
        let mut publishes = publishes.iter();
        while let Some(event) = next(sequencer).await {
            match event {
                Event::BlocksProcessed { ref finalized, .. } => {
                    self.given.extend(items(finalized));
                    if !self.commit(&mut writes, death, |store| store.write_event(&event)) {
                        return false;
                    }
                }
                Event::Ready => {
                    for index in 0..publishes.next().copied().unwrap_or(0) {
                        let (tx, checkpoint) = publish(sequencer, index).await;
                        if !self.commit(&mut writes, death, |store| {
                            store.published.push(tx);
                            store.write(&checkpoint);
                        }) {
                            return false;
                        }
                    }
                }
                Event::TurnNotification { .. } => {}
            }
        }
        true
    }
}

/// The next event, until the node's last block is in and all of its events are.
async fn next(sequencer: &mut ZoneSequencer<MockNode>) -> Option<Event> {
    let last = {
        let scripts = sequencer.node.scripts.lock().expect("mock scripts lock");
        scripts.back()?.events.last()?.tip
    };
    if sequencer.current_tip == Some(last) && sequencer.buffered_events.is_empty() {
        return None;
    }
    let event = tokio::time::timeout(Duration::from_secs(5), sequencer.next_event()).await;
    Some(event.expect("the node has more"))
}

async fn publish(
    sequencer: &mut ZoneSequencer<MockNode>,
    data: u8,
) -> (TxHash, SequencerCheckpoint) {
    let data = Inscription::new_unchecked(vec![0xaa, data]);
    let (result, checkpoint) = sequencer
        .handle()
        .publish(data)
        .await
        .expect("`Ready` says that it may publish");
    (result.tx_hash(), checkpoint)
}

/// Wherever it dies, twice in a row and with a write made or not, each op is
/// stored once and in chain order, and each stored publish is still pending.
/// The node it starts on again is another one, further on.
#[tokio::test]
async fn each_op_is_stored_once_with_a_publish_on_ready() {
    let chain = Chain::new();
    let deaths = |writes: usize| {
        (0..writes).flat_map(|write| [false, true].map(|written| Death { write, written }))
    };
    for width in WIDTHS {
        for first in deaths(12) {
            for second in deaths(4) {
                let case = format!("width {width}, {first:?}, then {second:?}");
                let mut store = Store::default();
                let mut sequencer = store.start(&chain.growing(), width);
                store.run(&mut sequencer, &[2], Some(first)).await;
                let mut sequencer = store.start(&chain.grown(), width);
                store.run(&mut sequencer, &[2], Some(second)).await;
                let mut sequencer = store.start(&chain.grown(), width);
                assert!(store.run(&mut sequencer, &[], None).await, "{case}");

                assert_eq!(store.items, chain.items, "{case}");
                let mut given: Vec<Item> = Vec::new();
                for item in &store.given {
                    if !given.contains(item) {
                        given.push(item.clone());
                    }
                }
                assert_eq!(given, chain.items, "{case}: once repeats are dropped");
                assert_eq!(store.orphaned, [], "{case}");
                let pending = store.pending();
                assert!(
                    store.published.iter().all(|tx| pending.contains(tx)),
                    "{case}: published {:?}, pending {pending:?}",
                    store.published
                );
                let checkpoint = store.checkpoint().expect("one is stored");
                assert_eq!(checkpoint.lib, header_id(5), "{case}");
            }
        }
    }
}

/// The same for the `Ready` after a reconnect. Its block brings what became
/// final while there was no connection.
#[tokio::test]
async fn each_op_is_stored_once_with_a_publish_after_a_reconnect() {
    let chain = Chain::new();
    for write in 0..8 {
        for written in [false, true] {
            let death = Death { write, written };
            let mut store = Store::default();
            let node = chain.node(1, &[&[(2, 1)], &[(6, 5)]]);
            let mut sequencer = store.start(&node, 100);
            store.run(&mut sequencer, &[0, 2], Some(death)).await;
            let mut sequencer = store.start(&chain.grown(), 100);
            assert!(store.run(&mut sequencer, &[], None).await, "{death:?}");
            assert_eq!(store.items, chain.items, "{death:?}");
            let pending = store.pending();
            assert!(
                store.published.iter().all(|tx| pending.contains(tx)),
                "{death:?}"
            );
        }
    }
}

/// Another node takes over a running sequencer, with blocks it hasn't seen.
#[tokio::test]
async fn a_publish_on_ready_outlives_a_new_node() {
    let chain = Chain::new();
    let mut store = Store::default();
    let mut sequencer = store.start(&chain.node(1, &[&[(4, 3)]]), 100);
    store.run(&mut sequencer, &[1], None).await;
    sequencer.node = chain.grown();
    sequencer.handle_stream_disconnect();
    store.run(&mut sequencer, &[1], None).await;
    assert_eq!(store.published.len(), 2);
    assert_eq!(store.items, chain.items);
    for tx in &store.published {
        assert!(store.pending().contains(tx));
    }
}

/// The block that makes it ready has no ops and moves no LIB. The checkpoint
/// of the publish is still the last one stored.
#[tokio::test]
async fn a_publish_on_ready_outlives_an_empty_block() {
    let chain = Chain::new();
    for width in WIDTHS {
        let mut store = Store::default();
        let mut sequencer = store.start(&chain.node(3, &[&[(4, 3)]]), width);
        store.run(&mut sequencer, &[3], None).await;
        assert_eq!(store.published.len(), 3);
        for tx in &store.published {
            assert!(store.pending().contains(tx), "width {width}");
        }
        let mut sequencer = store.start(&chain.grown(), width);
        store.run(&mut sequencer, &[], None).await;
        assert_eq!(store.items, chain.items, "width {width}");
        for tx in &store.published {
            assert!(store.pending().contains(tx), "width {width}");
        }
    }
}

/// A block can orphan a pending tx, and the SDK then forgets it. A publish
/// made before that is reported would leave it out of the checkpoint for good.
#[tokio::test]
async fn an_orphan_is_reported_before_a_publish_leaves_it_out() {
    let chain = Chain::new();
    // Block 2 has an inscription on the same parent as this one.
    let Some(Item::Inscription { msg, .. }) = chain.items.get(2) else {
        panic!("block 1 ends with an inscription");
    };
    let own = inscribe_op(channel_id(), *msg, b"own");
    let own_tx = unverified_tx_with_ops(vec![Op::ChannelInscribe(own.clone())]);
    let mut state = TxState::new(header_id(1), *msg);
    track_pending_tx(&mut state, own_tx.clone(), channel_id()).expect("its place is free");
    let mut store = Store::default();
    store.write(&build_checkpoint(&state, own.id(), 10.into()));

    let mut sequencer = store.start(&chain.node(1, &[&[(2, 1)]]), 100);
    let death = Death {
        write: 0,
        written: true,
    };
    // Its first write is the event's, or the publish's if that comes first.
    store.run(&mut sequencer, &[1], Some(death)).await;
    let mut sequencer = store.start(&chain.node(1, &[&[(2, 1)]]), 100);
    store.run(&mut sequencer, &[], None).await;
    assert_eq!(store.orphaned, [own_tx.hash()]);
}

/// Neither the checkpoint of a publish nor the one to read or subscribe to is
/// ever ahead of the events given out, with publishes from the drive loop and
/// from other tasks at once.
#[tokio::test]
async fn no_checkpoint_is_ahead_of_the_events_with_concurrent_publishes() {
    const TASKS: u8 = 4;
    const EACH: u8 = 5;

    let chain = Chain::new();
    let store = Store::default();
    let mut sequencer = store.start(&chain.growing(), 100);
    // The LIB slot of the last event given out.
    let (given_tx, given_rx) = watch::channel(None::<Slot>);
    let tasks: Vec<_> = (0..TASKS)
        .map(|task| {
            let client = sequencer.client();
            let given = given_rx.clone();
            tokio::spawn(async move {
                let mut ready = client.subscribe_ready();
                ready.wait_for(|ready| *ready).await.expect("it is driven");
                let mut accepted = Vec::new();
                for index in 0..EACH {
                    let data = Inscription::new_unchecked(vec![task, index]);
                    let (result, checkpoint) = client.publish(data).await.expect("ready");
                    assert!(Some(checkpoint.lib_slot) <= *given.borrow());
                    accepted.push(result.tx_hash());
                }
                accepted
            })
        })
        .collect();

    let mut accepted = Vec::new();
    let tasks = futures::future::join_all(tasks);
    tokio::pin!(tasks);
    loop {
        let event = tokio::select! {
            from_tasks = &mut tasks => {
                for from_task in from_tasks {
                    accepted.extend(from_task.expect("its publishes are accepted"));
                }
                break;
            }
            event = sequencer.next_event() => event,
        };
        if let Event::BlocksProcessed { checkpoint, .. } = &event {
            given_tx.send_replace(Some(checkpoint.lib_slot));
        }
        let given = *given_rx.borrow();
        let readable = sequencer.checkpoint().map(|checkpoint| checkpoint.lib_slot);
        assert!(readable <= given, "{readable:?} is ahead, at {event:?}");
        if matches!(event, Event::Ready) {
            for index in 0..EACH {
                let (tx, checkpoint) = publish(&mut sequencer, index).await;
                assert!(Some(checkpoint.lib_slot) <= given);
                accepted.push(tx);
            }
        }
    }
    while next(&mut sequencer).await.is_some() {}
    assert_eq!(accepted.len(), usize::from((TASKS + 1) * EACH));
    let checkpoint = sequencer.checkpoint().expect("there is one");
    let pending: Vec<_> = checkpoint.pending_txs.iter().map(|(tx, _)| *tx).collect();
    assert!(accepted.iter().all(|tx| pending.contains(tx)));
}
