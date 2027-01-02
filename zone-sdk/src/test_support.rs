//! Configurable [`adapter::Node`] mock and shared builders for unit tests.

use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZero,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use futures::StreamExt as _;
use lb_common_http_client::{
    ApiBlock, ApiHeader, BlockInfo, ChainServiceInfo, CryptarchiaInfo, EraTiming, PhaseTag,
    ProcessedBlockEvent, Slot, State, TimeInfo,
};
use lb_core::{
    era::{ForkDigest, ForkFingerprint},
    header::{ContentId, HeaderId},
    mantle::{
        Op, SignedOps,
        channel::{ChannelData, ChannelState},
        gas::GasCost,
        ledger::verification_mode::StandardMode,
        notes::{NoteNullifier, OutputCommitments},
        ops::{
            channel::{
                ChannelId, MsgId, UnverifiedChannelKeys,
                deposit::{DepositOp, Metadata},
                inscribe::{Inscription, InscriptionOp, MiniBlocks},
                withdraw::ChannelWithdrawOp,
            },
            transfer::TransferOp,
        },
        transactions::{Ops, TxList, states::Unverified},
    },
    proofs::leader_proof::Groth16LeaderProof,
};
use lb_groth16::Fr;
use lb_http_api_common::bodies::{
    mantle::LimitsResponseBody,
    wallet::fund::{WalletFundRequestBody, WalletFundResponseBody},
};
use lb_key_management_system_service::keys::Ed25519Key;
use tokio::sync::{mpsc, watch};

use crate::{
    ZoneMessage,
    adapter::{self, BoxStream},
    sequencer::FundingConfig,
};

/// The fork digest the transactions of the tests carry.
pub const FORK_DIGEST: ForkDigest = ForkDigest::new([0x11; 32]);

/// One scripted `block_stream` connection: serve `events`, then `then`.
#[derive(Clone)]
pub struct StreamScript {
    pub events: Vec<ProcessedBlockEvent>,
    pub then: StreamEnd,
}

/// How a scripted stream behaves after its events.
#[derive(Clone, Copy)]
pub enum StreamEnd {
    /// Stay open without further events.
    Hang,
    /// End the stream — a dropped connection.
    End,
}

/// Wrap stream scripts for [`MockNode::scripts`].
pub fn scripts(scripts: Vec<StreamScript>) -> Arc<Mutex<VecDeque<StreamScript>>> {
    Arc::new(Mutex::new(scripts.into()))
}

/// Configurable mock node. Construct with struct-update syntax over
/// [`MockNode::default`], overriding only what the scenario needs.
#[derive(Clone)]
pub struct MockNode {
    /// Served by `channel_state()`, as the state of a plain channel.
    pub channel_state: Option<ChannelData>,
    /// Optional gate for pausing `channel_state()` calls in cancellation tests.
    pub channel_state_gate: Option<watch::Receiver<bool>>,
    /// Optional notification sent whenever `channel_state()` is called.
    pub channel_state_calls: Option<mpsc::UnboundedSender<()>>,
    /// LIB and tip ids reported by `consensus_info()`.
    pub lib: HeaderId,
    pub tip: HeaderId,
    /// LIB slot (and current slot) reported by `consensus_info()`.
    pub lib_slot: Slot,
    /// Successive `block_stream()` connections consume these; the last
    /// script is reused once the queue would run dry.
    pub scripts: Arc<Mutex<VecDeque<StreamScript>>>,
    /// Served by `block()`, keyed by header id; unknown ids yield `None`.
    pub blocks: Vec<ApiBlock>,
    /// How many `block()` calls fail before `blocks` is served normally.
    pub block_fetch_failures: Arc<AtomicUsize>,
    /// Served by `immutable_blocks()`, filtered by the queried slot range.
    pub immutable: Vec<ApiBlock>,
    /// Optional gate for pausing `immutable_blocks()` calls in cancellation
    /// tests.
    pub immutable_blocks_gate: Option<watch::Receiver<bool>>,
    /// Optional notification sent whenever `immutable_blocks()` is called.
    pub immutable_blocks_calls: Option<mpsc::UnboundedSender<()>>,
    /// Served by `zone_messages_in_blocks()`, filtered by the queried slot
    /// range.
    pub zone_messages: Vec<(ZoneMessage, Slot)>,
    /// When set, `block_stream` errors while `false` and open streams end on
    /// the next `true -> false` transition, driving the reconnect path.
    pub up: Option<watch::Receiver<bool>>,
    /// Receives every `post_transaction` tx.
    pub posted: Option<mpsc::Sender<SignedOps<Unverified, StandardMode>>>,
    /// Receives the priority-fee percentages from funding requests.
    pub funding_priority_fees: Option<mpsc::Sender<u64>>,
    /// Served by `time_info()`: a first era from `genesis_time`, with slots
    /// of `slot_duration` in epochs of `slots_per_epoch` slots, then
    /// `later_eras`, keyed by the epoch each starts at.
    pub slot_duration: core::time::Duration,
    pub slots_per_epoch: NonZero<u64>,
    pub genesis_time: time::UtcDateTime,
    pub later_eras: BTreeMap<u32, EraTiming>,
    /// Successive `limits()` calls consume these answers, `Err` a failed
    /// call; the last is reused once the queue would run dry.
    pub limits: Arc<Mutex<VecDeque<Result<LimitsResponseBody, ()>>>>,
}

/// Limits nothing breaks, of the era of slot 0.
#[must_use]
pub fn unbounded_limits() -> LimitsResponseBody {
    LimitsResponseBody {
        slot: 0,
        max_transactions: u16::MAX,
        max_transactions_size: usize::MAX,
        max_op_data_size: u32::MAX,
    }
}

impl Default for MockNode {
    fn default() -> Self {
        Self {
            channel_state: Some(single_key_channel_data()),
            channel_state_gate: None,
            channel_state_calls: None,
            lib: header_id(0),
            tip: header_id(0),
            lib_slot: Slot::genesis(),
            scripts: scripts(vec![StreamScript {
                events: vec![live_event(&api_block(1, 0, 1, Vec::new()))],
                then: StreamEnd::Hang,
            }]),
            blocks: Vec::new(),
            block_fetch_failures: Arc::new(AtomicUsize::new(0)),
            immutable: Vec::new(),
            immutable_blocks_gate: None,
            immutable_blocks_calls: None,
            zone_messages: Vec::new(),
            up: None,
            posted: None,
            funding_priority_fees: None,
            slot_duration: core::time::Duration::from_secs(1),
            slots_per_epoch: NonZero::new(1_000).unwrap(),
            genesis_time: time::UtcDateTime::UNIX_EPOCH,
            later_eras: BTreeMap::new(),
            limits: Arc::new(Mutex::new(VecDeque::from([Ok(unbounded_limits())]))),
        }
    }
}

impl MockNode {
    /// Default node plus a receiver for its posted transactions.
    pub fn with_posted_channel() -> (Self, mpsc::Receiver<SignedOps<Unverified, StandardMode>>) {
        let (tx, rx) = mpsc::channel(10);
        (
            Self {
                posted: Some(tx),
                ..Self::default()
            },
            rx,
        )
    }

    fn next_script(&self) -> StreamScript {
        let mut queue = self.scripts.lock().expect("mock scripts lock");
        if queue.len() > 1 {
            queue.pop_front().expect("len checked")
        } else {
            queue.front().cloned().unwrap_or(StreamScript {
                events: Vec::new(),
                then: StreamEnd::Hang,
            })
        }
    }
}

#[async_trait]
impl adapter::Node for MockNode {
    async fn consensus_info(&self) -> Result<ChainServiceInfo, lb_common_http_client::Error> {
        Ok(ChainServiceInfo {
            cryptarchia_info: CryptarchiaInfo {
                lib: self.lib,
                lib_slot: self.lib_slot,
                tip: self.tip,
                slot: self.lib_slot,
                height: 0,
                state: State::Online,
            },
            phase: PhaseTag::Following,
        })
    }

    async fn limits(&self) -> Result<LimitsResponseBody, lb_common_http_client::Error> {
        let mut queue = self.limits.lock().expect("mock limits lock");
        let answer = if queue.len() > 1 {
            queue.pop_front().expect("len checked")
        } else {
            match queue.front() {
                None => Ok(unbounded_limits()),
                Some(Ok(limits)) => Ok(LimitsResponseBody {
                    slot: limits.slot,
                    max_transactions: limits.max_transactions,
                    max_transactions_size: limits.max_transactions_size,
                    max_op_data_size: limits.max_op_data_size,
                }),
                Some(Err(())) => Err(()),
            }
        };
        answer.map_err(|()| lb_common_http_client::Error::Client("limits fetch failed".to_owned()))
    }

    async fn time_info(&self) -> Result<TimeInfo, lb_common_http_client::Error> {
        let mut era_timings = self.later_eras.clone();
        era_timings.insert(
            0,
            EraTiming {
                slot_duration: self.slot_duration,
                slots_per_epoch: self.slots_per_epoch,
            },
        );
        Ok(TimeInfo {
            genesis_time: self.genesis_time,
            current_slot: 0,
            current_epoch: 0,
            era_timings,
        })
    }

    async fn channel_state(
        &self,
        _channel_id: ChannelId,
    ) -> Result<Option<ChannelState>, lb_common_http_client::Error> {
        if let Some(calls) = &self.channel_state_calls {
            let _ = calls.send(());
        }

        if let Some(gate) = &self.channel_state_gate {
            let mut gate = gate.clone();
            while !*gate.borrow_and_update() {
                gate.changed().await.map_err(|_| {
                    lb_common_http_client::Error::Client(
                        "channel-state test gate closed".to_owned(),
                    )
                })?;
            }
        }

        Ok(self.channel_state.clone().map(ChannelState::Channel))
    }

    async fn block_stream(
        &self,
    ) -> Result<BoxStream<ProcessedBlockEvent>, lb_common_http_client::Error> {
        if let Some(up_rx) = &self.up
            && !*up_rx.borrow()
        {
            return Err(lb_common_http_client::Error::Client("node down".to_owned()));
        }
        let script = self.next_script();
        let events = futures::stream::iter(script.events);
        if let Some(up_rx) = &self.up {
            // Stay open until the node goes down, then end so the sequencer
            // re-enters `ensure_connected` (where `block_stream` errors).
            let up_rx = up_rx.clone();
            let until_down = futures::stream::once(async move {
                let mut up_rx = up_rx;
                while *up_rx.borrow_and_update() {
                    if up_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .filter_map(async |()| None::<ProcessedBlockEvent>);
            return Ok(Box::pin(events.chain(until_down)));
        }
        Ok(match script.then {
            StreamEnd::Hang => Box::pin(events.chain(futures::stream::pending())),
            StreamEnd::End => Box::pin(events),
        })
    }

    async fn lib_stream(&self) -> Result<BoxStream<BlockInfo>, lb_common_http_client::Error> {
        Ok(Box::pin(futures::stream::pending()))
    }

    async fn block(&self, id: HeaderId) -> Result<Option<ApiBlock>, lb_common_http_client::Error> {
        if self
            .block_fetch_failures
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return Err(lb_common_http_client::Error::Client(
                "block fetch failed".to_owned(),
            ));
        }
        Ok(self.blocks.iter().find(|b| b.header.id == id).cloned())
    }

    async fn immutable_blocks(
        &self,
        slot_from: Slot,
        slot_to: Slot,
    ) -> Result<Vec<ApiBlock>, lb_common_http_client::Error> {
        if let Some(calls) = &self.immutable_blocks_calls {
            let _ = calls.send(());
        }

        if let Some(gate) = &self.immutable_blocks_gate {
            let mut gate = gate.clone();
            while !*gate.borrow_and_update() {
                gate.changed().await.map_err(|_| {
                    lb_common_http_client::Error::Client(
                        "immutable-blocks test gate closed".to_owned(),
                    )
                })?;
            }
        }

        Ok(self
            .immutable
            .iter()
            .filter(|b| b.header.slot >= slot_from && b.header.slot <= slot_to)
            .cloned()
            .collect())
    }

    async fn zone_messages_in_block(
        &self,
        _id: HeaderId,
        _channel_id: ChannelId,
    ) -> Result<BoxStream<ZoneMessage>, lb_common_http_client::Error> {
        Ok(Box::pin(futures::stream::empty()))
    }

    async fn zone_messages_in_blocks(
        &self,
        slot_from: Slot,
        slot_to: Slot,
        _channel_id: ChannelId,
    ) -> Result<BoxStream<(ZoneMessage, Slot)>, lb_common_http_client::Error> {
        let messages: Vec<_> = self
            .zone_messages
            .iter()
            .filter(|(_, slot)| *slot >= slot_from && *slot <= slot_to)
            .cloned()
            .collect();
        Ok(Box::pin(futures::stream::iter(messages)))
    }

    async fn post_transaction(
        &self,
        tx: SignedOps<Unverified, StandardMode>,
    ) -> Result<(), lb_common_http_client::Error> {
        if let Some(posted) = &self.posted {
            posted.send(tx).await.expect("posted receiver alive");
        }
        Ok(())
    }

    async fn fund_tx(
        &self,
        request: WalletFundRequestBody,
    ) -> Result<WalletFundResponseBody, lb_common_http_client::Error> {
        if let Some(priority_fees) = &self.funding_priority_fees {
            priority_fees
                .send(request.priority_fee_percent)
                .await
                .expect("funding percentage receiver alive");
        }
        // Fee-less passthrough: build the request's ops unchanged, as the
        // node would at zero gas price.
        Ok(WalletFundResponseBody {
            tip: header_id(0),
            funded_tx: request.tx_builder.build(FORK_DIGEST).map_err(|e| {
                lb_common_http_client::Error::Server(format!("mock funding failed: {e:?}"))
            })?,
            transfer_proof: None,
        })
    }
}

/// Funding config backed by a fixture key; [`MockNode::fund_tx`] ignores it
/// and returns the ops unchanged.
#[must_use]
pub fn funding_config() -> FundingConfig {
    FundingConfig {
        funding_pk: Fr::from(1u64).into(),
        max_tx_fee: GasCost::new(u64::MAX),
        priority_fee_percent: FundingConfig::DEFAULT_PRIORITY_FEE_PERCENT,
    }
}

/// Channel data with a single accredited key (the zero Ed25519 key) and a
/// configuration threshold of 1.
pub fn single_key_channel_data() -> ChannelData {
    ChannelData {
        accredited_keys: UnverifiedChannelKeys::from(
            Ed25519Key::from_bytes(&[0; 32])
                .public_key()
                .into_unverified(),
        )
        .into(),
        configuration_threshold: 1,
        tip_message: MsgId::root(),
        config_tip_hash: MsgId::root(),
        tip_slot: Slot::default(),
        tip_sequencer: 0,
        tip_sequencer_starting_slot: Slot::default(),
        posting_timeframe: 0u32.into(),
        posting_timeout: 0u32.into(),
    }
}

pub fn header_id(n: u8) -> HeaderId {
    let mut bytes = [0u8; 32];
    bytes[0] = n;
    HeaderId::from(bytes)
}

pub fn api_block(
    id: u8,
    parent: u8,
    slot: u64,
    transactions: Vec<SignedOps<Unverified, StandardMode>>,
) -> ApiBlock {
    ApiBlock {
        header: ApiHeader {
            id: header_id(id),
            parent_block: header_id(parent),
            slot: slot.into(),
            schedule_fingerprint: ForkFingerprint::GENESIS,
            body_root: ContentId::from([0; 32]),
            proof_of_leadership: Groth16LeaderProof::genesis(),
        },
        uncle_headers: Vec::new(),
        transactions,
    }
}

/// A live stream event delivering `block` with the tip at that same block
/// and LIB pinned at genesis.
pub fn live_event(block: &ApiBlock) -> ProcessedBlockEvent {
    ProcessedBlockEvent {
        block: block.clone(),
        tip: block.header.id,
        tip_slot: block.header.slot,
        lib: header_id(0),
        lib_slot: Slot::genesis(),
    }
}

/// Build a `SignedOps` carrying the given ops, with sample proofs.
/// Suitable for tests that only care about op extraction, not verification.
pub fn unverified_tx_with_ops(ops: Vec<Op>) -> SignedOps<Unverified, StandardMode> {
    let ops = TxList::try_from(ops)
        .map(|ops| Ops::new(FORK_DIGEST, ops))
        .expect("ops fit");
    SignedOps::from_ops_with_sample_proofs(ops)
}

/// An inscription op signed by the zero Ed25519 key.
pub fn inscribe_op(channel_id: ChannelId, parent: MsgId, payload: &[u8]) -> InscriptionOp {
    InscriptionOp {
        channel_id,
        inscription: Inscription::new_unchecked(payload.to_vec()),
        parent,
        signer: Ed25519Key::from_bytes(&[0u8; 32])
            .public_key()
            .into_unverified(),
        mini_blocks: MiniBlocks::default(),
    }
}

/// A deposit to `channel_id` spending the note `seed` nullifies, with no
/// outputs.
pub fn deposit_op(channel_id: ChannelId, seed: u64, metadata: Metadata) -> DepositOp {
    DepositOp {
        channel_id,
        inputs: [NoteNullifier(Fr::from(seed))].into(),
        outputs: OutputCommitments::default(),
        commitment_merkle_root: Fr::from(0u64),
        excess_value: 0,
        metadata,
    }
}

/// A withdraw from `channel_id` spending the note `seed` nullifies, with no
/// outputs.
pub fn withdraw_op(channel_id: ChannelId, seed: u64) -> ChannelWithdrawOp {
    ChannelWithdrawOp {
        channel_id,
        inputs: [NoteNullifier(Fr::from(seed))].into(),
        outputs: OutputCommitments::default(),
        commitment_merkle_root: Fr::from(0u64),
    }
}

/// A fee transfer spending the note `seed` nullifies, as the node appends
/// when it funds a tx.
pub fn fee_transfer(seed: u64) -> TransferOp {
    TransferOp::new(
        [NoteNullifier(Fr::from(seed))].into(),
        OutputCommitments::default(),
        Fr::from(0u64),
        0,
    )
}
