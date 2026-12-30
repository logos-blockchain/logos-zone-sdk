#![allow(
    clippy::multiple_inherent_impl,
    reason = "`ZoneSequencer` impl is split across actor.rs / backfill.rs / zone_sequencer.rs by concern for navigability."
)]

use std::num::NonZero;

use lb_common_http_client::{ChainServiceInfo, EraTiming as ReportedEraTiming, Slot, TimeInfo};
use lb_core::mantle::ops::channel::MsgId;
use lb_time::{
    Era,
    era::{EraEntriesAfterGenesis, EraTiming, EraTimingSchedule},
};
use tracing::{debug, error, info, warn};

use super::{
    TARGET,
    anchor::{Anchor, Batches},
    block_fetch::{
        FetchedBatch, ReportedBlock, fetch_and_process_blocks, fetch_finalized_block,
        landed_msg_ids,
    },
    slot_clock::SlotClock,
    state::{TxLimits, TxState},
    types::{ChannelUpdate, Error, Event, FinalizedOp},
    zone_sequencer::{StateLib, ZoneSequencer},
};
use crate::adapter;

/// The limits of one era, as the node reports them.
#[derive(Debug, Clone, Copy)]
pub(super) struct EraLimits {
    pub era: Era,
    pub limits: TxLimits,
}

/// Failures in a row before the walk to the LIB starts over from the one the
/// node has then.
const ANCHOR_ATTEMPTS: u32 = 3;

impl<Node> ZoneSequencer<Node>
where
    Node: adapter::Node + Clone + Send + Sync + 'static,
{
    /// Process one batch of incremental backfill if active.
    ///
    /// Returns `Some(event)` while backfill is active (caller should return
    /// the inner value), or `None` when backfill is complete/inactive.
    pub(super) async fn process_incremental_backfill(&mut self) -> Option<Option<Event>> {
        let (Some(from), Some(to)) = (self.backfill_from, self.backfill_to) else {
            return None;
        };

        let from_u64: u64 = from.into();
        let to_u64: u64 = to.into();

        if self.backfill_anchor.is_some() {
            self.walk_anchor().await;
            return Some(None);
        }

        if from_u64 > to_u64 && self.backfill_batch_ends.is_empty() {
            // Backfill exhausted — a previous batch reached the LIB.
            self.backfill_from = None;
            self.backfill_to = None;
            return None;
        }

        let batch_end = (from_u64 + self.config.backfill_batch_slots).min(to_u64);
        let batch = match self.read_batch(from_u64, batch_end).await {
            Ok(b) => b,
            Err(e) => {
                error!(
                    target: TARGET,
                    from = from_u64,
                    to = batch_end,
                    "Backfill batch failed; will retry same range after delay: {e}"
                );
                self.wait_reconnect_delay().await;
                // Leave `backfill_from` untouched so the next tick retries
                // the same range. Active but no event this turn.
                return Some(None);
            }
        };

        self.backfill_from = Some(Slot::from(batch_end + 1));

        // Advance the channel-tip marker using the last inscription in the
        // batch. Deposits / withdraws don't have a `this_msg` lineage.
        if let Some(last_inscription) = batch
            .items
            .iter()
            .rev()
            .flat_map(|t| t.ops.iter().rev())
            .find_map(|op| match op {
                FinalizedOp::Inscription(i) => Some(i),
                FinalizedOp::Deposit(_)
                | FinalizedOp::Withdraw(_)
                | FinalizedOp::Config(_)
                | FinalizedOp::ChannelTransfer(_) => None,
            })
        {
            self.last_msg_id = last_inscription.this_msg;
            if let Some(s) = self.state.as_mut() {
                s.set_finalized_msg(last_inscription.this_msg, Some(last_inscription.parent_msg));
            }
        }

        // Advance the config-lineage marker using the last config in the batch,
        // mirroring the inscription marker above so `config_tip_at` keeps a
        // valid parent once these blocks prune below LIB.
        if let Some(last_config) = batch
            .items
            .iter()
            .rev()
            .flat_map(|t| t.ops.iter().rev())
            .find_map(|op| match op {
                FinalizedOp::Config(c) => Some(c),
                FinalizedOp::Inscription(_)
                | FinalizedOp::Deposit(_)
                | FinalizedOp::Withdraw(_)
                | FinalizedOp::ChannelTransfer(_) => None,
            })
            && let Some(s) = self.state.as_mut()
        {
            s.set_finalized_config(last_config.this_msg);
        }

        // Clean up our pending set for txs that finalized in this batch, by
        // tx hash and by message id. Mirrors the cleanup in
        // `handle_block_event`. Without this, restored pending txs whose
        // blocks were already finalized during downtime would leak in
        // `state.pending` and risk being mis-classified as orphaned by
        // `shed_off_branch_pending` once a live block arrives; one re-funded
        // under another hash would be re-funded every window.
        if let Some(s) = self.state.as_mut() {
            for tx_hash in &batch.our_tx_hashes {
                s.remove_pending(tx_hash);
            }
            s.take_landed(&landed_msg_ids(&batch.items));
        }

        self.lib_slot = Slot::from(batch_end);
        if self.state_lib != StateLib::Processed {
            // The state's LIB isn't one read yet, and a checkpoint would tell
            // that it is.
            return Some(None);
        }

        let Some(checkpoint) = self.publish_checkpoint() else {
            return Some(None);
        };

        self.buffered_events.push_back(Event::BlocksProcessed {
            checkpoint,
            // Backfill is finalized history: nothing sits above LIB, and
            // deposits surface via `finalized`.
            channel_update: ChannelUpdate::Extension {
                adopted: Vec::new(),
            },
            deposits: Vec::new(),
            finalized: batch.items,
        });
        Some(self.buffered_events.pop_front())
    }

    /// Reads and applies the blocks of one batch. It ends with a block shown to
    /// be under the LIB, and one with no such block is empty.
    async fn read_batch(&mut self, from: u64, to: u64) -> Result<FetchedBatch, Error> {
        let Some(last) = self
            .backfill_batch_ends
            .last()
            .copied()
            .filter(|end| u64::from(end.slot) <= to)
        else {
            return Ok(FetchedBatch::default());
        };
        let state = self.state.as_mut().expect("backfill has a state");
        let known = (self.state_lib == StateLib::Processed).then(|| state.lib());
        let batch =
            fetch_and_process_blocks(state, known, from, to, last, self.channel_id, &self.node)
                .await?;
        self.backfill_batch_ends.pop();
        self.state_lib = StateLib::Processed;
        Ok(batch)
    }

    /// Walks one batch down from the LIB. After a few failures in a row the
    /// backfill is set up again: the node may be another one by now.
    async fn walk_anchor(&mut self) {
        let Some(anchor) = self.backfill_anchor.as_mut() else {
            return;
        };
        match anchor.walk_batch(&self.node).await {
            Ok(false) => self.backfill_anchor_failures = 0,
            Ok(true) => {
                self.backfill_anchor_failures = 0;
                if anchor.is_at_genesis() {
                    self.state_lib = StateLib::Processed;
                }
                self.backfill_batch_ends = anchor.take_batch_ends();
                self.backfill_anchor = None;
                self.backfill_from_genesis = false;
            }
            Err(e) => {
                error!(target: TARGET, "The backfill can't be linked to the LIB yet: {e}");
                self.backfill_anchor_failures += 1;
                if self.backfill_anchor_failures >= ANCHOR_ATTEMPTS {
                    self.backfill_anchor_failures = 0;
                    self.backfill_anchor = None;
                    self.backfill_from = None;
                    self.backfill_to = None;
                    self.blocks_stream = None;
                }
                self.wait_reconnect_delay().await;
            }
        }
    }

    /// Ensure the blocks stream is connected. Returns `false` if not yet
    /// ready (caller should return `None`).
    pub(super) async fn ensure_connected(&mut self) -> bool {
        if self.blocks_stream.is_some() {
            return true;
        }
        debug!(target: TARGET, "ensure_connected: connecting...");

        if !self.init_state_if_needed().await {
            return false;
        }
        if !self.open_block_stream().await {
            return false;
        }
        if !self.setup_backfill_range().await {
            return false;
        }
        true
    }

    /// Initialize startup-derived sequencer state from consensus info.
    /// Preserves restored `TxState` when resuming from checkpoint, but ensures
    /// the slot clock and initial channel view are available before the
    /// sequencer is considered connected.
    ///
    /// `current_tip` stays None so the first live block event emits everything
    /// from LIB up to the new tip as `adopted`. On reconnect, once both `state`
    /// and `slot_clock` are initialized, only the era schedule is taken again
    /// (see [`Self::refresh_era_schedule`]).
    #[expect(
        clippy::cognitive_complexity,
        reason = "TODO: address this in a dedicated refactor"
    )]
    async fn init_state_if_needed(&mut self) -> bool {
        if self.state.is_some() && self.slot_clock.is_some() {
            return self.refresh_era_schedule().await;
        }
        let timing_info = match self.node.time_info().await {
            Ok(info) => info,
            Err(err) => {
                warn!(target: TARGET, "Failed to fetch time info: {err}");
                self.wait_reconnect_delay().await;
                return false;
            }
        };
        let eras = match era_schedule(&timing_info) {
            Ok(eras) => eras,
            Err(err) => {
                warn!(target: TARGET, "Invalid time info from node: {err}");
                self.wait_reconnect_delay().await;
                return false;
            }
        };
        match Self::fetch_limits(&self.node, &eras).await {
            Ok(limits) => self.limits = Some(limits),
            Err(err) => {
                warn!(target: TARGET, "Failed to fetch the node's limits: {err}");
                self.wait_reconnect_delay().await;
                return false;
            }
        }
        match self.node.consensus_info().await {
            Ok(ChainServiceInfo {
                cryptarchia_info, ..
            }) => {
                info!(target: TARGET,
                    "Sequencer connected: tip={:?}, lib={:?}",
                    cryptarchia_info.tip, cryptarchia_info.lib
                );
                if let Err(err) = self.refresh_channel_state().await {
                    warn!(target: TARGET, "Failed to fetch initial channel state: {err}");
                    self.wait_reconnect_delay().await;
                    return false;
                }
                if self.state.is_none() {
                    self.state = Some(TxState::new(cryptarchia_info.lib, MsgId::root()));
                }
                let mut slot_clock = SlotClock::from_era_schedule(eras);
                slot_clock.observe_slot(cryptarchia_info.slot);
                self.slot_clock = Some(slot_clock);
                self.publish_channel_view();
                true
            }
            Err(e) => {
                warn!(target: TARGET, "Failed to fetch consensus info: {e}");
                self.wait_reconnect_delay().await;
                false
            }
        }
    }

    /// Takes the node's era schedule and limits again, into the slot clock,
    /// which keeps the slot it last observed. The node may have been upgraded
    /// with another schedule while the sequencer was disconnected, an era
    /// postponed for example.
    async fn refresh_era_schedule(&mut self) -> bool {
        let refreshed = async {
            let timing_info = self
                .node
                .time_info()
                .await
                .map_err(|err| Error::Network(format!("failed to fetch time info: {err}")))?;
            let eras = era_schedule(&timing_info)?;
            let limits = Self::fetch_limits(&self.node, &eras).await?;
            Ok::<_, Error>((eras, limits))
        }
        .await;
        match refreshed {
            Ok((eras, limits)) => {
                if let Some(slot_clock) = self.slot_clock.as_mut() {
                    slot_clock.set_era_schedule(eras);
                }
                self.limits = Some(limits);
                true
            }
            Err(err) => {
                warn!(target: TARGET, "Failed to refresh the era schedule: {err}");
                self.wait_reconnect_delay().await;
                false
            }
        }
    }

    /// The node's current limits, with the era they are of under `eras`.
    async fn fetch_limits(node: &Node, eras: &EraTimingSchedule) -> Result<EraLimits, Error> {
        let limits = node
            .limits()
            .await
            .map_err(|err| Error::Network(format!("failed to fetch the node's limits: {err}")))?;
        Ok(EraLimits {
            era: eras.at_slot(Slot::from(limits.slot)).era,
            limits: TxLimits::from(&limits),
        })
    }

    /// Takes the node's limits again when the tip's or the clock's era is
    /// newer than the held limits': a pending entry lands under the node's
    /// current limits, so no block is judged by an older era's.
    pub(super) async fn refresh_limits_at(&mut self, tip_slot: Slot) -> Result<(), Error> {
        let Some(slot_clock) = self.slot_clock.as_ref() else {
            return Ok(());
        };
        let eras = slot_clock.era_schedule();
        let era = eras.at_slot(tip_slot.max(slot_clock.current_slot())).era;
        if self.limits.is_some_and(|held| held.era >= era) {
            return Ok(());
        }
        self.limits = Some(Self::fetch_limits(&self.node, eras).await?);
        Ok(())
    }

    async fn open_block_stream(&mut self) -> bool {
        debug!(target: TARGET, "ensure_connected: opening blocks stream...");
        match self.node.block_stream().await {
            Ok(stream) => {
                debug!(target: TARGET, "ensure_connected: blocks stream connected");
                self.blocks_stream = Some(stream);
                // A back-off that was cancelled before it elapsed must not
                // carry over to the next disconnect as an already-past
                // deadline.
                self.reconnect_until = None;
                true
            }
            Err(e) => {
                warn!(target: TARGET, "Failed to connect to blocks stream: {e}");
                self.wait_reconnect_delay().await;
                false
            }
        }
    }

    /// Check whether an incremental backfill range is needed (checkpoint lib
    /// behind current network lib). Returns `false` if a backfill was set up
    /// (caller defers readiness until backfill completes), or if the node's
    /// LIB can't be read or is behind the one processed: it has yet to show
    /// that it is on the same chain.
    ///
    /// `backfill_from_genesis` selects the inclusive start: on cold start
    /// the range begins at slot 0 so genesis-inscribed channels are picked
    /// up; on a warm restart from a checkpoint, the checkpoint slot is
    /// already processed and the range starts at `from + 1`.
    async fn setup_backfill_range(&mut self) -> bool {
        if self.state.is_none() || self.backfill_from.is_some() {
            return true;
        }
        match self.find_backfill_range().await {
            Ok(None) => true,
            Ok(Some((start, lib))) => {
                debug!(target: TARGET, "Starting incremental backfill from slot {start} to {lib:?}");
                let batches = Batches {
                    from: start,
                    width: self.config.backfill_batch_slots + 1,
                };
                let known = self
                    .state
                    .as_ref()
                    .filter(|_| self.state_lib == StateLib::Processed)
                    .map(TxState::lib);
                self.backfill_anchor = Some(Anchor::new(lib, batches, known));
                self.backfill_batch_ends.clear();
                self.backfill_from = Some(Slot::from(start));
                self.backfill_to = Some(lib.slot);
                false
            }
            Err(e) => {
                warn!(target: TARGET, "Cannot tell what to backfill: {e}");
                // Checked again with a new stream.
                self.blocks_stream = None;
                self.wait_reconnect_delay().await;
                false
            }
        }
    }

    /// The slot to backfill from and the LIB to reach, `None` when the LIB is
    /// the last block processed.
    async fn find_backfill_range(&mut self) -> Result<Option<(u64, ReportedBlock)>, Error> {
        let info = self
            .node
            .consensus_info()
            .await
            .map_err(|e| Error::Network(format!("failed to fetch consensus info: {e}")))?
            .cryptarchia_info;
        let lib = ReportedBlock {
            id: info.lib,
            slot: info.lib_slot,
        };
        self.find_unread_lib().await?;
        let from = u64::from(self.lib_slot);
        if self.backfill_from_genesis {
            return Ok(Some((from, lib)));
        }
        let processed = self.state.as_ref().map(TxState::lib);
        if lib.slot < self.lib_slot {
            return Err(Error::Network(format!(
                "the node's LIB is at slot {}, behind {from} already processed",
                u64::from(lib.slot)
            )));
        }
        if lib.slot == self.lib_slot
            && processed == Some(lib.id)
            && self.state_lib == StateLib::Processed
        {
            return Ok(None);
        }
        Ok(Some((from + 1, lib)))
    }

    /// Finds out whether a checkpoint restored is from a cold start that had
    /// processed no block yet: its LIB is then one the node had, still to be
    /// read. No version writes such a checkpoint any more.
    ///
    /// One that holds anything of the channel is not. For one that holds
    /// nothing only the slot of its LIB block tells. Without that block it is
    /// an error: reading on could pass over blocks, and reading from
    /// genesis would report a history twice whose notes are all spent.
    async fn find_unread_lib(&mut self) -> Result<(), Error> {
        let Some(state) = self.state.as_ref() else {
            return Ok(());
        };
        if self.state_lib != StateLib::Unknown {
            return Ok(());
        }
        let is_processed = if self.lib_slot == Slot::genesis() {
            true
        } else {
            let lib = state.lib();
            let block = fetch_finalized_block(lib, &self.node)
                .await?
                .ok_or_else(|| {
                    Error::Network(format!(
                        "the node has no block {lib}, the LIB of a checkpoint with nothing of the \
                         channel in it, so what was read before can't be told"
                    ))
                })?;
            block.header.slot <= self.lib_slot
        };
        self.state_lib = if is_processed {
            StateLib::Processed
        } else {
            StateLib::Unread
        };
        Ok(())
    }
}

/// The chain's eras as the node reports them, resolved as the node resolves
/// them.
fn era_schedule(timing_info: &TimeInfo) -> Result<EraTimingSchedule, Error> {
    let map_invalid_error_with_reason =
        |reason: &str| Error::Network(format!("node reported invalid eras: {reason}"));
    let map_reported_era_timing = |era: &ReportedEraTiming| {
        if era.slot_duration.is_zero() {
            return Err(map_invalid_error_with_reason("a slot duration of 0"));
        }
        Ok(EraTiming {
            slot_duration: era.slot_duration,
            epoch_length: era.slots_per_epoch,
        })
    };

    let mut eras = timing_info.era_timings.iter();
    let (&genesis_epoch, genesis) = eras
        .next()
        .ok_or_else(|| map_invalid_error_with_reason("empty"))?;
    if genesis_epoch != 0 {
        return Err(map_invalid_error_with_reason(
            "the first era does not start at genesis",
        ));
    }
    let after_genesis = eras
        .map(|(&first_epoch, era)| {
            let first_epoch = NonZero::new(first_epoch)
                .expect("eras are keyed by unique epochs, and only the first is at epoch 0");
            Ok((first_epoch, map_reported_era_timing(era)?))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let after_genesis = EraEntriesAfterGenesis::try_from_iter(after_genesis)
        .map_err(|error| map_invalid_error_with_reason(&error.to_string()))?;

    EraTimingSchedule::new(
        timing_info.genesis_time.into(),
        map_reported_era_timing(genesis)?,
        after_genesis,
    )
    .map_err(|error| map_invalid_error_with_reason(&error.to_string()))
}
