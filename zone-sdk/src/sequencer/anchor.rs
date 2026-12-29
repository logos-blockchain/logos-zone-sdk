//! What a backfill has to pass through, read from the LIB down before any of
//! it is processed.

use std::collections::HashMap;

use lb_common_http_client::Slot;
use lb_core::header::HeaderId;
use tracing::debug;

use super::{
    TARGET,
    block_fetch::{
        ReportedBlock, fetch_finalized_block, fetch_finalized_range, inconsistent,
        missing_finalized_block,
    },
    types::Error,
};
use crate::adapter;

/// The batches of a backfill: `width` slots each, the first from `from`. Blocks
/// under `from` still to be processed belong to the first one.
#[derive(Debug, Clone, Copy)]
pub(super) struct Batches {
    pub(super) from: u64,
    pub(super) width: u64,
}

impl Batches {
    const fn index_of(self, slot: u64) -> u64 {
        slot.saturating_sub(self.from) / self.width
    }

    const fn start_of(self, slot: u64) -> u64 {
        self.from + self.index_of(slot) * self.width
    }
}

/// A walk along the parent links from the LIB down to the last block processed.
///
/// A range the node serves can be well linked in itself and still be of another
/// chain, which shows only where it should meet the LIB. The backfill goes up,
/// so by then its deposits and inscriptions would be out. The walk goes first,
/// and leaves the last block of each batch for the backfill to end it with.
#[derive(Debug)]
pub(super) struct Anchor {
    lib: ReportedBlock,
    batches: Batches,
    /// The last finalized block processed, `None` when there is none.
    known: Option<HeaderId>,
    /// The next block down, under slot `above`.
    next: HeaderId,
    above: u64,
    /// The last block of each batch that has one, the highest first.
    batch_ends: Vec<ReportedBlock>,
}

impl Anchor {
    pub(super) fn new(lib: ReportedBlock, batches: Batches, known: Option<HeaderId>) -> Self {
        Self {
            lib,
            batches,
            known,
            next: lib.id,
            above: u64::from(lib.slot) + 1,
            batch_ends: Vec::new(),
        }
    }

    /// Walks down one batch. Returns whether the walk is complete. An error or
    /// a dropped call leaves it where it was.
    pub(super) async fn walk_batch<Node>(&mut self, node: &Node) -> Result<bool, Error>
    where
        Node: adapter::Node + Sync,
    {
        let top = self.above.saturating_sub(1);
        // Slots under the first batch were read before, so what is left there
        // is read by id.
        let start = (top >= self.batches.from).then(|| self.batches.start_of(top));
        let mut served = HashMap::new();
        if let Some(start) = start {
            for block in fetch_finalized_range(start, top, node).await? {
                served.insert(block.header.id, block);
            }
        }
        let known_slot = match self.known {
            Some(known) => fetch_finalized_block(known, node)
                .await?
                .map(|block| u64::from(block.header.slot)),
            None => None,
        };

        let (mut next, mut above) = (self.next, self.above);
        let mut batch_ends = Vec::new();
        let is_complete = loop {
            if self.known == Some(next) {
                if next == self.lib.id && known_slot != Some(u64::from(self.lib.slot)) {
                    return Err(self.lib_at_another_slot());
                }
                break true;
            }
            let block = match served.remove(&next) {
                Some(block) => block,
                // The node keeps no body of genesis.
                None if self.is_at_genesis() && next == self.lib.id => break true,
                None => match fetch_finalized_block(next, node).await? {
                    Some(block) => block,
                    None if self.known.is_none() && next != self.lib.id => {
                        // Genesis, the usual case. Nothing tells it from a block
                        // both missing and not indexed.
                        debug!(target: TARGET, "No block {next} under slot {above}, taken for genesis");
                        break true;
                    }
                    None => return Err(missing_finalized_block(next)),
                },
            };
            let slot = u64::from(block.header.slot);
            if next == self.lib.id && block.header.slot != self.lib.slot {
                return Err(self.lib_at_another_slot());
            }
            if slot >= above || known_slot.is_some_and(|known_slot| slot <= known_slot) {
                return Err(inconsistent(format!(
                    "LIB {} does not descend from {:?}: block {next} is at slot {slot}",
                    self.lib.id, self.known
                )));
            }
            if start.is_some_and(|start| slot < start) {
                // Of a batch further down, which is read as a range.
                above = slot + 1;
                break false;
            }
            let last_end = batch_ends.last().or_else(|| self.batch_ends.last());
            if last_end.is_none_or(|end: &ReportedBlock| {
                self.batches.index_of(end.slot.into()) != self.batches.index_of(slot)
            }) {
                batch_ends.push(ReportedBlock {
                    id: next,
                    slot: block.header.slot,
                });
            }
            next = block.header.parent_block;
            above = slot;
            if above == 0 {
                if self.known.is_none() {
                    break true;
                }
                return Err(inconsistent(format!(
                    "LIB {} does not descend from {:?}",
                    self.lib.id, self.known
                )));
            }
        };
        self.next = next;
        self.above = above;
        self.batch_ends.append(&mut batch_ends);
        Ok(is_complete)
    }

    /// Whether the LIB is genesis, with no body to process.
    pub(super) fn is_at_genesis(&self) -> bool {
        self.known.is_none() && self.lib.slot == Slot::genesis() && self.batch_ends.is_empty()
    }

    /// The last block of each batch that has one, the highest first.
    pub(super) fn take_batch_ends(&mut self) -> Vec<ReportedBlock> {
        std::mem::take(&mut self.batch_ends)
    }

    fn lib_at_another_slot(&self) -> Error {
        inconsistent(format!(
            "LIB {} is not at slot {} as reported",
            self.lib.id,
            u64::from(self.lib.slot)
        ))
    }
}
