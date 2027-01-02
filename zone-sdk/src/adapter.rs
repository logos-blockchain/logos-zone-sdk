use std::pin::Pin;

use async_trait::async_trait;
use futures::{Stream, stream};
use lb_common_http_client::{
    ApiBlock, BlockInfo, ChainServiceInfo, CommonHttpClient, Error, ProcessedBlockEvent, Slot,
    TimeInfo,
};
use lb_core::{
    header::HeaderId,
    mantle::{
        SignedOps,
        channel::ChannelState,
        ledger::verification_mode::{StandardMode, VerificationMode},
        ops::{OpId as _, OpRef, channel::ChannelId},
        traits::Hashable as _,
        transactions::{
            hash::TxHash,
            states::{Unverified, VerificationState},
        },
    },
};
use lb_http_api_common::bodies::{
    mantle::LimitsResponseBody,
    wallet::fund::{WalletFundRequestBody, WalletFundResponseBody},
};
use reqwest::Url;

use crate::{Deposit, Withdraw, ZoneBlock, ZoneMessage};

/// A boxed, pinned, Send stream.
pub type BoxStream<T> = Pin<Box<dyn Stream<Item = T> + Send>>;

/// Backend interface of the SDK — every chain access goes through this trait.
///
/// [`NodeHttpClient`] implements it over the node's HTTP API. Custom backends
/// (e.g. an embedded node reached over a different transport) implement this
/// trait externally and are passed to the generic entry point
/// [`ZoneSequencer::init`](crate::sequencer::ZoneSequencer::init) — no
/// registration beyond the `impl` is needed.
///
/// Only the primitive methods — each a single node API call — must be
/// implemented. The `zone_messages_*` methods are compositions of those
/// primitives and come with default implementations; override them only to
/// serve the same message vocabulary more efficiently.
///
/// The entry point additionally requires `Clone + Send + Sync + 'static` on
/// the implementation.
///
/// Every foreign type appearing in these signatures is re-exported in
/// [`crate::node_types`], so an implementation only needs to depend on this
/// crate.
#[async_trait]
pub trait Node {
    async fn consensus_info(&self) -> Result<ChainServiceInfo, Error>;

    async fn time_info(&self) -> Result<TimeInfo, Error>;

    async fn limits(&self) -> Result<LimitsResponseBody, Error>;

    async fn channel_state(&self, channel_id: ChannelId) -> Result<Option<ChannelState>, Error>;

    async fn block_stream(&self) -> Result<BoxStream<ProcessedBlockEvent>, Error>;

    async fn lib_stream(&self) -> Result<BoxStream<BlockInfo>, Error>;

    async fn block(&self, id: HeaderId) -> Result<Option<ApiBlock>, Error>;

    async fn immutable_blocks(
        &self,
        slot_from: Slot,
        slot_to: Slot,
    ) -> Result<Vec<ApiBlock>, Error>;

    async fn post_transaction(&self, tx: SignedOps<Unverified, StandardMode>) -> Result<(), Error>;

    /// Fund a transaction from the node's wallet.
    ///
    /// The node adds fee inputs and change from its own wallet, signs only
    /// the appended fee transfer, and returns the funded — still unsigned —
    /// transaction together with the transfer proof.
    async fn fund_tx(
        &self,
        request: WalletFundRequestBody,
    ) -> Result<WalletFundResponseBody, Error>;

    /// The [`ZoneMessage`]s of `channel_id` carried by block `id`, composed
    /// from [`block`](Node::block).
    async fn zone_messages_in_block(
        &self,
        id: HeaderId,
        channel_id: ChannelId,
    ) -> Result<BoxStream<ZoneMessage>, Error> {
        let Some(block) = self.block(id).await? else {
            return Ok(Box::pin(stream::empty()));
        };

        let messages = block_to_messages(block.transactions, channel_id);
        Ok(Box::pin(stream::iter(messages)))
    }

    /// The [`ZoneMessage`]s of `channel_id` in the immutable slot range,
    /// composed from [`immutable_blocks`](Node::immutable_blocks).
    async fn zone_messages_in_blocks(
        &self,
        slot_from: Slot,
        slot_to: Slot,
        channel_id: ChannelId,
    ) -> Result<BoxStream<(ZoneMessage, Slot)>, Error> {
        let blocks = self.immutable_blocks(slot_from, slot_to).await?;

        let messages: Vec<_> = blocks
            .into_iter()
            .flat_map(|block| {
                let slot = block.header.slot;
                block_to_messages(block.transactions, channel_id)
                    .into_iter()
                    .map(move |message| (message, slot))
            })
            .collect();

        Ok(Box::pin(stream::iter(messages)))
    }
}

#[derive(Clone)]
pub struct NodeHttpClient {
    client: CommonHttpClient,
    base_url: Url,
}

impl NodeHttpClient {
    #[must_use]
    pub const fn new(client: CommonHttpClient, base_url: Url) -> Self {
        Self { client, base_url }
    }
}

#[async_trait]
impl Node for NodeHttpClient {
    async fn consensus_info(&self) -> Result<ChainServiceInfo, Error> {
        self.client.consensus_info(self.base_url.clone()).await
    }

    async fn time_info(&self) -> Result<TimeInfo, Error> {
        self.client.time_info(self.base_url.clone()).await
    }

    async fn limits(&self) -> Result<LimitsResponseBody, Error> {
        self.client.limits(self.base_url.clone(), None).await
    }

    async fn channel_state(&self, channel_id: ChannelId) -> Result<Option<ChannelState>, Error> {
        self.client
            .channel_state(self.base_url.clone(), channel_id)
            .await
    }

    async fn block_stream(&self) -> Result<BoxStream<ProcessedBlockEvent>, Error> {
        let stream = self.client.get_blocks_stream(self.base_url.clone()).await?;
        Ok(Box::pin(stream))
    }

    async fn lib_stream(&self) -> Result<BoxStream<BlockInfo>, Error> {
        let stream = self.client.get_lib_stream(self.base_url.clone()).await?;
        Ok(Box::pin(stream))
    }

    async fn block(&self, id: HeaderId) -> Result<Option<ApiBlock>, Error> {
        self.client.get_block_by_id(self.base_url.clone(), id).await
    }

    async fn immutable_blocks(
        &self,
        slot_from: Slot,
        slot_to: Slot,
    ) -> Result<Vec<ApiBlock>, Error> {
        self.client
            .get_immutable_blocks(
                self.base_url.clone(),
                slot_from.into_inner(),
                slot_to.into_inner(),
            )
            .await
    }

    async fn post_transaction(&self, tx: SignedOps<Unverified, StandardMode>) -> Result<(), Error> {
        self.client
            .post_transaction(self.base_url.clone(), tx)
            .await
    }

    async fn fund_tx(
        &self,
        request: WalletFundRequestBody,
    ) -> Result<WalletFundResponseBody, Error> {
        self.client.fund_tx(self.base_url.clone(), request).await
    }
}

/// Walks a block's transactions and emits the [`ZoneMessage`]s relevant to
/// `channel_id`.
fn block_to_messages<State: VerificationState, Mode: VerificationMode>(
    transactions: Vec<SignedOps<State, Mode>>,
    channel_id: ChannelId,
) -> Vec<ZoneMessage> {
    transactions
        .into_iter()
        .flat_map(|tx| {
            let tx_hash = tx.hash();
            tx.op_refs()
                .into_iter()
                .filter_map(move |op| op_to_zone_message(op, tx_hash, channel_id))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Converts [`Op`] to [`ZoneMessage`] if it belongs to the given channel.
///
/// Returns [`None`] if the op is not relevant for the channel.
fn op_to_zone_message(op: OpRef, tx_hash: TxHash, channel_id: ChannelId) -> Option<ZoneMessage> {
    match op {
        OpRef::ChannelInscribe(inscribe) if inscribe.channel_id == channel_id => {
            Some(ZoneMessage::Block(ZoneBlock {
                id: inscribe.id(),
                data: inscribe.inscription.clone(),
                signer: inscribe.signer,
            }))
        }
        OpRef::ChannelDeposit(deposit) if deposit.channel_id == channel_id => {
            Some(ZoneMessage::Deposit(Deposit {
                tx_hash,
                op_id: deposit.op_id(),
                inputs: deposit.inputs.clone(),
                outputs: deposit.outputs.clone(),
                metadata: deposit.metadata.clone(),
            }))
        }
        OpRef::ChannelWithdraw(withdraw) if withdraw.channel_id == channel_id => {
            Some(ZoneMessage::Withdraw(Withdraw {
                tx_hash,
                op_id: withdraw.op_id(),
                inputs: withdraw.inputs.clone(),
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use futures::StreamExt as _;
    use lb_core::mantle::{Op, ops::channel::deposit::Metadata};

    use super::*;
    use crate::test_support::{
        MockNode, api_block, deposit_op, unverified_tx_with_ops, withdraw_op,
    };

    /// Each indexer-facing message must carry the identity of the op it was
    /// built from — not a neighbouring op's, and not a neighbouring tx's.
    /// Zone consumers correlate an L2 mint to a finalized L1 deposit by
    /// `(tx_hash, op_id)`, so a crossed identity is silent corruption of the
    /// exactly-once key rather than a visible failure.
    #[test]
    fn block_to_messages_stamps_each_op_with_its_own_identity() {
        let channel_id = ChannelId::from([0; 32]);
        let other_channel = ChannelId::from([9; 32]);

        // tx_a mixes three ops so a walker that reused the wrong op's id
        // (or the wrong channel's) would surface here.
        let our_deposit = deposit_op(channel_id, 1, Metadata::new_unchecked(b"to Alice".to_vec()));
        let foreign_deposit = deposit_op(
            other_channel,
            2,
            Metadata::new_unchecked(b"to Bob".to_vec()),
        );
        let our_withdraw = withdraw_op(channel_id, 42);
        let tx_a = unverified_tx_with_ops(vec![
            Op::ChannelDeposit(our_deposit.clone()),
            Op::ChannelDeposit(foreign_deposit),
            Op::ChannelWithdraw(our_withdraw.clone()),
        ]);
        let tx_a_hash = tx_a.hash();

        // A second tx proves `tx_hash` is stamped per-tx, not per-block.
        let later_withdraw = withdraw_op(channel_id, 7);
        let tx_b = unverified_tx_with_ops(vec![Op::ChannelWithdraw(later_withdraw.clone())]);
        let tx_b_hash = tx_b.hash();

        let messages = block_to_messages(vec![tx_a, tx_b], channel_id);

        assert_eq!(
            messages.len(),
            3,
            "two ops on our channel in tx_a, one in tx_b"
        );
        match &messages[0] {
            ZoneMessage::Deposit(deposit) => {
                assert_eq!(deposit.tx_hash, tx_a_hash);
                assert_eq!(deposit.op_id, our_deposit.op_id());
                assert_eq!(deposit.inputs, our_deposit.inputs);
                assert_eq!(deposit.outputs, our_deposit.outputs);
                assert_ne!(
                    deposit.op_id,
                    our_withdraw.op_id(),
                    "deposit must not inherit its tx-mate's identity"
                );
            }
            other => panic!("expected Deposit, got {other:?}"),
        }
        match &messages[1] {
            ZoneMessage::Withdraw(withdraw) => {
                assert_eq!(withdraw.tx_hash, tx_a_hash);
                assert_eq!(withdraw.op_id, our_withdraw.op_id());
                assert_eq!(withdraw.inputs, our_withdraw.inputs);
            }
            other => panic!("expected Withdraw, got {other:?}"),
        }
        match &messages[2] {
            ZoneMessage::Withdraw(withdraw) => {
                assert_eq!(withdraw.tx_hash, tx_b_hash);
                assert_eq!(withdraw.op_id, later_withdraw.op_id());
            }
            other => panic!("expected Withdraw, got {other:?}"),
        }
    }

    /// Pins the public backend contract: an external [`Node`] implementation
    /// (here [`MockNode`], which is not [`NodeHttpClient`]) satisfies the
    /// bounds of the generic entry point. If a bound is ever added to the
    /// constructor, this stops compiling and the trait docs must be updated
    /// alongside it.
    #[tokio::test]
    async fn external_backend_plugs_into_sequencer() {
        use lb_key_management_system_service::keys::Ed25519Key;

        use crate::{
            sequencer::ZoneSequencer,
            test_support::{MockNode, funding_config},
        };

        let channel_id = ChannelId::from([0; 32]);
        let node = MockNode::default();

        let _sequencer = ZoneSequencer::init(
            channel_id,
            Ed25519Key::from_bytes(&[0; 32]),
            node,
            funding_config(),
            None,
        );
    }

    /// Serves only the primitive calls of a [`MockNode`], so the
    /// `zone_messages_*` defaults run.
    struct PrimitivesOnly(MockNode);

    #[async_trait]
    impl Node for PrimitivesOnly {
        async fn consensus_info(&self) -> Result<ChainServiceInfo, Error> {
            self.0.consensus_info().await
        }

        async fn time_info(&self) -> Result<TimeInfo, Error> {
            self.0.time_info().await
        }

        async fn limits(&self) -> Result<LimitsResponseBody, Error> {
            self.0.limits().await
        }

        async fn channel_state(
            &self,
            channel_id: ChannelId,
        ) -> Result<Option<ChannelState>, Error> {
            self.0.channel_state(channel_id).await
        }

        async fn block_stream(&self) -> Result<BoxStream<ProcessedBlockEvent>, Error> {
            self.0.block_stream().await
        }

        async fn lib_stream(&self) -> Result<BoxStream<BlockInfo>, Error> {
            self.0.lib_stream().await
        }

        async fn block(&self, id: HeaderId) -> Result<Option<ApiBlock>, Error> {
            self.0.block(id).await
        }

        async fn immutable_blocks(
            &self,
            slot_from: Slot,
            slot_to: Slot,
        ) -> Result<Vec<ApiBlock>, Error> {
            self.0.immutable_blocks(slot_from, slot_to).await
        }

        async fn post_transaction(
            &self,
            tx: SignedOps<Unverified, StandardMode>,
        ) -> Result<(), Error> {
            self.0.post_transaction(tx).await
        }

        async fn fund_tx(
            &self,
            request: WalletFundRequestBody,
        ) -> Result<WalletFundResponseBody, Error> {
            self.0.fund_tx(request).await
        }
    }

    /// A node holding `block` both as an immutable block and by id.
    fn node_with_block(block: ApiBlock) -> PrimitivesOnly {
        PrimitivesOnly(MockNode {
            blocks: vec![block.clone()],
            immutable: vec![block],
            ..MockNode::default()
        })
    }

    #[tokio::test]
    async fn zone_messages_in_blocks_report_a_deposit_at_its_slot() {
        let channel_id = ChannelId::from([0; 32]);
        let op = deposit_op(channel_id, 1, Metadata::new_unchecked(b"to Alice".to_vec()));
        let tx = unverified_tx_with_ops(vec![Op::ChannelDeposit(op.clone())]);
        let node = node_with_block(api_block(1, 0, 1, vec![tx]));

        let messages: Vec<_> = node
            .zone_messages_in_blocks(Slot::genesis(), 1.into(), channel_id)
            .await
            .expect("the block is served")
            .collect()
            .await;

        assert!(
            matches!(
                messages.as_slice(),
                [(ZoneMessage::Deposit(deposit), slot)]
                    if deposit.op_id == op.op_id() && *slot == 1.into()
            ),
            "{messages:?}"
        );
    }
}
