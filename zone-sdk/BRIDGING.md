# Bridging Assets Between the Bedrock and a Zone

A user guide for zone developers using the Zone SDK to move tokens between the Logos Blockchain and a zone over a channel.


## What "bridging" means here

A **channel** on Logos Blockchain is both the message log a zone publishes to *and* the bridge between Logos Blockchain-side balances and Zone-side balances. A channel holds its funds as **channel notes**: private notes whose commitments the chain keeps in the channel's note set, spendable only by the keys that hold them. Deposits add channel notes; withdrawals release them; moves inside the channel are the steps of an inscription's mini-blocks, each proven by the holder of the notes it spends. The zone is free to define how those funds map to its own internal accounts — the SDK only surfaces the on-chain events.

Two directions:

- **Deposit** (Blockchain -> Zone). A user deposits into a channel via [`ChannelDeposit`](https://app.notion.com/p/nomos-tech/1-5-0-Mantle-33d261aa09df8051b0d0cd4d5ddade85?source=copy_link#80b261aa09df8353814a81efe0fbd8ed), which spends ledger notes and creates channel notes, revealing only the nullifiers it spends and the commitments it creates. The zone sequencer observes the finalized deposit and credits the user inside the zone according to `ChannelDeposit.metadata`.
- **Withdraw** (Zone -> Blockchain). The holder of channel notes submits a [`ChannelWithdraw`](https://app.notion.com/p/nomos-tech/1-5-0-Mantle-33d261aa09df8051b0d0cd4d5ddade85?source=copy_link#cd7261aa09df83dd98b3017dafc37e87) that spends them and names the ledger notes they become, released once the era's withdrawal delay has passed.

The Zone SDK is the client library for *zone-side* code: sequencers observing deposits and withdraws, indexers replaying the message log.


## Creating a channel

A channel is created by its first [`ChannelConfig`](https://app.notion.com/p/nomos-tech/1-5-0-Mantle-33d261aa09df8051b0d0cd4d5ddade85?source=copy_link#f96261aa09df826a93d801db1e432a54) operation, which names its accredited keys and `configuration_threshold`. Its [`ChannelId`](https://app.notion.com/p/nomos-tech/1-5-0-Mantle-33d261aa09df8051b0d0cd4d5ddade85?source=copy_link#22b261aa09df8289a3f281de4aa8fdca) is a 32-byte identifier chosen by the creator. A config on a channel that does not exist yet needs no signature. Inscriptions on a channel that does not exist are invalid, so the SDK holds them until the channel appears.

From the Zone SDK, the steps are:

1. Pick a `ChannelId` and a sequencer `Ed25519Key`.
2. Initialize a `ZoneSequencer`, drive it (see the SDK overview for the drive-loop pattern and the `Event::Ready` readiness contract), and create the channel via `sequencer.handle().channel_config(..)`, naming this sequencer's key with threshold 1.
3. Publish the first inscription (e.g., a zone genesis block) via `sequencer.handle().publish(..)`. It waits until the config has landed.
4. (Optional) Reconfigure the channel later with the same `channel_config(..)` call.

```rust
use lb_zone_sdk::{
    CommonHttpClient,
    adapter::NodeHttpClient,
    sequencer::{FundingConfig, ZoneSequencer},
};

let node = NodeHttpClient::new(
    CommonHttpClient::new(None),
    "http://localhost:8080".parse()?,
);

// Every publish-type call funds its transaction from the connected node's
// wallet before signing, so a funding config is mandatory. `funding_pk` is
// the public key of a wallet key that node controls — the same key the
// node's own configuration declares as its funding wallet. The node builds
// and proves the fee transfer; the secret key never leaves it.
let funding = FundingConfig {
    funding_pk,
    max_tx_fee: 1_000_000.into(),
    priority_fee_percent: FundingConfig::DEFAULT_PRIORITY_FEE_PERCENT,
};
let mut sequencer = ZoneSequencer::init(channel_id, signing_key, node, funding, None);

// Inside the drive task, once `Event::Ready` has fired: create the channel
// with this sequencer as its only key, then publish. The inscription waits
// for the config to land.
let keys = VerifiedChannelKeys::new_unchecked(vec![signing_key.public_key()]);
sequencer.handle().channel_config(keys, 0.into(), 0.into(), 1).await?;
let (result, checkpoint) = sequencer.handle().publish(genesis_zone_block).await?;
```

`priority_fee_percent` is a percentage reserve over the complete mandatory
fee, which consists of execution plus storage cost. Only the reserve left
after the transaction's final mandatory fee is charged becomes the effective
priority tip. The Zone SDK default is 12%: a practical reserve intended to
absorb normal fee movement, including approximately one storage-market epoch
increase under normal price levels. It is not a protocol guarantee at very low
prices or when execution fees also rise materially. Storage prices use integer
arithmetic, so low prices can make proportionally larger jumps (for example,
1 to 2); 12% is therefore a safety margin, not a guaranteed one-epoch bound.

To override other sequencer settings, build the config explicitly —
`SequencerConfig::new(funding)` fills in the defaults for everything else:

```rust
use lb_zone_sdk::sequencer::SequencerConfig;

let config = SequencerConfig {
    resubmit_interval: Duration::from_secs(10),
    ..SequencerConfig::new(funding)
};
let mut sequencer =
    ZoneSequencer::init_with_config(channel_id, signing_key, node, config, None);
```

`publish` returns synchronously after enqueueing the tx into the sequencer's pending set; the post hits the node the next time the drive loop polls `next_event`. The returned `PublishReceipt` carries everything you need to persist this publish into your outbox alongside the resulting checkpoint. Store the checkpoint as the bytes of `SequencerCheckpoint::to_bytes` and restore it with `SequencerCheckpoint::from_bytes`, which reads the bytes of every SDK version so far.

### The bridging-related fields in channel state

The bridging-relevant fields on [`ChannelState`](https://app.notion.com/p/nomos-tech/1-5-0-Mantle-33d261aa09df8051b0d0cd4d5ddade85?source=copy_link#22b261aa09df8289a3f281de4aa8fdca) in the Mantle specification:

| Field                     | Purpose                                                              |
| ------------------------- | -------------------------------------------------------------------- |
| `accredited_keys`         | The committee that may inscribe and reconfigure the channel. |
| `configuration_threshold` | Minimum number of accredited-key signatures needed to reconfigure the channel. |

The channel's funds are not a field of `ChannelState`: they are the channel notes in its note set, held by whoever knows their openings, accredited or not. A withdraw or a step spends specific notes by nullifier, so it cannot be replayed once those notes are gone.


## Deposits: Bedrock -> zone

### What the Bedrock user submits

The Bedrock user submits a transaction with a [`ChannelDeposit`](https://app.notion.com/p/nomos-tech/1-5-0-Mantle-33d261aa09df8051b0d0cd4d5ddade85?source=copy_link#80b261aa09df8353814a81efe0fbd8ed) operation, naming the target `channel`, the nullifiers of the ledger notes it spends, the commitments of the channel notes it creates, and opaque `metadata` the zone will interpret (e.g., the recipient address).

The operation is proven in zero knowledge over the notes it spends and creates; the chain learns neither their values nor their holders. The user's node wallet builds, funds, proves and signs the deposit from the amount, the holder key and the metadata (`POST /channel/prepare-deposit`), and the user submits the returned transaction.

### What the zone sequencer sees

The Zone SDK surfaces every finalized deposit on your channel as a `FinalizedOp::Deposit(DepositInfo)` inside the `finalized` field of `Event::BlocksProcessed`.

`BlocksProcessed` fires per ingested block (live or backfill) and only carries finalized items at or below LIB, so deposits surfaced here cannot be re-orged off the chain.

```rust
use lb_zone_sdk::sequencer::{Event, FinalizedOp};

if let Event::BlocksProcessed { finalized, .. } = event {
    for tx in finalized {
        for op in tx.ops {
            if let FinalizedOp::Deposit(deposit) = op {
                println!(
                    "Deposit of {} notes with metadata {:?}",
                    deposit.outputs.len(),
                    deposit.metadata,
                );
            }
        }
    }
}
```

### Observing before finality

`Event::BlocksProcessed` also carries `deposits`, the channel deposits observed in the block just processed, as `DepositInfo` with the deposit's `op_id`, the nullifiers it spent (`inputs`), the commitments it created (`outputs`) and its `metadata`. These are observations, not part of the channel view: a branch change can surface the same deposit again or reorg it out, so reconcile them against the finalized deposits above before crediting anything irreversibly.

### The channel's notes

The chain keeps channel notes as commitments, so a deposit reveals neither the values nor the holders of the notes it creates, and the SDK does not track them. The wallet that holds a channel note — the node wallet, for a deposit prepared through the node — is the one that can spend it, in a step or in a withdraw.


## Withdrawals: Zone -> Blockchain

Funds leave the channel through a [`ChannelWithdraw`](https://app.notion.com/p/nomos-tech/1-5-0-Mantle-33d261aa09df8051b0d0cd4d5ddade85?source=copy_link#5de261aa09df8321b05401f2e8dea08b) that spends channel notes, by nullifier, and names the commitments of the ledger notes they become. The notes are released once the withdrawal is due, after the era's withdrawal delay, as regular notes owned by the recipients' keys.

Funds move *inside* the channel through the mini-blocks of an inscription: each `Step` spends channel notes and creates new ones, together with the zone message of the step, and the inscription's `ChannelInscribeProof` carries one zero-knowledge transfer proof per step next to the sequencer's signature. Because the steps share the inscription's transaction, the zone block and the moves it records adopt/orphan/finalize as a unit.

### Building a withdraw

Steps and withdraws are proven by the holder of the notes they spend, so the node wallet builds them from the channel notes it holds: `POST /channel/step` builds a step and `POST /channel/withdraw` builds, funds and submits a withdraw. The SDK's own publish path inscribes without steps (`ChannelInscribeProof::without_steps`), and the node submits a withdraw itself, so the two cannot be bundled into one transaction today.

For a transaction built outside the publish path, the Zone SDK provides the building blocks around it:

- `handle.prepare_tx(ops, inscription)` — build the unsigned `Ops` for arbitrary `ops`, with the inscription appended last, and return it plus this sequencer's own signature.
- `handle.sign_tx(&tx)` — sign a transaction prepared elsewhere, e.g. one proposed by another committee member.
- `handle.submit_signed_tx(signed_tx, msg_id)` — submit once every op carries its proof.

The committee transport (how proposals and signatures are exchanged) is outside the Zone SDK's scope.

#### Observing the result

`submit_signed_tx` returns the `PublishResult` synchronously. The SDK treats the caller-built tx as opaque, so `PublishResult.tx` is an `InscriptionInfo` regardless of the underlying ops. Persist it as your outbox. The SDK never re-funds a caller-built tx: one that stays unmined past `stale_refund_slots` is dropped and reported in `channel_update.orphaned()` under the `tx_hash` you submitted, so that hash is a stable key here. A retry you prepare afterwards chains on the parent of that moment and is a new message, with a new `this_msg` and a new hash, that your outbox has to associate with the original intent itself.

A withdraw resurfaces in `Event::BlocksProcessed.finalized` once the block containing it finalizes, as `FinalizedOp::Withdraw` next to the other ops of its transaction. Iterate the ops:

```rust
use lb_zone_sdk::sequencer::{Event, FinalizedOp};

if let Event::BlocksProcessed { finalized, .. } = event {
    for tx in finalized {
        for op in tx.ops {
            match op {
                FinalizedOp::Inscription(info) => {
                    // A zone block of the same transaction.
                    println!("Inscribed {:?} in tx {:?}", info.this_msg, info.tx_hash);
                }
                FinalizedOp::Withdraw(withdrawal) => {
                    // The channel notes spent and the ledger notes released.
                    println!("Withdrawn {:?} in tx {:?}", withdrawal.op, withdrawal.tx_hash);
                }
                _ => {}
            }
        }
    }
}
```

### Reorgs and republish

If a withdraw tx leaves the channel view — mined and reorged out, or never mined and shed once its parent slot was consumed by a competing entry — the SDK reports it via the `channel_update` field of `Event::BlocksProcessed`: the update is a `ChannelUpdate::Conflict` and the tx is in its `orphaned` list, reachable through `channel_update.orphaned()`, as `ChannelUpdateTx::Custom(signed_tx)`. The original signed transaction is no longer valid and the SDK cannot re-sign it: recovery means re-running the `prepare_tx` → collect-proofs → `submit_signed_tx` flow against the fresh parent, with channel notes that are still unspent.
