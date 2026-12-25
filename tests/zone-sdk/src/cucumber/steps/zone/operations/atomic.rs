use lb_core::mantle::{ledger::BoundedInputs, transactions::Ops};

use super::*;

/// Generous fee margin: the mandatory fee varies with input count and change,
/// and an underfunded atomic deposit tx is silently evicted at block assembly.
const ATOMIC_DEPOSIT_FEE_MARGIN: u64 = 10_000;

pub(super) fn build_atomic_deposit_transfer(
    available_utxos: Vec<Utxo>,
    funding_public_key: ZkPublicKey,
    amount: Value,
) -> Result<(TransferOp, Vec<Utxo>), ZoneTestError> {
    let deposit_note = Note::new(amount, funding_public_key);
    let funded_transfer = build_wallet_funded_transfer(
        available_utxos,
        vec![deposit_note],
        funding_public_key,
        ATOMIC_DEPOSIT_FEE_MARGIN,
    )
    .map_err(|error| ZoneTestError::BuildAtomicDeposit {
        message: error.to_string(),
    })?;

    Ok(funded_transfer.into_parts())
}

/// Points the channel deposit at the note created by the funding transfer.
pub(super) fn build_atomic_deposit_op(
    channel_id: ChannelId,
    metadata: Metadata,
    transfer: &TransferOp,
) -> Result<DepositOp, ZoneTestError> {
    let deposit_note_id = transfer
        .outputs
        .utxo_by_index(0, transfer)
        .ok_or_else(|| ZoneTestError::BuildAtomicDeposit {
            message: "transfer did not produce the deposit note".to_owned(),
        })?
        .id();

    Ok(DepositOp {
        channel_id,
        inputs: BoundedInputs::from(deposit_note_id).into(),
        metadata,
    })
}

pub(super) async fn sign_tx_zk(
    node_url: &Url,
    ops: &Ops,
    public_keys: Vec<ZkPublicKey>,
) -> Result<ZkSignature, ZoneTestError> {
    let request_url =
        node_url
            .join("wallet/sign/zk")
            .map_err(|error| ZoneTestError::SignTransaction {
                message: error.to_string(),
            })?;
    let response: WalletSignTxZkResponseBody = CommonHttpClient::new(None)
        .post(
            request_url,
            &WalletSignTxZkRequestBody {
                tx_hash: ops.hash(),
                pks: ZkPublicKeys::try_from(public_keys)?,
            },
        )
        .await
        .map_err(|error| ZoneTestError::SignTransaction {
            message: error.to_string(),
        })?;

    Ok(response.sig)
}
