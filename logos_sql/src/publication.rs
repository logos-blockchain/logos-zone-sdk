//! Packs the oldest queued writes into one bounded channel inscription.

use std::num::{NonZeroU16, NonZeroUsize};

use lb_binary_codec::canonical::BinaryEncode as _;

use crate::{
    db::PendingPublish,
    error::Error,
    protocol::{ChannelBatch, ChannelWrite, MAX_BATCH_WRITES, MAX_BODY_BYTES},
    replay::MAX_SQL_STEPS,
};

/// The exact queue prefix owned by one SDK publication and checkpoint.
pub struct Publication {
    pub writes: Vec<PendingPublish>,
    pub payload: Vec<u8>,
}

impl Publication {
    pub fn write_limit(configured: NonZeroU16) -> usize {
        NonZeroUsize::from(configured).get().min(MAX_BATCH_WRITES)
    }

    pub fn prepare(
        mut pending: Vec<PendingPublish>,
        max_transactions: NonZeroU16,
        max_inscription_size: u32,
    ) -> Result<Option<Self>, Error> {
        if pending.is_empty() {
            return Ok(None);
        }

        let mut writes = Vec::new();
        let mut body_len = size_of::<u16>();

        let mut remaining_steps = MAX_SQL_STEPS;
        let limit = Self::write_limit(max_transactions);

        for queued in pending.iter().take(limit) {
            if queued.steps == 0 || queued.steps > MAX_SQL_STEPS {
                return Err(Error::InvalidLocalState("invalid queued SQL step count"));
            }

            if queued.steps > remaining_steps {
                break;
            }
            remaining_steps -= queued.steps;

            let write = ChannelWrite::decode(&queued.payload)
                .map_err(|_| Error::InvalidLocalState("queued write cannot be decoded"))?;

            if write.tx_id != queued.tx_id {
                return Err(Error::InvalidLocalState(
                    "queued write identity does not match",
                ));
            }

            body_len += write.encoded_length();

            if body_len > MAX_BODY_BYTES {
                break;
            }

            writes.push(write);
        }

        // Compression size cannot be predicted from the individual writes.
        // Halving bounds the number of attempts; remaining writes stay queued.
        loop {
            let batch = ChannelBatch::new(writes.clone())?;

            match batch.encode(max_inscription_size) {
                Ok(payload) => {
                    pending.truncate(writes.len());

                    return Ok(Some(Self {
                        writes: pending,
                        payload,
                    }));
                }
                Err(Error::InscriptionTooLarge) if writes.len() > 1 => {
                    writes.truncate(writes.len() / 2);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Matches a saved SDK publication even if newer writes remain queued.
    pub fn matches_pending(
        payload: &[u8],
        pending: &[PendingPublish],
    ) -> Result<Option<usize>, Error> {
        let Ok(batch) = ChannelBatch::decode(payload) else {
            return Ok(None);
        };
        let writes = batch.into_writes();

        if writes.len() > pending.len() {
            return Ok(None);
        }

        for (write, queued) in writes.iter().zip(pending) {
            let original = ChannelWrite::decode(&queued.payload)
                .map_err(|_| Error::InvalidLocalState("queued write cannot be decoded"))?;

            if write.tx_id != queued.tx_id || write.content_digest() != original.content_digest() {
                return Ok(None);
            }
        }

        Ok(Some(writes.len()))
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngCore as _, SeedableRng as _, rngs::StdRng};
    use rusqlite::types::Value;

    use super::Publication;
    use crate::{
        PublicationConfig,
        db::{PendingPublish, tests::MAX_INSCRIPTION_SIZE},
        protocol::{
            CapturedFunctionCalls, ChannelBatch, EncodedWrite, Statement, Transaction, TxId,
        },
    };

    fn queued_write(value: Value) -> PendingPublish {
        let transaction = Transaction::new(vec![
            Statement::new("SELECT ?1".to_owned(), vec![value]).unwrap(),
        ])
        .unwrap();
        let write = EncodedWrite::new(
            TxId::generate(),
            &transaction,
            CapturedFunctionCalls::empty(),
            MAX_INSCRIPTION_SIZE,
        )
        .unwrap();

        PendingPublish {
            tx_id: write.tx_id,
            payload: write.payload,
            steps: 1_000,
        }
    }

    #[test]
    fn queued_writes_share_one_inscription_in_order() {
        let pending = vec![
            queued_write(Value::Integer(1)),
            queued_write(Value::Integer(2)),
        ];
        let ids: Vec<_> = pending.iter().map(|write| write.tx_id).collect();
        let publication = Publication::prepare(
            pending,
            PublicationConfig::default().max_transactions,
            MAX_INSCRIPTION_SIZE,
        )
        .unwrap()
        .unwrap();
        let decoded = ChannelBatch::decode(&publication.payload)
            .unwrap()
            .into_writes();

        assert_eq!(
            decoded.iter().map(|write| write.tx_id).collect::<Vec<_>>(),
            ids
        );
        assert_eq!(
            Publication::matches_pending(&publication.payload, &publication.writes).unwrap(),
            Some(2)
        );
    }

    #[test]
    fn a_batch_takes_only_its_configured_prefix_of_the_queue() {
        let pending: Vec<_> = (0..1500)
            .map(|value| queued_write(Value::Integer(value)))
            .collect();
        let expected: Vec<_> = pending.iter().take(1024).map(|write| write.tx_id).collect();
        let publication =
            Publication::prepare(pending, 1024.try_into().unwrap(), MAX_INSCRIPTION_SIZE)
                .unwrap()
                .unwrap();
        let decoded = ChannelBatch::decode(&publication.payload)
            .unwrap()
            .into_writes();

        assert_eq!(
            decoded.iter().map(|write| write.tx_id).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(publication.writes.len(), 1024);
    }

    #[test]
    fn the_protocol_caps_a_larger_publisher_setting() {
        let limit = crate::protocol::MAX_BATCH_WRITES;
        let pending = std::iter::repeat_with(|| queued_write(Value::Integer(1)))
            .take(limit + 1)
            .collect();

        let batch = Publication::prepare(pending, std::num::NonZeroU16::MAX, MAX_INSCRIPTION_SIZE)
            .unwrap()
            .unwrap();
        assert_eq!(batch.writes.len(), limit);
        let decoded = ChannelBatch::decode(&batch.payload).unwrap();
        assert_eq!(decoded.into_writes().len(), limit);
    }

    #[test]
    fn an_oversized_batch_leaves_later_writes_for_the_next_publication() {
        let mut random = StdRng::seed_from_u64(4);
        let mut pending = Vec::new();

        for _ in 0..2 {
            let mut blob = vec![0; 1_100_000];
            random.fill_bytes(&mut blob);
            pending.push(queued_write(Value::Blob(blob)));
        }

        let first = pending[0].tx_id;
        let publication = Publication::prepare(
            pending,
            PublicationConfig::default().max_transactions,
            MAX_INSCRIPTION_SIZE,
        )
        .unwrap()
        .unwrap();

        assert_eq!(publication.writes.len(), 1);
        assert_eq!(publication.writes[0].tx_id, first);
        assert_eq!(
            ChannelBatch::decode(&publication.payload)
                .unwrap()
                .into_writes()
                .len(),
            1
        );
    }
}
