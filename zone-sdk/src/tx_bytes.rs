//! A transaction as bytes that say how they are laid out.
//!
//! The canonical codec writes a transaction in the layout of its era and
//! reads it only under that layout, so canonical bytes alone are not enough
//! to decode a transaction received from elsewhere. These bytes lead with the
//! layout: one byte naming it, then the canonical bytes. Hand a transaction
//! to another party, a co-signer for instance, as [`to_bytes`], and read it
//! back with [`from_bytes`].

use lb_binary_codec::canonical::{BinaryDecode as _, BinaryEncode as _, DecodeError};
use lb_core::mantle::transactions::{Ops, TxDecodeContext};

/// The layout of a transaction bound to a fork digest.
const FORK_DIGEST_LAYOUT: u8 = 0;

/// Why bytes are not a transaction.
#[derive(Debug, thiserror::Error)]
pub enum TxBytesError {
    #[error("no transaction layout byte")]
    NoLayout,
    #[error("unknown transaction layout {0}")]
    UnknownLayout(u8),
    #[error("transaction does not decode: {0}")]
    Decode(#[from] DecodeError),
}

/// `tx` as its layout byte followed by its canonical bytes.
#[must_use]
pub fn to_bytes(tx: &Ops) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(tx.encoded_length().saturating_add(1));
    bytes.push(FORK_DIGEST_LAYOUT);
    tx.encode_into(&mut bytes);

    bytes
}

/// The transaction [`to_bytes`] wrote.
///
/// Whoever signs or submits the transaction checks its operations, so no op
/// data bound applies here.
pub fn from_bytes(bytes: &[u8]) -> Result<Ops, TxBytesError> {
    let (layout, canonical) = bytes.split_first().ok_or(TxBytesError::NoLayout)?;
    match *layout {
        FORK_DIGEST_LAYOUT => Ok(Ops::decode_all(canonical, &TxDecodeContext::UNBOUNDED)?),
        layout => Err(TxBytesError::UnknownLayout(layout)),
    }
}

#[cfg(test)]
mod tests;
