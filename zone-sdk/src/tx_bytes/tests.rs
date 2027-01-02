use lb_core::mantle::{
    Op,
    ops::channel::{ChannelId, MsgId},
    traits::Hashable as _,
};

use super::*;
use crate::test_support::{FORK_DIGEST, inscribe_op};

/// The bytes of [`fixture`], frozen: the layout byte, then the canonical
/// bytes of the fork digest and the inscription.
const FIXTURE_BYTES: &str = "\
    00\
    1111111111111111111111111111111111111111111111111111111111111111\
    01\
    11\
    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
    05000000\
    68656c6c6f\
    bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
    3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da290000";

fn fixture() -> Ops {
    Ops::new(
        FORK_DIGEST,
        [Op::ChannelInscribe(inscribe_op(
            ChannelId::from([0xAA; 32]),
            MsgId::from([0xBB; 32]),
            b"hello",
        ))],
    )
}

#[test]
fn a_transaction_round_trips() {
    let tx = fixture();

    let decoded = from_bytes(&to_bytes(&tx)).expect("the bytes decode");

    assert_eq!(decoded, tx);
    assert_eq!(decoded.hash(), tx.hash());
}

#[test]
fn the_bytes_are_frozen() {
    assert_eq!(hex::encode(to_bytes(&fixture())), FIXTURE_BYTES);
    assert_eq!(
        from_bytes(&hex::decode(FIXTURE_BYTES).expect("the fixture is hex"))
            .expect("the fixture decodes"),
        fixture()
    );
}

#[test]
fn no_bytes_are_not_a_transaction() {
    assert!(matches!(from_bytes(&[]), Err(TxBytesError::NoLayout)));
}

#[test]
fn an_unknown_layout_is_refused() {
    let mut bytes = to_bytes(&fixture());
    bytes[0] = 1;

    assert!(matches!(
        from_bytes(&bytes),
        Err(TxBytesError::UnknownLayout(1))
    ));
}

#[test]
fn bytes_that_are_not_a_transaction_are_an_error() {
    let mut bytes = to_bytes(&fixture());
    bytes.truncate(bytes.len() - 1);

    assert!(matches!(from_bytes(&bytes), Err(TxBytesError::Decode(_))));
}
