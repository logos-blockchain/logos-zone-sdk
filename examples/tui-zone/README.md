# TUI Zone

A terminal sequencer for a single-sequencer Zone. Each line you type is
published as an inscription on the Zone's channel, and the sequencer shows
which of its inscriptions are published and which are finalized.

It is the code of the
[Inscribe data on-chain using the Zone SDK](https://docs.logos.co/blockchain/zone-sdk/inscribe-data-on-chain-using-zone-sdk)
tutorial.

## Layout

- `src/`: the complete sequencer, built with the rest of the workspace.
- `tutorial/`: the tutorial's starting point. `tutorial/lib.rs` and
  `tutorial/state.rs` replace `src/lib.rs` and `src/state.rs` with the parts
  the tutorial walks through left out.

To follow the tutorial, start from the skeleton:

```sh
cp examples/tui-zone/tutorial/lib.rs examples/tui-zone/src/lib.rs
cp examples/tui-zone/tutorial/state.rs examples/tui-zone/src/state.rs
```

`git checkout examples/tui-zone/src` restores the complete version.

## Run

You need a Logos Blockchain node reachable over HTTP, and a funded key in its
wallet to pay each inscription's fee. Pass that key's ZK public key as
`--funding-pk`:

```sh
cargo run -p logos-blockchain-tui-zone --bin tui-sequencer -- \
  --node-url http://localhost:8080 \
  --funding-pk <FUNDING_KEY>
```

- `--node-url` defaults to `http://localhost:8080`.
- `--key-path` names the sequencer's signing key file, `sequencer.key` by
  default. It is created on the first run, and its public key is the channel
  ID.
- `NODE_URL`, `KEY_PATH` and `FUNDING_PK` can be set instead of the options.

Logs go to `logs/tui-zone.log` in the working directory.
