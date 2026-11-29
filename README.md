# Confidential Byzantine Reliable Broadcast

Rust implementation and experiment tools for *Let's Keep It a Secret:
Confidential Byzantine Reliable Broadcast*. CBRB uses full commitment
vectors and exact share verification. CBRB-H uses digest-based Bracha
dissemination and batched verification.

## Build and run

Requires Rust 1.88 or newer, CMake, and a C/C++ toolchain. Scripts use Bash
and Python 3.11 or newer.

```sh
cargo build --locked --release
cargo test --locked
./scripts/local_demo.sh cbrb-h
./scripts/local_demo.sh cbrb
```

The demo launches a localhost controller and seven node processes, verifies
that both designated readers deliver, and writes a JSON report in `data/`.

## Experiments

- `cargo bench --locked --bench crypto --bench crypto_batched` measures
  native cryptographic operations.
- `cargo bench --locked --bench e2e` measures complete in-process broadcasts.
- `python3 scripts/check_safety.py data/*.json` checks authorized delivery,
  agreement, and cleanup in controller reports.
- `python3 scripts/aggregate.py --glob 'data/*.json'` generates CSV summaries
  and PDF plots from controller reports. Requires matplotlib.
- [OMNeT++ setup](omnetpp/README.md) runs the symbolic network model.
- [GCP setup](deploy/gcp/README.md) provisions and runs a private, single-zone
  cluster.

## Node configuration

Generate a CA, node identities, and a controller signing key using
`controller generate-tls`. The config generator writes one JSON
configuration per process. Only the sender's configuration contains the
broadcast payload, and each participant receives its own TLS key.

A `node` validates peer identities with mutual TLS and verifies the
reader-set certificate using the pinned controller public key. The controller
is a trusted experiment coordinator. By default it releases the certificate
after every node signs a report of commitment adoption. Its HTTP control endpoints
belong on the isolated experiment network. Payload hashes are omitted from
reports by default and can be enabled for controlled tests.

For delayed-authorization experiments, set `checkpoint_path` on each
shareholder to a file in a private directory. The node saves its adopted
commitment and verified own share before reporting adoption. If all
shareholders have saved checkpoints, they can restart before authorization
with the same config while the sender stays offline. Keep the controller
running and use its `--auth-delay-ms` option to leave time for the restart.
Checkpoints are sealed when authorization begins to prevent replay of a
completed delivery. The localhost tests exercise this restart path.
