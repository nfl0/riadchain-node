# Riadchain node

The native daemon, operator CLI and deterministic execution core for private
Riadchain networks. This repository is independent of Riadchain's hosted
services, applications, wallet and optional appliance manager.

This is an initial source split, not a production release or an independent
security audit. Keep deployments private while qualifying the release on the
intended operating system and storage. See [source provenance](docs/SOURCE.md).

## Contents

- `rust/riadchain-core`: canonical encoding, cryptography and Charlie execution.
- `rust/riadchain-node`: `riadchaind`, `riadchain-cli` and network test tooling.
- `proto/riadchain.proto`: the authoritative Connect/protobuf RPC schema.
- `tests/fixtures`, selected `examples`/`dapps` contracts: test inputs only.
- `packaging`: native container and Debian service/package inputs.

No account with a hosted Riadchain service is required to build or run the node.
No live network identities, production state or deployment credentials are included.

The daemon and browser node execute ML-DSA-65 signed networks. `NetworkService`
serves node RPC. The protobuf schema still defines `NodeService` for existing
schema consumers. Charlie's `verify-sig` and `ecrecover` opcodes still support
secp256k1 for contract-level verification.

## Build

Use Linux, the checked-in Rust toolchain and lockfile. Native dependencies need a
C/C++ compiler, CMake, Make, Perl and pkg-config. Protobuf generation uses a
vendored `protoc`. On a Debian/Ubuntu build host these build prerequisites are
provided by `build-essential cmake perl pkg-config`. Install Rust through its
official rustup distribution, then:

```sh
cargo build --locked --release -p riadchain-node --bins
target/release/riadchaind --version
target/release/riadchain-cli --help
```

The supported runtime baseline for this initial split is Linux x86-64 with an
accessible, unified cgroup-v2 hierarchy. Guarded storage additionally uses
`findmnt`, and ZFS configurations use the ZFS userspace tools. Restricted
containers can compile the code but fail memory-admission checks during setup,
startup and tests. Do not disable those checks to make a test pass.

## Local setup

On a trusted machine, prepare two new private directories. This creates fresh
credentials; keep each machine's directory protected and transfer it only to
the intended peer. The second identity is reserved even for a standalone start.

```sh
umask 077
target/release/riadchain-cli init /absolute/path/node-a /absolute/path/reserved-node-b --standalone
```

For disposable local tests, add `--regtest` to a fresh standalone setup to
authenticate the 100 ms block interval in genesis. Ordinary private networks
use the ten-second interval. A running chain keeps its genesis mode.

Copy `packaging/node.toml` to a private directory **outside this checkout**.
Set `data_dir` to the first prepared directory and `network.genesis` to the full
96-character hex pin returned by `init`. Leave `peers = []` for the standalone
producer. Create a strong random RPC bearer token in the configured `rpc-token`
file with mode `0600`; for example, run `openssl rand -hex 32 > rpc-token` inside
that private directory with `umask 077`. Keep RPC listening on loopback unless
you have deliberately configured private access.

```sh
target/release/riadchain-cli --config /absolute/path/node.toml config check
target/release/riadchaind --config /absolute/path/node.toml
# In another terminal, using the same protected config and token:
target/release/riadchain-cli --config /absolute/path/node.toml status
target/release/riadchain-cli --config /absolute/path/node.toml healthcheck
```

Relative paths resolve against the configuration directory. Legacy runtime
environment overrides are rejected. Do not commit the generated directories,
genesis reports, tokens, backups or actual deployment configuration.
Before storing anything irreplaceable, make and verify an offline backup as
described in [backup and recovery](docs/OPERATIONS.md). Keep the original node
credentials separately; a backup does not contain signing seeds.

## Verify

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
```

The ignored `live_devnet` test requires two running native nodes. The retained
runner builds the production Dockerfile, extracts matching setup binaries from
that exact image, and creates disposable local identities. It requires Podman,
podman-compose, jq, Cargo and a working cgroup-v2 runtime:

```sh
./rust/riadchain-node/devnet/devnet.sh start
./rust/riadchain-node/devnet/devnet.sh test
./rust/riadchain-node/devnet/devnet.sh stop
```

The runner stores local state in `.tmp/network-devnet`. `clean` deletes that
devnet's state and identities; it is not an ordinary stop command.

The `Native checks` workflow runs format, Clippy, native tests and release build
on pushes to `main` and on pull requests. A manual dispatch or a tag beginning
with `v` also runs the container devnet. If startup fails, use the runner's
`diagnostics` command to inspect the running image and cgroup visibility.
A passing native job alone does not qualify a runtime image, a Debian package
or production deployment. There is no automatic artifact publication.

## Packaging and downstream consumers

See [packaging](packaging/README.md) for the source-only container and Debian
inputs, and [downstream integration](docs/DOWNSTREAM.md) for exact revision pins.
The appliance, SDK, web/browser applications and their compatibility checks are
maintained separately. The node/core sources and RPC schema have one source of
truth here; do not maintain another editable copy downstream.

## License

The existing MIT license and crate license notices are preserved. See [LICENSE](LICENSE).

See [contributing](CONTRIBUTING.md), [private vulnerability reporting](SECURITY.md),
and the [release checklist](docs/RELEASING.md) before preparing a public release.
