# Native packaging

These are build inputs, not pre-qualified release artifacts. This repository
does not install packages, publish images, configure storage or deploy nodes
automatically.

## Container

```sh
podman build -t localhost/riadchain-node:dev .
```

The Dockerfile builds locked Rust sources on Debian bookworm and ships only
`riadchaind` and `riadchain-cli` in the runtime. It does not need Bun, Node.js,
the appliance or any hosted Riadchain service. The template configuration has
placeholder values and cannot start a real chain without explicitly prepared
state, the correct genesis pin and protected RPC credentials. The native devnet
runner in the root README demonstrates disposable local setup and runtime tests.

## Debian package

`scripts/build-node-deb.sh` packages existing native binaries inside Debian 13
trixie, built against that release's libraries. It checks architecture, binary
versions and dynamic dependencies. It supports amd64 and arm64 inputs, but each
architecture needs its own build and runtime qualification. It requires the
matching native Rust toolchain and uses cached Cargo sources without networking.
The `Debian package qualification` workflow tests amd64 packaging in a trixie
container, inspects the archive and checks reproducibility without installing
or publishing it. It runs for relevant pull requests and can be started
manually.

Inside a matching Debian builder with Rust and the script's documented build
prerequisites:

```sh
# Populate the native Cargo cache for the build and the offline notice collector.
cargo fetch --locked --target "$(rustc -vV | sed -n 's/^host: //p')"
cargo build --locked --release -p riadchain-node --bin riadchaind --bin riadchain-cli
./scripts/build-node-deb.sh --binaries-dir target/release --output-dir target/debian
```

Do not feed the bookworm container binaries into the trixie package builder as
a substitute for its matching-release build. The packager never compiles,
installs or publishes, and refuses to overwrite an existing artifact filename.

The packaged systemd service requires a dedicated mounted data filesystem,
its pinned identity in `[storage]`, prepared credentials and configuration.
`packaging/debian/node.toml.example` contains placeholders, not operational
storage IDs. Inspect the service and lifecycle scripts before installation.
No storage formatting or installation is needed to inspect or build this source
candidate. Appliance service packaging and signed update delivery are downstream
concerns and are deliberately excluded.

## Notices in binary artifacts

The container ships the project's MIT license and generated dependency notices in
`/usr/local/share/doc/riadchain-node`; the Debian package ships them in
`/usr/share/doc/riadchain-node`. The generator records the native target and
lockfile fingerprint and includes the license and notice texts available in
the resolved default dependency sources, including embedded native libraries
such as AWS-LC and zstd, plus the Rust standard-library notices. Missing notice
text fails packaging instead of silently dropping a dependency. It never
invents a copyright holder from a crate's SPDX label.

These notices are not a dependency audit or release approval. Build-only tools
are not distributed; Debian system libraries use their distribution notices.
Review new or changed licenses, code-generation inputs, bundled native sources
and any base-image redistribution obligations for each public release.
