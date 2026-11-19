FROM rust:1.97.1-bookworm AS chef

# Keep dependency compilation in a source-independent layer that CI can export
# through BuildKit's cache. The tool is build-only and never enters the runtime.
RUN cargo install --locked --version 0.1.78 cargo-chef

WORKDIR /src

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
# Discover every workspace target without maintaining a second manifest list.
# Only recipe/manifests leave this stage; unrelated source edits do not change them.
COPY rust ./rust
RUN cargo chef prepare --recipe-path recipe.json \
  && mkdir /workspace-manifests \
  && find rust -name Cargo.toml -exec cp --parents {} /workspace-manifests/ \;

FROM chef AS builder
RUN apt-get update \
  && apt-get install -y --no-install-recommends build-essential cmake perl pkg-config python3 \
  && rm -rf /var/lib/apt/lists/*
COPY --from=planner /src/recipe.json ./recipe.json
RUN cargo chef cook --locked --release -p riadchain-node --bins --recipe-path recipe.json
# Restore original versions after cargo-chef's normalized skeleton manifests.
COPY --from=planner /workspace-manifests/ ./
COPY Cargo.toml Cargo.lock ./
COPY rust/riadchain-core/src ./rust/riadchain-core/src
COPY rust/riadchain-node/src ./rust/riadchain-node/src
COPY rust/riadchain-node/build.rs ./rust/riadchain-node/build.rs
COPY proto ./proto
RUN cargo build --locked --release -p riadchain-node --bins
COPY scripts/package-notices.py ./scripts/
RUN python3 scripts/package-notices.py --output-dir /src/package-docs

FROM debian:bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates gosu \
  && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 1000 riadchain \
  && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin riadchain

COPY --from=builder --chown=1000:1000 /src/target/release/riadchaind /usr/local/bin/riadchaind
COPY --from=builder --chown=1000:1000 /src/target/release/riadchain-cli /usr/local/bin/riadchain-cli
COPY LICENSE /usr/local/share/doc/riadchain-node/LICENSE
COPY --from=builder /src/package-docs/ /usr/local/share/doc/riadchain-node/
COPY --chown=1000:1000 packaging/node.toml /etc/riadchain/node.toml
COPY packaging/volume-init.sh /usr/local/bin/riadchain-volume-init
RUN mkdir -p /var/lib/riadchain /etc/riadchain \
  && chown -R 1000:1000 /var/lib/riadchain /etc/riadchain \
  && chmod 0755 /usr/local/bin/riadchain-volume-init \
  && /usr/local/bin/riadchaind --version \
  && /usr/local/bin/riadchain-cli --version

EXPOSE 8545
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=6 \
  CMD ["/usr/local/bin/riadchain-cli", "--config", "/etc/riadchain/node.toml", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/riadchain-volume-init"]
CMD ["--config", "/etc/riadchain/node.toml"]
