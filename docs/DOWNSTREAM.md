# Downstream integration

This repository is the authoritative source for the node, core and RPC schema.
Applications and appliance services should consume a reviewed revision, not
retain independently editable copies of these crates.

For Rust library consumers, use this repository with an exact 40-character
`rev` and commit the consumer's `Cargo.lock`. Do not track a floating branch:

```toml
riadchain-node = { git = "https://github.com/nfl0/riadchain-node", rev = "REPLACE_WITH_REVIEWED_FULL_COMMIT_SHA" }
```

For native-core FFI, WASM, CLI and container consumers, build from that same
pinned checkout or use a qualified release artifact with a verified digest.
Pin the schema used to generate client bindings to the same source revision.
Keep source repository, source revision, toolchain, schema hash and artifact
digests in the consumer's build provenance.

A pin update should change dependency resolution, generated bindings and
artifact references together, then run the consumer's SDK, appliance and
application compatibility tests. This repository's native tests cannot replace
those downstream integration checks.

Existing frozen browser/demo releases remain immutable until separately
qualified. New builds involving both this repository and application sources
must record both source revisions; a single former-monorepo SHA is no longer
sufficient provenance.

Public pull requests must not be given private repository access or deployment
credentials to run checks. Publication, signing and promotion belong in a
separate trusted-ref workflow after all required qualification gates pass.
