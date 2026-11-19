# Source provenance

This initial standalone source candidate was extracted from
`nfl0/riadchain` at commit `4b6f6b2d7db60563729b6c19e1b717596fac7e86`.
It contains no Git history from that repository. The extraction was explicit
and allowlisted, rather than a copy of the full working tree.

`extraction-manifest.json` records the original Git blob IDs and SHA-256 hashes
of the 137 selected upstream files. Those are **upstream** hashes, not a promise
that future revisions remain byte-identical. At extraction, production Rust,
protobuf and test/contract fixtures were unchanged. Integration-only changes:

- A two-member workspace, new repository metadata and a reduced lockfile.
- Explicit `publish.workspace = true` for the node, inheriting `publish = false`.
- Removal of test-profile overrides for absent appliance-only dependencies.
- Devnet test invocation uses Cargo directly instead of private monorepo CI
  artifact helpers. Image identity checks and runtime behavior are unchanged.
- Standalone documentation, ignore rules and minimal read-only CI.

The selected contract files retain their original paths solely so existing
compile-time test includes continue to work. Entire application directories,
private deployment data, build artifacts and generated identities were not
exported. The upstream license notices are retained unchanged.

The initial native build succeeded during extraction. Runtime setup and some
tests in the extraction container were blocked by its inaccessible cgroup-v2
mount namespace. That limitation is not a passing runtime qualification.
Re-run all gates on an appropriate Linux host before making a release.
