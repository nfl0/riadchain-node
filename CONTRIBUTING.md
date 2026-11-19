# Contributing

This repository owns the node, deterministic core and RPC schema. Work on
applications, appliance services and deployments belongs in their respective
repositories. Use only synthetic state, credentials and network configuration
in test fixtures. Keep runtime state and configuration outside your checkout.

Follow the [build requirements](README.md#build) and run the
[native checks](README.md#verify) before opening a pull request. For runtime
changes, test on Linux with accessible cgroup v2 and include a short note on
what you verified. Do not disable a guard to get tests passing. For changes to
RPC or on-disk data, call out compatibility or migration effects explicitly.

Use [private reporting](SECURITY.md) for potential vulnerabilities. See the
[release checklist](docs/RELEASING.md) for publication requirements.
