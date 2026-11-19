# Release checklist

The standalone node can be released as source without publishing a container,
Debian package, network state, or deployment configuration. A passing native
build is not, by itself, a release approval.

## Before making the source public

- [ ] Record the exact Git commit and tree, inspect all branches and tags, and
  verify the [source boundary](SOURCE.md) and license notices. Confirm rights to
  publish the selected fixtures and any third-party material; review authors'
  public commit metadata. Do not import the private monorepo's Git history.
- [ ] Export the approved tree from Git, not from a working directory. Scan
  both the exported files and every ref that will become visible with a
  pinned, offline secret scanner. Review findings without printing values.
  Inspect fixtures, examples, config and comments for live identities,
  private URLs or addresses, personal data, and private dependency links.
- [ ] Review retained CI runs, logs and artifacts, GitHub releases, and issue
  and pull-request content for anything private. GitHub makes
  [Actions history and logs visible](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility)
  after a private-to-public change. If there is doubt about retained
  history, release a fresh repository from the approved export instead.
- [ ] Retire any previously exposed credentials and confirm rotation with the
  credential owner. Never treat deletion or a clean scan as evidence of
  revocation. Keep release credentials and private-repo access out of
  public workflows, including those triggered by pull requests from forks.
- [ ] On an independent Linux host with working cgroup v2, run the locked
  native checks and start, test and stop a disposable two-node devnet built
  from the exact release commit. Do not bypass memory or storage guards.
- [ ] Get explicit maintainer approval for the visibility change. Once
  public, enable and verify private vulnerability reporting, review branch
  protection and workflow permissions, and verify anonymous clone and
  source build. Reverting visibility cannot recall copies already made.

## Before distributing binaries

- [ ] Generate third-party license notices for the actual release features,
  platforms and native components; verify the notices are in the shipped
  archives, images or packages. A Cargo license declaration or SBOM alone
  does not satisfy redistribution obligations.
- [ ] Qualify the exact container image with the two-node runtime test. In a
  disposable matching Debian VM, also verify package metadata, notices,
  install/start and stop/remove behavior for each supported architecture.
- [ ] Record source revision, locked dependency resolution, toolchain,
  platform, artifact digests and qualification results. Publish artifacts
  separately from source, from a trusted, reviewed ref. Use
  [exact downstream pins](DOWNSTREAM.md).
