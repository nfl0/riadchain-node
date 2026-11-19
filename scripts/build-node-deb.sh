#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEMPLATES="$ROOT/packaging/debian"
binaries_dir=""
output_dir=""
revision="1"
target_release="trixie"

usage() {
  cat <<'HELP'
Usage: scripts/build-node-deb.sh --binaries-dir DIR --output-dir DIR [options]

Package existing riadchaind and riadchain-cli Linux binaries; never compiles,
installs, formats storage or publishes a repository. Run inside Debian 13 (trixie)
with native binaries built against that Debian release's libraries.

Options:
  --binaries-dir DIR      Directory containing both native executables (required)
  --output-dir DIR        Destination for the immutable .deb artifact (required)
  --revision NUMBER       Debian packaging revision, positive integer (default: 1)
  --target-release NAME   Require this Debian builder codename (default: trixie)
  -h, --help              Show this help

Build tools: bash, Python 3.11+, binutils, dpkg-dev, coreutils, Cargo and rustc.
The native Rust toolchain and locked dependency sources must be cached beforehand.
Version comes from rust/riadchain-node/Cargo.toml; both binaries must match it.
Dynamic library requirements are resolved by dpkg-shlibdeps in the builder.
An existing version/revision/release/architecture filename is never overwritten.
SOURCE_DATE_EPOCH defaults to 0 for reproducible package metadata timestamps.
HELP
}

fail() { printf 'node package: %s\n' "$*" >&2; exit 1; }
value() { [[ $# -ge 2 && -n "$2" ]] || fail "$1 requires a value"; }
while (($#)); do
  case "$1" in
    --binaries-dir) value "$@"; binaries_dir="$2"; shift 2 ;;
    --output-dir) value "$@"; output_dir="$2"; shift 2 ;;
    --revision) value "$@"; revision="$2"; shift 2 ;;
    --target-release) value "$@"; target_release="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown option: $1" ;;
  esac
done
[[ -n "$binaries_dir" && -n "$output_dir" ]] || { usage >&2; exit 2; }
[[ "$revision" =~ ^[1-9][0-9]*$ ]] || fail 'revision must be a positive integer'
[[ "$target_release" =~ ^[a-z][a-z0-9]*$ ]] || fail 'invalid Debian release codename'
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
[[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]] || fail 'SOURCE_DATE_EPOCH must be a nonnegative integer'
export LC_ALL=C

for tool in python3 cargo rustc readelf dpkg-deb dpkg-shlibdeps dpkg-architecture timeout; do
  command -v "$tool" >/dev/null || fail "missing build tool: $tool"
done
[[ -f /etc/os-release ]] || fail 'Debian builder identification is missing'
# This root-owned standard OS file identifies the build environment, not user input.
source /etc/os-release
[[ "${ID:-}" == debian && "${VERSION_CODENAME:-}" == "$target_release" ]] || \
  fail "build inside Debian $target_release; other hosts cannot qualify its library dependencies"
architecture="$(dpkg-architecture -qDEB_HOST_ARCH)"
case "$architecture" in
  amd64) machine='Advanced Micro Devices X86-64' ;;
  arm64) machine='AArch64' ;;
  *) fail "unsupported native architecture: $architecture" ;;
esac
version="$(python3 - "$ROOT/rust/riadchain-node/Cargo.toml" <<'PY'
import re, sys, tomllib
with open(sys.argv[1], 'rb') as manifest:
    version = tomllib.load(manifest)['package']['version']
if not isinstance(version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
    raise SystemExit('node package: expected numeric major.minor.patch Cargo package version')
print(version)
PY
)"
[[ -d "$binaries_dir" ]] || fail 'binaries directory does not exist'
binaries_dir="$(cd "$binaries_dir" && pwd)"
mkdir -p -- "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"
work="$(mktemp -d "$output_dir/.riadchain-deb.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
package="$work/debian/riadchain-node"
install -d -m 0755 "$package/DEBIAN" "$package/usr/bin" \
  "$package/usr/lib/systemd/system" "$package/usr/share/riadchain" \
  "$package/usr/share/doc/riadchain-node" "$work/debian"
chmod 0755 "$package"
for binary in riadchaind riadchain-cli; do
  source_binary="$binaries_dir/$binary"
  [[ -f "$source_binary" && -x "$source_binary" && ! -L "$source_binary" ]] || \
    fail "$binary must be a regular executable"
  file="$package/usr/bin/$binary"
  install -m 0755 "$source_binary" "$file"
  # Check exactly the staged bytes, even if another build replaces source output.
  header="$(readelf --file-header "$file")" || fail "$binary is not a readable ELF executable"
  [[ "$header" =~ Class:[[:space:]]+ELF64 ]] || fail "$binary must be a 64-bit ELF executable"
  [[ "$header" == *"2's complement, little endian"* ]] || fail "$binary must be little endian"
  [[ "$header" == *"Machine:"*"$machine"* ]] || fail "$binary does not match builder architecture $architecture"
  actual="$(timeout 5s "$file" --version)" || fail "$binary cannot report its version on the builder"
  [[ "$actual" == "$binary $version" ]] || fail "$binary does not match Cargo version $version"
done
install -m 0644 "$TEMPLATES/riadchaind.service" "$package/usr/lib/systemd/system/riadchaind.service"
install -m 0644 "$TEMPLATES/node.toml.example" "$package/usr/share/riadchain/node.toml.example"
install -m 0644 "$ROOT/LICENSE" "$package/usr/share/doc/riadchain-node/copyright"
python3 "$ROOT/scripts/package-notices.py" --offline \
  --output-dir "$package/usr/share/doc/riadchain-node"
for script in postinst prerm postrm; do
  install -m 0755 "$TEMPLATES/$script" "$package/DEBIAN/$script"
done
# dpkg-shlibdeps uses this source-package context and the Debian builder's symbols.
cat > "$work/debian/control" <<CONTROL
Source: riadchain-node
Section: net
Priority: optional
Maintainer: Riadchain contributors <noreply@riadchain.com>

Package: riadchain-node
Architecture: $architecture
Description: Riadchain private-network daemon and operator tools
CONTROL
shlibs="$(cd "$work" && dpkg-shlibdeps -O \
  -e debian/riadchain-node/usr/bin/riadchaind -e debian/riadchain-node/usr/bin/riadchain-cli)"
dynamic_depends="$(printf '%s\n' "$shlibs" | sed -n 's/^shlibs:Depends=//p')"
depends='systemd (>= 252), util-linux (>= 2.41), udev, ca-certificates, adduser'
[[ -z "$dynamic_depends" ]] || depends+=", $dynamic_depends"
package_version="$version-$revision~$target_release"
cat > "$package/DEBIAN/control" <<CONTROL
Package: riadchain-node
Version: $package_version
Architecture: $architecture
Maintainer: Riadchain contributors <noreply@riadchain.com>
Section: net
Priority: optional
Depends: $depends
Suggests: zfsutils-linux
Homepage: https://riadchain.com/
Description: Riadchain private-network daemon and operator tools
 Native daemon and CLI for trusted private networks with local FILE archives.
 Requires dedicated ZFS or ext4 storage, signed genesis and credentials.
 Installation never initializes storage, enables or starts the service.
CONTROL
filename="riadchain-node_${package_version}_${architecture}.deb"
candidate="$work/$filename"
dpkg-deb --root-owner-group --build "$package" "$candidate"
destination="$output_dir/$filename"
# Hard-link publication is atomic and cannot overwrite a concurrent build.
if ! ln -- "$candidate" "$destination" 2>/dev/null; then
  [[ -f "$destination" && ! -L "$destination" ]] && cmp -s -- "$candidate" "$destination" || \
    fail "artifact already exists with different bytes: $filename; increase --revision"
fi
printf 'Debian package ready: %s\n' "$destination"
