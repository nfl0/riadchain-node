#!/usr/bin/env python3
"""Collect dependency notices for the default native Riadchain node build."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
LICENSE_NAME = re.compile(
    r"(licen[cs]e|copying|copyright|notice|unlicense|third[-_]party[-_]notices?)"
    r"(?:[._-][a-z0-9.+_-]+)?", re.IGNORECASE,
)
NATIVE_TARGETS = {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"}


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def notice_files(pkg_dir, license_file):
    notices = {p.relative_to(pkg_dir) for p in pkg_dir.rglob("*")
               if p.is_file() and LICENSE_NAME.fullmatch(p.name)}
    if license_file:
        notices.add(Path(license_file))
    for relative in sorted(notices):
        path = pkg_dir / relative
        if not path.is_file() or not path.resolve().is_relative_to(pkg_dir):
            raise ValueError(f"invalid notice path in {pkg_dir.name}: {relative}")
        yield relative.as_posix(), path.read_bytes()


def node_dependencies(metadata):
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    workspace = set(metadata["workspace_members"])
    todo = [p for p in workspace if packages[p]["name"] == "riadchain-node"]
    if len(todo) != 1:
        raise ValueError("could not resolve the native riadchain-node package")
    seen = set()
    while todo:
        package_id = todo.pop()
        if package_id in seen:
            continue
        seen.add(package_id)
        package = packages[package_id]
        if package_id not in workspace:
            if package["source"] != CRATES_IO:
                raise ValueError(f"unreviewed dependency source: {package['name']}")
            yield package
        elif package["name"] not in {"riadchain-node", "riadchain-core"}:
            raise ValueError(f"unreviewed workspace dependency: {package['name']}")
        # Keep normal edges (including proc macros) and bundled native code
        # under those crates. Dev and build-only tools are not shipped.
        todo.extend(dep["pkg"] for dep in nodes[package_id]["deps"]
                    if any(kind["kind"] is None for kind in dep["dep_kinds"]))


def crate_notices(package, packages, directory):
    files = list(notice_files(directory, package["license_file"]))
    if files:
        return files
    name, version = package["name"], package["version"]
    if (name, version, package["license"]) == ("alloc-stdlib", "0.2.4", "BSD-3-Clause"):
        # This subcrate's crates.io archive omits its parent project's license.
        # The same text is in the verified alloc-no-stdlib 2.0.4 archive:
        # https://github.com/dropbox/rust-alloc-no-stdlib/blob/ae42d22078b98549e987d2f03d12df7b984fde47/LICENSE
        for other in packages:
            if (other["name"], other["version"]) == ("alloc-no-stdlib", "2.0.4"):
                sibling = Path(other["manifest_path"]).resolve().parent
                candidate = dict(notice_files(sibling, other["license_file"])).get("LICENSE")
                if candidate and hashlib.sha256(candidate).hexdigest() == (
                    "c0c56f26d9c051cac4d200c34c84e7ae9aaa853e01a982a1df08b09931e518ae"
                ):
                    return [("upstream LICENSE (also in alloc-no-stdlib 2.0.4)", candidate)]
    raise ValueError(f"no verified notice text for {name} {version}; review its source")


def collect(output, offline):
    version = run("rustc", "-vV")
    target = next(line.removeprefix("host: ") for line in version.splitlines()
                  if line.startswith("host: "))
    if target not in NATIVE_TARGETS:
        raise ValueError(f"unsupported native Rust host: {target}")
    args = ["cargo", "metadata", "--locked", "--format-version=1", "--filter-platform", target]
    if offline:
        args.append("--offline")
    metadata = json.loads(run(*args))
    packages = sorted(node_dependencies(metadata), key=lambda p: (p["name"], p["version"]))
    lock_hash = hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest()
    header = (
        f"Riadchain node third-party notices\nNative target: {target}\n"
        f"Cargo.lock SHA-256: {lock_hash}\n"
        "Resolved normal dependencies of the default native build; this can include\n"
        "unused components or alternate license texts from a dependency's source.\n"
        "See rust/COPYRIGHT-library.html for the statically linked Rust standard library.\n"
        "System libraries and OS packages are covered by their provider's notices.\n"
    )
    bundle = bytearray(header.encode())
    for package in packages:
        directory = Path(package["manifest_path"]).resolve().parent
        name, version = package["name"], package["version"]
        license_id = package["license"] or "see included notice text"
        bundle.extend(f"\n=== {name} {version} ({license_id}) ===\n".encode())
        for label, data in crate_notices(package, packages, directory):
            if not data.strip():
                raise ValueError(f"empty notice text: {name}/{label}")
            bundle.extend(f"\n--- {label} ---\n".encode())
            bundle.extend(data)
            if not data.endswith(b"\n"):
                bundle.extend(b"\n")

    rust_docs = Path(run("rustc", "--print", "sysroot")) / "share/doc/rust"
    std_copyright = rust_docs / "COPYRIGHT-library.html"
    std_licenses = rust_docs / "licenses"
    if not std_copyright.is_file() or not any(std_licenses.glob("*.txt")):
        raise ValueError("the native Rust toolchain does not include standard-library copyright files")
    output.mkdir(parents=True, exist_ok=True)
    rust_out = output / "rust"
    rust_out.mkdir()
    shutil.copyfile(std_copyright, rust_out / std_copyright.name)
    shutil.copytree(std_licenses, rust_out / "licenses", copy_function=shutil.copyfile)
    with (output / "THIRD-PARTY-NOTICES.txt").open("xb") as handle:
        handle.write(bundle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--offline", action="store_true", help="use only cached locked crates")
    options = parser.parse_args()
    try:
        collect(options.output_dir, options.offline)
    except (OSError, ValueError, KeyError, StopIteration, subprocess.CalledProcessError) as error:
        parser.exit(1, f"package notices: {error}\n")


if __name__ == "__main__":
    main()
