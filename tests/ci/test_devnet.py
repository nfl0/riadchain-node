"""Run the real shell entry point in isolated fixtures, never a live network.

Mock only external commands. In particular, do not extract shell functions into
another script: that changes $0 and can hide workspace/path regressions.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
IMAGE = "sha256:" + "a" * 64
GENESIS = "b" * 96
MOCK = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["MOCK_RECORD"], "a") as output:
    output.write(json.dumps({"command": name, "args": args,
        "image": os.environ.get("RIADCHAIN_DEVNET_IMAGE"),
        "validator": os.environ.get("RIADCHAIN_VALIDATOR_RPC"),
        "backup": os.environ.get("RIADCHAIN_BACKUP_RPC"),
        "genesis": os.environ.get("RIADCHAIN_DEVNET_GENESIS_HASH"),
        "token": os.environ.get("RIADCHAIN_NODE_AUTH_TOKEN")}) + "\n")
if name == "cargo":
    sys.exit(int(os.environ.get("MOCK_CARGO_EXIT", "0")))
if name == "podman-compose":
    sys.exit(int(os.environ.get("MOCK_COMPOSE_EXIT", "0")))
if name == "jq":
    value = json.loads(pathlib.Path(args[-1]).read_text())
    query = args[-2]
    result = value["genesis"] if ".genesis" in query else value["accounts"][int(query[-2])]
    print(result)
elif name == "riadchain-cli":
    assert args[0] == "init", args
    pathlib.Path(args[1]).mkdir()
    pathlib.Path(args[2]).mkdir()
    print(json.dumps({"genesis": "b" * 96, "accounts": ["owner-a", "owner-b"]}))
elif name == "podman":
    image = "sha256:" + "a" * 64
    if args[0] == "image":
        print(os.environ.get("MOCK_TAG_IMAGE", image))
    elif args[0] == "inspect":
        if args[args.index("--format") + 1] == "{{.State.Running}}":
            print("false" if os.environ.get("MOCK_STOPPED") == args[-1] else "true")
            sys.exit(0)
        if "State.Running" in " ".join(args):
            actual = os.environ.get("MOCK_BACKUP_IMAGE", image) if args[-1].endswith("backup") else image
            running = "false" if os.environ.get("MOCK_STOPPED") == args[-1] else "true"
            print(actual, running)
        else:
            print("fixture-container running exit=0 image=" + image)
    elif args[0] == "container" and args[1] == "exists":
        sys.exit(1 if os.environ.get("MOCK_MISSING_CONTAINERS") else 0)
    elif args[0] == "build":
        pathlib.Path(args[args.index("--iidfile") + 1]).write_text(image + "\n")
    elif args[0] == "create":
        assert args == ["create", image], args
        print("fixture-extract-container")
    elif args[0] == "cp":
        pathlib.Path(args[-1]).write_bytes(pathlib.Path(os.environ["MOCK_EXECUTABLE"]).read_bytes())
    elif args[0] == "exec":
        if args[-1] == "healthcheck" and os.environ.get("MOCK_HEALTH_EXIT"):
            sys.exit(int(os.environ["MOCK_HEALTH_EXIT"]))
        if args[-1] == "status":
            print("{}")
'''


class DevnetRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="riadchain-devnet-test-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.workspace = self.base / "workspace with spaces"
        self.script = self.workspace / "rust/riadchain-node/devnet/devnet.sh"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "rust/riadchain-node/devnet/devnet.sh", self.script)
        self.script.chmod(0o755)
        (self.script.parent / "podman-compose.yml").write_text("services: {}\n")
        (self.workspace / "Cargo.toml").write_text("[workspace]\n")
        (self.workspace / "Dockerfile").write_text("FROM scratch\n")
        self.fixture = self.workspace / ".tmp/network-devnet"
        self.record = self.base / "commands.jsonl"
        mock_dir = self.base / "bin"
        mock_dir.mkdir()
        mock = mock_dir / "mock"
        mock.write_text(MOCK)
        mock.chmod(0o755)
        for command in ["podman", "podman-compose", "cargo", "jq"]:
            shutil.copyfile(mock, mock_dir / command)
            (mock_dir / command).chmod(0o755)
        # Deliberately avoid inheriting any developer's live devnet settings.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("RIADCHAIN_")}
        self.env.update(PATH=str(mock_dir) + os.pathsep + os.environ["PATH"],
                        MOCK_RECORD=str(self.record), MOCK_EXECUTABLE=str(mock))

    def run_script(self, command, **environment):
        return subprocess.run([str(self.script), command], cwd=self.base,
                              env=self.env | environment, text=True,
                              capture_output=True, timeout=10)

    def commands(self):
        return [json.loads(line) for line in self.record.read_text().splitlines()] if self.record.exists() else []

    def prepared(self):
        self.fixture.mkdir(parents=True)
        (self.fixture / "network.json").write_text(json.dumps({"genesis": GENESIS, "accounts": ["owner-a", "owner-b"]}))
        (self.fixture / "rpc-token").write_text("fixture-token\n")
        (self.fixture / "runtime-image.id").write_text(IMAGE + "\n")

    def test_real_entry_point_uses_workspace_and_preserves_test_failure(self):
        self.prepared()
        result = self.run_script("test", MOCK_CARGO_EXIT="17")
        self.assertEqual(result.returncode, 17, result.stderr)
        cargo, = [row for row in self.commands() if row["command"] == "cargo"]
        self.assertEqual(cargo["args"], ["test", "--locked", "--manifest-path", str(self.workspace / "Cargo.toml"),
                                        "-p", "riadchain-node", "--test", "live_devnet", "--", "--ignored", "--nocapture"])
        self.assertEqual(cargo["validator"], "http://127.0.0.1:19545")
        self.assertEqual(cargo["backup"], "http://127.0.0.1:19546")
        self.assertEqual(cargo["genesis"], GENESIS)
        self.assertEqual(cargo["token"], "fixture-token")

    def test_custom_ports_are_used(self):
        self.prepared()
        result = self.run_script("test", RIADCHAIN_VALIDATOR_RPC_PORT="20545", RIADCHAIN_BACKUP_RPC_PORT="20546")
        self.assertEqual(result.returncode, 0, result.stderr)
        cargo, = [row for row in self.commands() if row["command"] == "cargo"]
        self.assertEqual(cargo["validator"], "http://127.0.0.1:20545")
        self.assertEqual(cargo["backup"], "http://127.0.0.1:20546")

    def test_invalid_or_duplicate_ports_fail_before_external_commands(self):
        for port in ["0", "65536", "not-a-port", "19546", "0000001"]:
            with self.subTest(port=port):
                result = self.run_script("start", RIADCHAIN_VALIDATOR_RPC_PORT=port)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.commands(), [])

    def test_missing_successful_start_fails_before_cargo(self):
        result = self.run_script("test")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("run start first", result.stderr)
        self.assertEqual(self.commands(), [])

    def test_changed_image_or_stopped_container_never_runs_tests(self):
        self.prepared()
        for environment in [{"MOCK_BACKUP_IMAGE": "sha256:" + "c" * 64},
                            {"MOCK_STOPPED": "riadchain-backup"}]:
            with self.subTest(environment=environment):
                result = self.run_script("test", **environment)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not running the selected devnet image", result.stderr)
                self.assertFalse(any(row["command"] == "cargo" for row in self.commands()))

    def test_unhealthy_nodes_never_run_tests(self):
        self.prepared()
        result = self.run_script("test", MOCK_HEALTH_EXIT="23")
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertFalse(any(row["command"] == "cargo" for row in self.commands()))

    def test_start_records_only_the_immutable_running_image(self):
        result = self.run_script("start", RIADCHAIN_DEVNET_IMAGE_ID=IMAGE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.fixture / "runtime-image.id").read_text(), IMAGE + "\n")
        compose, = [row for row in self.commands() if row["command"] == "podman-compose" and "up" in row["args"]]
        self.assertEqual(compose["image"], IMAGE)
        self.assertEqual((self.fixture / "rpc-token").stat().st_mode & 0o777, 0o600)
        self.assertFalse(any(self.fixture.glob("runtime-build.*")))

    def test_compose_disables_pods_with_ubuntu_noble_boolean_parser(self):
        result = self.run_script("start", RIADCHAIN_DEVNET_IMAGE_ID=IMAGE)
        self.assertEqual(result.returncode, 0, result.stderr)
        compose, = [row for row in self.commands() if row["command"] == "podman-compose" and "up" in row["args"]]
        # Official v1.0.6 _init_global_parser uses type=bool, not a text-to-bool
        # converter. Both "false" and "0" incorrectly enable pods on Ubuntu 24.04.
        # https://github.com/containers/podman-compose/blob/v1.0.6/podman_compose.py
        parser = argparse.ArgumentParser(add_help=False)
        parser.add_argument("--in-pod", type=bool, default=False)
        parsed, _ = parser.parse_known_args(compose["args"])
        self.assertFalse(parsed.in_pod)
        self.assertIn("--in-pod=", compose["args"])
        compose_source = (ROOT / "rust/riadchain-node/devnet/podman-compose.yml").read_text()
        self.assertIn("x-podman:\n  in_pod: false\n", compose_source)
        self.assertEqual(compose_source.count("userns_mode: keep-id:uid=1000,gid=1000"), 2)

    def test_missing_provider_does_not_select_an_ambiguous_wrapper(self):
        mock_dir = Path(self.env["PATH"].split(os.pathsep)[0])
        (mock_dir / "podman-compose").unlink()
        for name in ["sh", "dirname"]:
            (mock_dir / name).symlink_to(shutil.which(name))
        result = self.run_script("status", PATH=str(mock_dir))
        self.assertEqual(result.returncode, 127, result.stderr)
        self.assertIn("requires the podman-compose provider", result.stderr)
        self.assertEqual(self.commands(), [])

    def test_diagnostics_skip_containers_that_were_never_created(self):
        result = self.run_script("diagnostics", MOCK_MISSING_CONTAINERS="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        commands = self.commands()
        info, = [row for row in commands if row["args"][0] == "info"]
        self.assertIn(".Host.CgroupsVersion", info["args"][-1])
        self.assertFalse(any(row["args"][0] in ["inspect", "logs", "exec"] for row in commands))
        self.assertEqual(result.stdout.count("was not created"), 2)

    def test_diagnostics_do_not_exec_into_stopped_containers(self):
        result = self.run_script("diagnostics", MOCK_STOPPED="riadchain-backup")
        self.assertEqual(result.returncode, 0, result.stderr)
        execs = [row["args"][1] for row in self.commands() if row["args"][0] == "exec"]
        self.assertEqual(execs, ["riadchain-validator"])

    def test_build_route_records_its_exact_image(self):
        result = self.run_script("start")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.fixture / "runtime-image.id").read_text(), IMAGE + "\n")
        build, = [row for row in self.commands() if row["command"] == "podman" and row["args"][0] == "build"]
        self.assertEqual(build["args"][-1], str(self.workspace))

    def test_invalid_prebuilt_image_is_rejected_before_extract_or_init(self):
        result = self.run_script("start", RIADCHAIN_DEVNET_IMAGE_ID="latest")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("full sha256", result.stderr)
        self.assertFalse((self.fixture / "runtime-image.id").exists())
        self.assertEqual(self.commands(), [])

    def test_prebuilt_tag_mismatch_is_rejected_before_extract_or_init(self):
        result = self.run_script("start", RIADCHAIN_DEVNET_IMAGE_ID=IMAGE, MOCK_TAG_IMAGE="sha256:" + "c" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match", result.stderr)
        self.assertFalse((self.fixture / "runtime-image.id").exists())
        self.assertFalse(any(row["args"][0] in ["create", "init"] for row in self.commands()))

    def test_start_does_not_replace_orphaned_identities(self):
        (self.fixture / "validator").mkdir(parents=True)
        sentinel = self.fixture / "validator/do-not-replace"
        sentinel.write_text("original identity")
        result = self.run_script("start", RIADCHAIN_DEVNET_IMAGE_ID=IMAGE)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("identities exist", result.stderr)
        self.assertEqual(sentinel.read_text(), "original identity")
        self.assertFalse((self.fixture / "runtime-image.id").exists())

    def test_failed_start_preserves_prepared_state_without_claiming_qualification(self):
        result = self.run_script("start", RIADCHAIN_DEVNET_IMAGE_ID=IMAGE, MOCK_COMPOSE_EXIT="42")
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertTrue((self.fixture / "network.json").is_file())
        self.assertTrue((self.fixture / "validator").is_dir())
        self.assertFalse((self.fixture / "runtime-image.id").exists())


if __name__ == "__main__":
    unittest.main()
