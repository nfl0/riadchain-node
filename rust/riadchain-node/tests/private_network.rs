#![cfg(not(target_arch = "wasm32"))]

use serde_json::Value;
use std::fs::{self, File};
use std::io::Read;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::{NamedTempFile, TempDir};

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_LOG_BYTES: u64 = 64 * 1024;

struct Process {
    child: Child,
    stdout: NamedTempFile,
    stderr: NamedTempFile,
}

impl Process {
    fn spawn(workspace: &Path, command: &mut Command) -> Self {
        let stdout = NamedTempFile::new_in(workspace).unwrap();
        let stderr = NamedTempFile::new_in(workspace).unwrap();
        let child = command
            .current_dir(workspace)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout.reopen().unwrap()))
            .stderr(Stdio::from(stderr.reopen().unwrap()))
            .spawn()
            .unwrap();
        Self {
            child,
            stdout,
            stderr,
        }
    }

    fn read_log(file: &NamedTempFile) -> String {
        let mut output = Vec::new();
        File::open(file.path())
            .unwrap()
            .take(MAX_LOG_BYTES)
            .read_to_end(&mut output)
            .unwrap();
        String::from_utf8_lossy(&output).into_owned()
    }

    fn logs(&self) -> String {
        format!(
            "stdout:\n{}\nstderr:\n{}",
            Self::read_log(&self.stdout),
            Self::read_log(&self.stderr)
        )
    }

    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "process timed out\n{}",
                self.logs()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn readiness(&mut self) -> Value {
        self.wait_event(|value| value.get("listen").is_some())
    }

    fn wait_event(&mut self, matches: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(value) = self.events().find(&matches) {
                return value;
            }
            assert!(
                self.child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "server did not report the expected event\n{}",
                self.logs()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn events(&self) -> impl Iterator<Item = Value> {
        Self::read_log(&self.stdout)
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect::<Vec<_>>()
            .into_iter()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

fn prototype() -> Command {
    Command::new(env!("CARGO_BIN_EXE_riadchain-network-lab"))
}

fn checked(workspace: &Path, command: &mut Command) -> Value {
    let mut process = Process::spawn(workspace, command);
    assert!(process.wait().success(), "{}", process.logs());
    serde_json::from_str(&Process::read_log(&process.stdout))
        .unwrap_or_else(|error| panic!("invalid JSON report: {error}\n{}", process.logs()))
}

fn status(workspace: &Path, node: &Path) -> Value {
    checked(workspace, prototype().arg("status").arg(node))
}

fn serve(workspace: &Path, node: &Path) -> (Process, Value, SocketAddr) {
    let mut command = prototype();
    command.arg("serve").arg(node).arg("127.0.0.1:0");
    let mut process = Process::spawn(workspace, &mut command);
    let report = process.readiness();
    let address: SocketAddr = field(&report, "listen").parse().unwrap();
    assert!(address.ip().is_loopback() && address.port() != 0);
    (process, report, address)
}

fn sync(workspace: &Path, node: &Path, peer: SocketAddr) -> Value {
    checked(
        workspace,
        prototype().arg("sync").arg(node).arg(peer.to_string()),
    )
}

fn run_node(workspace: &Path, node: &Path, peer: SocketAddr) -> Process {
    Process::spawn(
        workspace,
        prototype()
            .arg("run")
            .arg(node)
            .arg("127.0.0.1:0")
            .arg(peer.to_string()),
    )
}

fn upload(workspace: &Path, producer: &Path, content: &Path) -> Value {
    checked(
        workspace,
        prototype()
            .arg("append")
            .arg(producer)
            .arg("upload")
            .arg(content),
    )
}

fn field<'a>(report: &'a Value, name: &str) -> &'a str {
    report[name]
        .as_str()
        .unwrap_or_else(|| panic!("missing {name}: {report}"))
}

fn assert_same_tip(expected: &Value, actual: &Value) {
    for key in ["height", "genesis", "tip", "stateRoot"] {
        assert_eq!(expected[key], actual[key], "different {key}");
        assert!(!actual[key].is_null(), "missing {key}: {actual}");
    }
}

#[test]
fn standalone_permission_survives_only_an_explicit_pre_pair_restore() {
    let temporary = TempDir::new().unwrap();
    let workspace = temporary.path();
    let producer = workspace.join("producer");
    let replica = workspace.join("reserved");
    let cli = || Command::new(env!("CARGO_BIN_EXE_riadchain-cli"));
    let init = checked(
        workspace,
        cli()
            .args(["init", "--standalone"])
            .arg(&producer)
            .arg(&replica),
    );
    let pin = field(&init, "genesis");
    let accounts = init["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 2);
    let reserved_account = accounts[1].as_str().unwrap();
    assert!(replica.join("producer.seed").is_file());
    let balances = &status(workspace, &replica)["balances"];
    assert_eq!(balances[accounts[0].as_str().unwrap()], "1000000000000");
    assert_eq!(balances[reserved_account], "1000000000000");
    let config = |label: &str, directory: &Path, routes: &str| {
        let path = workspace.join(label);
        fs::write(
            &path,
            format!(
                "data_dir = '{}'\n[network]\ngenesis = '{pin}'\n{routes}\n",
                directory.display()
            ),
        )
        .unwrap();
        path
    };
    let standalone = config("standalone.toml", &producer, "peers = []");
    let check = |config: &Path| {
        let mut command = cli();
        command
            .arg("--config")
            .arg(config)
            .args(["config", "check"]);
        command
    };
    assert_eq!(
        checked(workspace, &mut check(&standalone))["standaloneBootstrap"],
        true
    );

    let backup = workspace.join("backup");
    let created = checked(
        workspace,
        cli()
            .arg("--config")
            .arg(&standalone)
            .arg("backup")
            .arg(&backup),
    );
    assert_eq!(created["standaloneBootstrap"], true);
    let restore = |name: &str| {
        let mut command = cli();
        command
            .arg("restore")
            .arg(&backup)
            .arg(&producer)
            .arg(workspace.join(name));
        command
    };
    assert_eq!(
        checked(workspace, &mut restore("paired-restore"))["standaloneBootstrap"],
        false
    );
    assert_eq!(
        checked(workspace, restore("standalone-restore").arg("--standalone"))["standaloneBootstrap"],
        true
    );

    let local = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = TcpListener::bind("127.0.0.1:0").unwrap();
    let routes = format!(
        "[[network.peers]]\naccount = '{}'\nlisten = '{}'\nremote = '{}'",
        reserved_account,
        local.local_addr().unwrap(),
        remote.local_addr().unwrap()
    );
    let paired = config("paired.toml", &producer, &routes);
    drop((local, remote));
    let mut node = Process::spawn(
        workspace,
        Command::new(env!("CARGO_BIN_EXE_riadchaind"))
            .arg("--config")
            .arg(&paired),
    );
    assert_eq!(node.readiness()["standalone"], false);
    drop(node);

    let mut expired = Process::spawn(workspace, &mut check(&standalone));
    assert!(!expired.wait().success());
    assert!(expired.logs().contains("retained bootstrap permission"));
    let mut stale = Process::spawn(workspace, restore("stale-restore").arg("--standalone"));
    assert!(!stale.wait().success());
    assert!(
        stale
            .logs()
            .contains("original machine has no standalone permission")
    );
}

#[test]
fn two_nodes_resume_signed_history_and_replicate_only_active_files() {
    let temporary = TempDir::new().unwrap();
    let workspace = temporary.path();
    let producer = workspace.join("producer");
    let replica = workspace.join("replica");
    let init = checked(
        workspace,
        prototype().arg("init-pair").arg(&producer).arg(&replica),
    );
    let initial = status(workspace, &replica);
    assert_eq!(initial["height"], 0);
    assert_eq!(initial["genesis"], init["genesis"]);
    assert_same_tip(&initial, &status(workspace, &producer));

    let first_path = workspace.join("first.txt");
    let first_bytes = b"prototype content to retain across replica recovery";
    fs::write(&first_path, first_bytes).unwrap();
    let first_upload = upload(workspace, &producer, &first_path);
    assert_eq!(first_upload["height"], 1);
    assert_eq!(first_upload["activeFiles"], 1);
    let first_cid = field(&first_upload, "cid");
    let replica_first = replica.join("objects").join(first_cid);

    let (server, listening, endpoint) = serve(workspace, &producer);
    assert_same_tip(&first_upload, &listening);

    let seed_path = replica.join("peer.seed");
    let seed = fs::read(&seed_path).unwrap();
    assert_eq!(seed.len(), 32);
    let mut wrong_seed = seed.clone();
    wrong_seed[0] ^= 1;
    fs::write(&seed_path, wrong_seed).unwrap();
    let mut rejected = Process::spawn(
        workspace,
        prototype()
            .arg("sync")
            .arg(&replica)
            .arg(endpoint.to_string()),
    );
    let rejection = rejected.wait();
    fs::write(&seed_path, seed).unwrap();
    assert!(!rejection.success(), "{}", rejected.logs());
    assert_same_tip(&initial, &status(workspace, &replica));
    assert!(!replica_first.exists());

    let first_sync = sync(workspace, &replica, endpoint);
    assert_same_tip(&first_upload, &first_sync);
    assert_eq!(first_sync["archiveVerified"], true);
    assert_eq!(fs::read(&replica_first).unwrap(), first_bytes);
    // Kill the serving process and reopen its durable history in the next command.
    drop(server);
    assert_same_tip(&first_upload, &status(workspace, &producer));

    let second_path = workspace.join("second.txt");
    let second_bytes = b"prototype content uploaded and retired while replica is offline";
    fs::write(&second_path, second_bytes).unwrap();
    let second_upload = upload(workspace, &producer, &second_path);
    assert_eq!(second_upload["height"], 2);
    assert_eq!(second_upload["activeFiles"], 2);
    assert_eq!(second_upload["fileHistoryRecords"], 2);
    let replica_second = replica.join("objects").join(field(&second_upload, "cid"));
    let retired = checked(
        workspace,
        prototype()
            .arg("append")
            .arg(&producer)
            .arg("retire")
            .arg(field(&second_upload, "uploadId")),
    );
    assert_eq!(retired["height"], 3);
    assert_eq!(retired["activeFiles"], 1);
    assert_eq!(retired["fileHistoryRecords"], 2);
    // More than one history page must replay from the replica's height of 1.
    let mut head = retired;
    for _ in 0..16 {
        head = checked(
            workspace,
            prototype().arg("append").arg(&producer).arg("empty"),
        );
    }
    assert_eq!(head["height"], 19);
    let offline = status(workspace, &replica);
    assert_same_tip(&first_upload, &offline);
    assert_eq!(offline["archiveVerified"], true);

    let (server, listening, endpoint) = serve(workspace, &producer);
    assert_same_tip(&head, &listening);
    let caught_up = sync(workspace, &replica, endpoint);
    assert_same_tip(&head, &caught_up);
    assert_eq!(caught_up["activeFiles"], 1);
    assert_eq!(caught_up["fileHistoryRecords"], 2);
    assert_eq!(caught_up["archiveVerified"], true);
    assert!(!replica_second.exists());
    assert_eq!(fs::read(&replica_first).unwrap(), first_bytes);

    let restarted = status(workspace, &replica);
    assert_same_tip(&head, &restarted);
    assert_eq!(restarted["archiveVerified"], true);
    fs::remove_file(&replica_first).unwrap();
    assert_eq!(status(workspace, &replica)["archiveVerified"], false);
    let repaired = sync(workspace, &replica, endpoint);
    assert_same_tip(&head, &repaired);
    assert_eq!(repaired["archiveVerified"], true);
    assert_eq!(fs::read(&replica_first).unwrap(), first_bytes);
    drop(server);

    let successor = checked(
        workspace,
        prototype().arg("append").arg(&replica).arg("empty"),
    );
    assert_eq!(successor["height"], 20);
    let (_server, listening, endpoint) = serve(workspace, &replica);
    assert_same_tip(&successor, &listening);
    let caught_up = sync(workspace, &producer, endpoint);
    assert_same_tip(&successor, &caught_up);
    assert_eq!(caught_up["archiveVerified"], true);
}

#[test]
fn authenticated_sync_preserves_the_local_tip_on_a_signed_fork() {
    let temporary = TempDir::new().unwrap();
    let workspace = temporary.path();
    let first = workspace.join("first");
    let second = workspace.join("second");
    checked(
        workspace,
        prototype().arg("init-pair").arg(&first).arg(&second),
    );
    let first_tip = checked(
        workspace,
        prototype().arg("append").arg(&first).arg("empty"),
    );
    let second_tip = checked(
        workspace,
        prototype().arg("append").arg(&second).arg("empty"),
    );
    assert_eq!(first_tip["height"], 1);
    assert_eq!(second_tip["height"], 1);
    assert_eq!(first_tip["genesis"], second_tip["genesis"]);
    assert_ne!(first_tip["tip"], second_tip["tip"]);

    let (_server, listening, endpoint) = serve(workspace, &first);
    assert_same_tip(&first_tip, &listening);
    let mut rejected = Process::spawn(
        workspace,
        prototype()
            .arg("sync")
            .arg(&second)
            .arg(endpoint.to_string()),
    );
    assert!(!rejected.wait().success(), "{}", rejected.logs());
    assert_same_tip(&second_tip, &status(workspace, &second));
}

#[test]
fn automatic_producer_waits_for_authenticated_sync_on_cold_start() {
    let temporary = TempDir::new().unwrap();
    let workspace = temporary.path();
    let producer = workspace.join("producer");
    let replica = workspace.join("replica");
    checked(
        workspace,
        prototype().arg("init-pair").arg(&producer).arg(&replica),
    );
    let initial = status(workspace, &producer);
    assert_eq!(initial["height"], 0);
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = unused.local_addr().unwrap();
    drop(unused);

    let mut process = run_node(workspace, &producer, peer);
    let listening = process.readiness();
    assert_same_tip(&initial, &listening);
    // Observe beyond the normal ten-second cadence while the pinned peer is absent.
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        assert!(
            process.child.try_wait().unwrap().is_none(),
            "{}",
            process.logs()
        );
        assert!(
            !process
                .events()
                .any(|value| { matches!(value["event"].as_str(), Some("ready" | "produced")) }),
            "{}",
            process.logs()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(process);
    assert_same_tip(&initial, &status(workspace, &producer));
}

#[test]
fn authenticated_ordinary_fork_persists_both_histories_and_freezes_after_restart() {
    let temporary = TempDir::new().unwrap();
    let workspace = temporary.path();
    let first = workspace.join("first");
    let second = workspace.join("second");
    checked(
        workspace,
        prototype().arg("init-pair").arg(&first).arg(&second),
    );

    // Build two conflicting blocks at the same height and timestamp, signed by
    // the incumbent. Preserve each node's own peer credentials and genesis pin.
    let other_history = workspace.join("other-history");
    fs::create_dir(&other_history).unwrap();
    for name in ["history.log", "node.json", "producer.seed"] {
        fs::copy(first.join(name), other_history.join(name)).unwrap();
    }
    let first_tip = checked(
        workspace,
        prototype().arg("append").arg(&first).arg("empty"),
    );
    let payload = workspace.join("fork.txt");
    fs::write(
        &payload,
        b"different contents in an equally valid signed block",
    )
    .unwrap();
    let second_tip = upload(workspace, &other_history, &payload);
    assert_eq!(first_tip["height"], 1);
    assert_eq!(first_tip["height"], second_tip["height"]);
    assert_eq!(first_tip["timestampMs"], second_tip["timestampMs"]);
    fs::copy(
        other_history.join("history.log"),
        second.join("history.log"),
    )
    .unwrap();
    fs::rename(other_history.join("objects"), second.join("objects")).unwrap();
    assert_eq!(first_tip["genesis"], second_tip["genesis"]);
    assert_ne!(first_tip["tip"], second_tip["tip"]);

    let timestamp = second_tip["timestampMs"].as_u64().expect("block timestamp");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    std::thread::sleep(Duration::from_millis(timestamp).saturating_sub(now));
    let (server, _, peer) = serve(workspace, &first);
    let mut process = run_node(workspace, &second, peer);
    let conflict = process.wait_event(|value| value["event"] == "conflict");
    assert_same_tip(&second_tip, &conflict);
    assert_eq!(
        fs::read(second.join("history-conflict.log")).unwrap(),
        fs::read(first.join("history.log")).unwrap()
    );
    drop(process);
    drop(server);

    let mut restarted = run_node(workspace, &second, peer);
    let retained = restarted.wait_event(|value| value["event"] == "conflict");
    assert_same_tip(&second_tip, &retained);
    assert!(!restarted.events().any(|value| value["event"] == "produced"));
    drop(restarted);
    assert_same_tip(&second_tip, &status(workspace, &second));
}
