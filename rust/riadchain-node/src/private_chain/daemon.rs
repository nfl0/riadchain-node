//! Wall-clock production and authenticated synchronization for private test nodes.

use super::file_peer::ReceiverStage;
use super::history::{History, MAX_BLOCK_RECORD_BYTES, decode_block, encode_block};
use super::inbox::{Inbox, Pending};
use super::network::{
    NodeConfig, SyncOutcome, disable_standalone, lock_history, prepare_operation, print_json,
    runtime_report, serve_shared_session, stage_to_peer, sync_shared, wall_time_ms,
};
use super::peer::Transport;
use super::rpc::{self, RpcConfig};
use super::{Address, FileArchive, Hash, NodeError, Result, SignedBlock, SigningKey, consensus};
use crate::memory::check_buffer_headroom;
use crate::storage_io::{path_entry_exists, read_regular_file_bounded};
use crate::transaction::TransactionPayload;
use crate::types::TransactionId;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const ERROR_LOG_INTERVAL: Duration = Duration::from_secs(10);
const PENDING_PROPOSAL: &str = "pending-signed-block.cbor";

/// The canonical history lock also protects this one local proposal slot.
struct SignedProposal<'a> {
    directory: &'a Path,
}

impl SignedProposal<'_> {
    fn path(&self) -> PathBuf {
        self.directory.join(PENDING_PROPOSAL)
    }

    fn stage(&self, bytes: &[u8]) -> Result<()> {
        let mut stage = tempfile::NamedTempFile::new_in(self.directory)?;
        stage.write_all(bytes)?;
        stage.as_file().sync_all()?;
        stage.persist_noclobber(self.path()).map_err(|error| {
            if error.error.kind() == ErrorKind::AlreadyExists {
                NodeError::Storage("an earlier signed block is still pending".into())
            } else {
                error.error.into()
            }
        })?;
        File::open(self.directory)?.sync_all()?;
        Ok(())
    }

    fn record_and_commit(&self, history: &mut History, block: &SignedBlock) -> Result<()> {
        let bytes = encode_block(block)?;
        self.stage(&bytes)?;
        history.commit(block)?;
        self.clear_after_exact_commit(history, block.height, &bytes)
    }

    fn recover(
        &self,
        history: &mut History,
        archive: &FileArchive,
        account: &Address,
    ) -> Result<()> {
        let path = self.path();
        let size = match path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => metadata.len(),
            Ok(_) => {
                return Err(NodeError::Storage(
                    "invalid pending signed block path".into(),
                ));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let limit = MAX_BLOCK_RECORD_BYTES as u64;
        if size > limit {
            return Err(NodeError::Storage(
                "pending signed block exceeds byte limit".into(),
            ));
        }
        check_buffer_headroom(size as usize)?;
        let bytes = read_regular_file_bounded(&path, limit)?;
        let block = decode_block(&bytes)?;
        if &block.producer != account {
            return Err(NodeError::Storage(
                "pending signed block has a different producer".into(),
            ));
        }

        let chain = history.chain();
        if block.height > chain.shell.index {
            if chain.shell.index.checked_add(1) != Some(block.height) || block.parent != chain.tip {
                return Err(NodeError::Storage(
                    "pending signed block does not extend the canonical tip".into(),
                ));
            }
            chain.verify_live_files(archive)?;
            for transaction in &block.transactions {
                if let TransactionPayload::File(file) = &transaction.tx.payload {
                    archive
                        .open_candidate_file(&file.cid, file.size)
                        .map_err(NodeError::Storage)?;
                }
            }
            history.commit(&block)?;
        }
        self.clear_after_exact_commit(history, block.height, &bytes)
    }

    fn clear_after_exact_commit(
        &self,
        history: &mut History,
        height: u64,
        bytes: &[u8],
    ) -> Result<()> {
        if history.encoded_block(height)?.as_deref() != Some(bytes) {
            return Err(NodeError::Storage(
                "pending signed block differs from canonical history".into(),
            ));
        }
        // History commits and reopen both sync the log before exposing its frames.
        fs::remove_file(self.path())?;
        File::open(self.directory)?.sync_all()?;
        Ok(())
    }
}

pub(super) fn reject_pending_proposal(directory: &Path) -> Result<()> {
    if path_entry_exists(&directory.join(PENDING_PROPOSAL))? {
        return Err(NodeError::Storage(
            "a signed block is pending; use the private network run command to recover it".into(),
        ));
    }
    Ok(())
}

#[derive(Default)]
struct ProductionGate {
    standalone: bool,
    startup_sync_verified: bool,
    unreachable_since: Option<Instant>,
    peer_recovery_pending: bool,
}

impl ProductionGate {
    fn observe(&mut self, contact: Option<&SyncOutcome>) {
        match contact {
            Some(SyncOutcome::Current | SyncOutcome::Recovered { .. }) => {
                self.startup_sync_verified = true;
                self.unreachable_since = None;
                self.peer_recovery_pending = false;
            }
            Some(SyncOutcome::PeerBehind) => {
                // An authenticated tip on our own prefix resolves the conflict
                // even if the returning peer is still catching up.
                self.unreachable_since = None;
                self.peer_recovery_pending = false;
            }
            Some(SyncOutcome::PeerRecovering) => {
                self.unreachable_since = None;
                self.peer_recovery_pending = true;
            }
            Some(SyncOutcome::Unavailable) if self.startup_sync_verified => {
                self.unreachable_since.get_or_insert_with(Instant::now);
            }
            _ => self.unreachable_since = None,
        }
    }

    fn can_take_over(&self, timeout_ms: u64) -> bool {
        self.unreachable_since
            .is_some_and(|since| since.elapsed() >= Duration::from_millis(timeout_ms))
    }
}

fn emit(name: &str, mut status: Value) -> Result<()> {
    status["event"] = Value::String(name.into());
    print_json(&status)
}

fn serve(
    listener: TcpListener,
    transport: &Transport,
    history: &Mutex<History>,
    archive: &FileArchive,
    file_stage: Option<(&Address, &ReceiverStage)>,
    stopping: &AtomicBool,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    while !stopping.load(Ordering::Acquire) {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        let result = transport
            .accept(stream)
            .map_err(NodeError::from)
            .and_then(|session| serve_shared_session(session, history, archive, file_stage));
        match result {
            Err(error @ NodeError::Storage(_)) => return Err(error),
            Err(error) => eprintln!("private peer session rejected: {error}"),
            Ok(()) => {}
        }
    }
    Ok(())
}

type FileAcknowledgement = (TransactionId, Instant);

struct FileConfirmation<'a> {
    inbox: Inbox<'a>,
    acknowledgement: Option<FileAcknowledgement>,
    worker: Option<JoinHandle<Result<Option<FileAcknowledgement>>>>,
    last_error: Option<Instant>,
}

impl<'a> FileConfirmation<'a> {
    fn new(directory: &'a Path) -> Self {
        Self {
            inbox: Inbox::file_waiting(directory),
            acknowledgement: None,
            worker: None,
            last_error: None,
        }
    }

    fn has_acknowledgement(&self, id: &TransactionId, ttl_ms: u64) -> bool {
        self.acknowledgement.as_ref().is_some_and(|(original, at)| {
            original == id && at.elapsed() < Duration::from_millis(ttl_ms)
        })
    }

    fn tick(
        &mut self,
        history: &Mutex<History>,
        account: &Address,
        signer: &SigningKey,
        peer: &Peer,
        archive: &Arc<FileArchive>,
        stopping: &Arc<AtomicBool>,
    ) -> Result<()> {
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| worker.is_finished())
        {
            self.join_worker()?;
        }
        if self.worker.is_some() {
            return Ok(());
        }
        let item = {
            let history = lock_history(history)?;
            let chain = history.chain();
            if chain.is_provisional()
                || chain.shell.validator_address != *account
                || !chain.signer_authorized(account, signer.public_key())?
            {
                return Ok(());
            }
            let Some(Pending::Wallet(item)) = self.inbox.pending()? else {
                return Ok(());
            };
            let id = item.original_id();
            if self.inbox.was_rejected(&id)?
                || chain.state.is_transaction_confirmed(&item.tx.id)?
                || self.has_acknowledgement(&id, chain.genesis.params.file_peer_ack_ttl_ms)
            {
                return Ok(());
            }
            item
        };
        let (transport, address) = (peer.transport.clone(), peer.address);
        let archive = archive.clone();
        let stopping = stopping.clone();
        self.worker = Some(thread::Builder::new().name("pq-file-peer".into()).spawn(
            move || {
                let acknowledged = stage_to_peer(&transport, address, &archive, &item, &stopping)?;
                Ok(acknowledged.then(|| (item.original_id(), Instant::now())))
            },
        )?);
        Ok(())
    }

    fn join_worker(&mut self) -> Result<()> {
        let Some(worker) = self.worker.take() else {
            return Ok(());
        };
        match worker
            .join()
            .map_err(|_| NodeError::Storage("FILE peer worker panicked".into()))?
        {
            Ok(ack) => self.acknowledgement = ack,
            Err(error)
                if self
                    .last_error
                    .is_none_or(|last| last.elapsed() >= ERROR_LOG_INTERVAL) =>
            {
                eprintln!("FILE peer staging failed: {error}");
                self.last_error = Some(Instant::now());
            }
            Err(_) => {}
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn try_produce(
    history: &Mutex<History>,
    archive: &FileArchive,
    account: &Address,
    signer: &SigningKey,
    contact: Option<&SyncOutcome>,
    gate: &mut ProductionGate,
    proposal: &SignedProposal<'_>,
    inbox: &Inbox<'_>,
    file_confirmation: Option<&FileConfirmation<'_>>,
    last_inbox_issue: &mut Option<String>,
) -> Result<Option<Value>> {
    if !(gate.standalone || gate.startup_sync_verified) || gate.peer_recovery_pending {
        return Ok(None);
    }
    let mut history = lock_history(history)?;
    let chain = history.chain();
    let tip = &chain.shell;
    let params = &chain.genesis.params;
    let now = wall_time_ms()?;
    if !chain.signer_authorized(account, signer.public_key())? {
        return Ok(None);
    }
    let current = tip.validator_address == *account;
    let current_sync = matches!(
        contact,
        Some(SyncOutcome::Current | SyncOutcome::Recovered { .. })
    );
    let provisional_tip = chain.is_provisional();
    let provisional = !current;
    if current {
        let peer_unavailable = matches!(contact, Some(SyncOutcome::Unavailable));
        let peer_behind = matches!(contact, Some(SyncOutcome::PeerBehind));
        // A provisional claim can establish ordinary production at the next
        // cadence while the former incumbent is still unreachable. An
        // authenticated former incumbent behind the provisional tip must first
        // reconcile that tip. TLS/protocol failures do not count as an outage.
        let can_produce = gate.standalone
            || current_sync
            || peer_unavailable
            || (peer_behind && !provisional_tip);
        if !can_produce {
            return Ok(None);
        }
        let earliest = tip
            .timestamp_ms
            .checked_add(params.block_interval_ms)
            .ok_or_else(|| NodeError::consensus("next production timestamp overflow"))?;
        if now < earliest
            || !consensus::production_eligible(&chain.state, account, params.min_stake_satoshis)?
        {
            return Ok(None);
        }
    } else if !gate.can_take_over(params.succession_timeout_ms)
        || consensus::next_succession_with_authority(
            &chain.state,
            &tip.validator_address,
            account,
            params.min_stake_satoshis,
            tip.timestamp_ms,
            now,
            params.succession_timeout_ms,
            &|address| chain.production_allowed(address),
        )? != Some(now)
    {
        return Ok(None);
    }

    chain.verify_live_files(archive)?;
    // The first ordinary block after a provisional tip establishes the
    // successor before we prepare or reconcile any queued operation.
    let mut pending = None;
    if !provisional && !provisional_tip {
        if let Some(file) = file_confirmation {
            // A waiting FILE has its own durable slot so regular transactions
            // can proceed. Recheck its original and acknowledgement at mining.
            if let Some((request, item)) =
                take_pending(&file.inbox, chain, account, signer, last_inbox_issue)?
                && file.has_acknowledgement(&item.original_id(), params.file_peer_ack_ttl_ms)
            {
                pending = Some((&file.inbox, request, item));
            }
        }
        if pending.is_none() {
            pending = take_pending(inbox, chain, account, signer, last_inbox_issue)?
                .map(|(request, item)| (inbox, request, item));
            if file_confirmation.is_some()
                && pending.as_ref().is_some_and(|(_, _, item)| {
                    matches!(item.tx.payload, TransactionPayload::File(_))
                })
            {
                return Err(NodeError::Storage(
                    "FILE original is outside its peer confirmation slot".into(),
                ));
            }
        }
    }
    let block = if provisional {
        chain.propose_provisional(now, account.clone(), archive, signer)?
    } else {
        let items = pending.iter().map(|(_, _, item)| item.clone()).collect();
        chain.propose(now, account.clone(), items, archive, signer)?
    };
    proposal.record_and_commit(&mut history, &block)?;
    reconcile_wallet_uploads(archive, &history, inbox, file_confirmation)?;
    if !provisional && provisional_tip {
        reconcile_inbox(inbox, &history)?;
        if let Some(file) = file_confirmation {
            reconcile_inbox(&file.inbox, &history)?;
        }
    }
    let mut status = runtime_report(&mut history, archive)?;
    if provisional {
        status["provisional"] = true.into();
        status["transactions"] = Value::Array(Vec::new());
    }
    if let Some((source, request_id, item)) = pending {
        if !history
            .chain()
            .state
            .is_transaction_confirmed(&item.tx.id)?
        {
            return Err(NodeError::Storage(
                "original transaction absent after durable block".into(),
            ));
        }
        source.clear()?;
        status["transactions"][0]["requestId"] = request_id.into();
    }
    Ok(Some(status))
}

fn take_pending(
    inbox: &Inbox<'_>,
    chain: &super::Chain,
    account: &Address,
    signer: &SigningKey,
    last_inbox_issue: &mut Option<String>,
) -> Result<Option<(String, super::SignedTx)>> {
    Ok(match inbox.pending()? {
        Some(Pending::Request(request)) => {
            match prepare_operation(chain, account, signer, &request.operation) {
                Ok(item) => {
                    inbox.prepare(&request, &item, chain.tip)?;
                    Some((request.request_id, item))
                }
                Err(error) => {
                    inbox_issue(last_inbox_issue, &request.request_id, &error.to_string());
                    None
                }
            }
        }
        Some(Pending::Wallet(transaction)) => {
            let id = transaction.original_id();
            if inbox.was_rejected(&id)? {
                inbox.clear()?;
                None
            } else if chain.state.is_transaction_confirmed(&transaction.tx.id)? {
                // A different retirement of the same reserved UTXO must not
                // manufacture a receipt for this exact signed original.
                if transaction.retire.is_some() {
                    inbox.reject_wallet(&id)?;
                } else {
                    inbox.clear()?;
                }
                None
            } else {
                match rpc::check_candidate(chain, &transaction) {
                    Ok(()) => Some((id.to_string(), transaction)),
                    Err(
                        error @ (NodeError::Consensus(_)
                        | NodeError::Invalid { .. }
                        | NodeError::Signature(_)),
                    ) => {
                        inbox_issue(last_inbox_issue, &id.to_string(), &error.to_string());
                        inbox.reject_wallet(&id)?;
                        None
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Some(Pending::Prepared(prepared)) => {
            if chain
                .state
                .is_transaction_confirmed(&prepared.transaction.tx.id)?
            {
                inbox.clear()?;
                None
            } else if prepared.parent == chain.tip {
                Some((prepared.request_id, prepared.transaction))
            } else {
                inbox_issue(
                    last_inbox_issue,
                    &prepared.request_id,
                    "signed parent changed; original transaction retained for reconciliation",
                );
                None
            }
        }
        None => None,
    })
}

fn inbox_issue(previous: &mut Option<String>, id: &str, message: &str) {
    if previous.as_deref() != Some(id) {
        eprintln!("private transaction request {id}: {message}");
        *previous = Some(id.to_owned());
    }
}

fn reconcile_inbox(inbox: &Inbox<'_>, history: &History) -> Result<()> {
    if history.chain().is_provisional() {
        return Ok(());
    }
    let original = match inbox.pending()? {
        Some(Pending::Prepared(prepared)) => prepared.transaction.tx.id,
        Some(Pending::Wallet(transaction)) => transaction.tx.id,
        _ => return Ok(()),
    };
    if history.chain().state.is_transaction_confirmed(&original)? {
        inbox.clear()?;
    }
    Ok(())
}

fn reconcile_wallet_uploads(
    archive: &FileArchive,
    history: &History,
    inbox: &Inbox<'_>,
    file_confirmation: Option<&FileConfirmation<'_>>,
) -> Result<()> {
    let wallet_inbox = file_confirmation.map_or(inbox, |file| &file.inbox);
    let pending = wallet_inbox.pending()?;
    let pending_cid = if let Some(Pending::Wallet(item)) = &pending
        && let TransactionPayload::File(file) = &item.tx.payload
        && !wallet_inbox.was_rejected(&item.original_id())?
    {
        Some(file.cid.as_str())
    } else {
        None
    };
    archive
        .reconcile_wallet_uploads(&history.chain().files, pending_cid)
        .map_err(NodeError::Storage)
}

struct Peer {
    account: Option<Address>,
    address: SocketAddr,
    transport: Arc<Transport>,
    observation: Option<(SyncOutcome, Hash)>,
    recovering: bool,
}

impl Peer {
    fn outcome(&self, tip: &Hash) -> Option<SyncOutcome> {
        match self.observation {
            Some((SyncOutcome::Current | SyncOutcome::Recovered { .. }, seen)) if seen != *tip => {
                None
            }
            Some((outcome, _)) => Some(outcome),
            None => None,
        }
    }
}

fn previous_incumbent(history: &mut History) -> Result<Address> {
    for height in (1..=history.chain().shell.index).rev() {
        let block = history.block(height)?.ok_or_else(|| {
            NodeError::Storage("missing signed block in provisional history".into())
        })?;
        if !block.provisional {
            return Ok(block.producer);
        }
    }
    Ok(history.chain().genesis.producer.clone())
}

// While a takeover is provisional, the previous incumbent determines whether
// the branch should reconcile or continue during a genuine outage.
fn group_contact(
    peers: &[Peer],
    account: &Address,
    history: &mut History,
) -> Result<Option<SyncOutcome>> {
    if peers.iter().any(|peer| peer.recovering) {
        return Ok(Some(SyncOutcome::PeerRecovering));
    }
    let tip = history.chain().tip;
    let current = &history.chain().shell.validator_address;
    let contact = |producer: &Address| {
        peers
            .iter()
            .find(|peer| peer.account.as_ref() == Some(producer))
            .and_then(|peer| peer.outcome(&tip))
    };
    if current != account {
        return Ok(contact(current));
    }
    if history.chain().is_provisional() {
        let incumbent = previous_incumbent(history)?;
        // A later provisional takeover cannot establish its own branch.
        if &incumbent == account {
            return Ok(None);
        }
        return Ok(contact(&incumbent));
    }
    let observations = || peers.iter().filter_map(|peer| peer.outcome(&tip));
    if observations().any(|outcome| {
        matches!(
            outcome,
            SyncOutcome::Current | SyncOutcome::Recovered { .. }
        )
    }) {
        return Ok(Some(SyncOutcome::Current));
    }
    if observations().any(|outcome| outcome == SyncOutcome::PeerBehind) {
        return Ok(Some(SyncOutcome::PeerBehind));
    }
    if peers
        .iter()
        .all(|peer| peer.outcome(&tip) == Some(SyncOutcome::Unavailable))
    {
        return Ok(Some(SyncOutcome::Unavailable));
    }
    Ok(None)
}

pub(super) fn run(directory: &Path, listen: SocketAddr, peer: SocketAddr) -> Result<()> {
    let (config, history, archive) = NodeConfig::open(directory)?;
    let [(remote, transport)] = config
        .transports(directory)?
        .try_into()
        .map_err(|_| NodeError::consensus("private paired startup requires exactly one peer"))?;
    run_peers(
        directory,
        config,
        history,
        archive,
        vec![(Some(remote), transport, listen, peer)],
        None,
    )
}

pub(super) fn run_group(directory: &Path, routes: [(SocketAddr, SocketAddr); 3]) -> Result<()> {
    let (config, history, archive) = NodeConfig::open(directory)?;
    let mut endpoints = BTreeSet::new();
    if routes
        .iter()
        .flat_map(|(local, remote)| [local.ip(), remote.ip()])
        .any(|ip| !endpoints.insert(ip))
    {
        return Err(NodeError::consensus(
            "qualification links must use distinct private IPs",
        ));
    }
    let transports = config.transports(directory)?;
    if transports.len() != routes.len() {
        return Err(NodeError::consensus(
            "qualification requires three pinned peers",
        ));
    }
    let bindings = transports
        .into_iter()
        .zip(routes)
        .map(|((account, transport), (local, remote))| {
            (
                Some(account),
                transport.with_connect_timeout(Duration::from_millis(500)),
                local,
                remote,
            )
        })
        .collect();
    run_peers(directory, config, history, archive, bindings, None)
}

type Binding = (Option<Address>, Transport, SocketAddr, SocketAddr);

fn configured_bindings(
    directory: &Path,
    config: &NodeConfig,
    routes: &[(Address, SocketAddr, SocketAddr)],
) -> Result<Vec<Binding>> {
    if routes.is_empty() {
        let genesis = History::signed_genesis(directory, config.genesis)?;
        config.check_standalone(directory, &genesis)?;
        return Ok(Vec::new());
    }
    let transports = config.transports(directory)?;
    let mut endpoints = BTreeSet::new();
    if routes.len() != transports.len()
        || routes
            .iter()
            .flat_map(|(_, listen, remote)| [listen, remote])
            .any(|endpoint| endpoint.port() == 0 || !endpoints.insert(endpoint))
    {
        return Err(NodeError::consensus(
            "peer routes must use distinct nonzero endpoints for the pinned peers",
        ));
    }
    transports
        .into_iter()
        .zip(routes)
        .map(|((account, transport), (expected, listen, remote))| {
            if &account != expected {
                return Err(NodeError::consensus(
                    "peer route account does not match the pinned machine identity",
                ));
            }
            Ok((
                Some(account),
                transport.with_connect_timeout(Duration::from_millis(500)),
                *listen,
                *remote,
            ))
        })
        .collect()
}

pub(super) fn check_configured_routes(
    directory: &Path,
    routes: &[(Address, SocketAddr, SocketAddr)],
) -> Result<()> {
    configured_bindings(directory, &NodeConfig::load(directory)?, routes)?;
    Ok(())
}

pub(super) fn run_configured(
    directory: &Path,
    pin: Hash,
    routes: Vec<(Address, SocketAddr, SocketAddr)>,
    rpc: Option<RpcConfig>,
) -> Result<()> {
    let receipt_cache_limits = rpc.as_ref().map(|rpc| rpc.receipt_cache_limits);
    let (config, history, archive) = NodeConfig::open_for_service(directory, receipt_cache_limits)?;
    if config.genesis != pin {
        return Err(NodeError::consensus(
            "signed genesis does not match configured pin",
        ));
    }
    let bindings = configured_bindings(directory, &config, &routes)?;
    run_peers(directory, config, history, archive, bindings, rpc)
}

fn run_peers(
    directory: &Path,
    config: NodeConfig,
    history: History,
    archive: FileArchive,
    bindings: Vec<Binding>,
    rpc: Option<RpcConfig>,
) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (mut terminate, mut interrupt) = {
        let _guard = runtime.enter();
        (
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
        )
    };
    let directory = directory.to_owned();
    let stopping = Arc::new(AtomicBool::new(false));
    let worker_stopping = stopping.clone();
    runtime.block_on(async move {
        let mut worker = tokio::task::spawn_blocking(move || {
            run_peers_inner(
                &directory,
                config,
                history,
                archive,
                bindings,
                worker_stopping,
                rpc,
            )
        });
        let result = tokio::select! {
            result = &mut worker => result,
            _ = terminate.recv() => {
                stopping.store(true, Ordering::Release);
                worker.await
            }
            _ = interrupt.recv() => {
                stopping.store(true, Ordering::Release);
                worker.await
            }
        };
        result.map_err(|_| NodeError::Storage("private node worker panicked".into()))?
    })
}

fn run_peers_inner(
    directory: &Path,
    config: NodeConfig,
    mut history: History,
    archive: FileArchive,
    bindings: Vec<Binding>,
    stopping: Arc<AtomicBool>,
    rpc: Option<RpcConfig>,
) -> Result<()> {
    let standalone = bindings.is_empty();
    let group = bindings.len() > 1;
    let requires_file_ack = history.chain().genesis.params.file_min_peer_acks_for_mining != 0;
    if requires_file_ack && (bindings.len() != 1 || bindings[0].0.is_none()) {
        return Err(NodeError::consensus(
            "signed FILE policy requires exactly one configured peer",
        ));
    }
    let mut file_confirmation = requires_file_ack.then(|| FileConfirmation::new(directory));
    let file_stage = requires_file_ack
        .then(|| ReceiverStage::open(directory).map(Arc::new))
        .transpose()?;
    // The local history can predate this key's owner-signed appointment.
    // Peer authentication uses independent machine keys; sync before deciding production.
    let signer = config.load_signer(directory)?;
    let proposal = SignedProposal { directory };
    let inbox = Inbox::new(directory);
    let mut conflicted = history.has_conflict();
    archive
        .discard_incomplete_wallet_uploads()
        .map_err(NodeError::Storage)?;
    // A crash after committing a FILE must finish archive publication before
    // recovery checks availability or accepts another upload.
    archive
        .publish_confirmed_wallet_uploads(&history.chain().files)
        .map_err(NodeError::Storage)?;
    if let Some(stage) = &file_stage {
        stage.recover_confirmed(&archive, &history.chain().files)?;
    }
    // A restart must serve the preserved branch without reconciling writes.
    if !conflicted {
        proposal.recover(&mut history, &archive, &config.account)?;
        reconcile_inbox(&inbox, &history)?;
        if let Some(file) = &file_confirmation {
            reconcile_inbox(&file.inbox, &history)?;
        }
        reconcile_wallet_uploads(&archive, &history, &inbox, file_confirmation.as_ref())?;
    }
    if standalone {
        config.check_standalone(directory, history.chain())?;
        history.chain().verify_live_files(&archive)?;
    }
    let listeners = bindings
        .into_iter()
        .map(|(account, transport, listen, address)| {
            Ok((account, transport, TcpListener::bind(listen)?, address))
        })
        .collect::<Result<Vec<_>>>()?;
    if !standalone {
        // The remote machine can pull signed history before we finish our own sync.
        disable_standalone(directory, history.chain())?;
    }
    let mut status = runtime_report(&mut history, &archive)?;
    if let Some((_, _, listener, _)) = listeners.first() {
        status["listen"] = Value::String(listener.local_addr()?.to_string());
    }
    status["standalone"] = Value::Bool(standalone);
    emit("listening", status)?;

    let mut observed_tip = history.chain().tip;
    let mut observed_producer = history.chain().shell.validator_address.clone();
    let history = Arc::new(Mutex::new(history));
    let archive = Arc::new(archive);
    let mut peers = Vec::new();
    let mut servers = Vec::<JoinHandle<Result<()>>>::new();
    let rpc_ready = Arc::new(AtomicBool::new(false));
    if let Some(rpc) = rpc {
        servers.push(rpc::spawn(
            rpc,
            directory.to_path_buf(),
            config.account.clone(),
            signer.public_key().to_vec(),
            history.clone(),
            archive.clone(),
            stopping.clone(),
            rpc_ready.clone(),
        )?);
    }
    for (account, transport, listener, address) in listeners {
        let transport = Arc::new(transport);
        let (history, archive, server_transport) =
            (history.clone(), archive.clone(), transport.clone());
        let worker_stopping = stopping.clone();
        let (server_account, server_file_stage) = (account.clone(), file_stage.clone());
        let server = thread::Builder::new()
            .name("pq-peer".into())
            .spawn(move || {
                serve(
                    listener,
                    &server_transport,
                    &history,
                    &archive,
                    server_account.as_ref().zip(server_file_stage.as_deref()),
                    &worker_stopping,
                )
            });
        match server {
            Ok(server) => servers.push(server),
            Err(error) => {
                stopping.store(true, Ordering::Release);
                for server in servers {
                    let _ = server.join();
                }
                return Err(error.into());
            }
        }
        peers.push(Peer {
            account,
            address,
            transport,
            observation: None,
            recovering: false,
        });
    }

    let result = (|| -> Result<()> {
        let mut gate = ProductionGate {
            standalone,
            ..ProductionGate::default()
        };
        let mut last_error_log = None::<Instant>;
        let mut last_inbox_issue = None;
        let mut conflict_reported = false;
        let mut reported_ready = false;
        loop {
            if stopping.load(Ordering::Acquire) {
                return Ok(());
            }
            if let Some(index) = servers.iter().position(|server| server.is_finished()) {
                return servers
                    .swap_remove(index)
                    .join()
                    .map_err(|_| NodeError::Storage("peer worker panicked".into()))?;
            }
            if conflicted {
                if !conflict_reported {
                    let mut status = runtime_report(&mut *lock_history(&history)?, &archive)?;
                    status["reason"] =
                        "validated signed histories conflict; production is frozen".into();
                    emit("conflict", status)?;
                    conflict_reported = true;
                }
                thread::sleep(POLL_INTERVAL);
                continue;
            }

            // Synchronize each peer in this one history-writing loop. The inbound
            // workers take snapshots and release the lock before network I/O.
            let mut replaced_tip = None;
            for peer in &mut peers {
                if stopping.load(Ordering::Acquire) {
                    return Ok(());
                }
                let outcome = match sync_shared(
                    &peer.transport,
                    peer.address,
                    &history,
                    &archive,
                    file_stage.as_deref(),
                    true,
                ) {
                    Ok(contact) => Some(contact),
                    // A validated conflict is an explicit sync outcome. Peer
                    // protocol failures do not assert a history conflict.
                    Err(error @ (NodeError::Consensus(_) | NodeError::Storage(_))) => {
                        return Err(error);
                    }
                    Err(error) => {
                        if last_error_log.is_none_or(|last| last.elapsed() >= ERROR_LOG_INTERVAL) {
                            eprintln!("private peer synchronization failed: {error}");
                            last_error_log = Some(Instant::now());
                        }
                        None
                    }
                };
                match outcome {
                    Some(SyncOutcome::ConflictingHistory) => {
                        conflicted = true;
                        break;
                    }
                    Some(SyncOutcome::PeerRecovering) => peer.recovering = true,
                    Some(SyncOutcome::Recovered {
                        replaced_tip: replaced,
                    }) => {
                        peer.recovering = false;
                        replaced_tip = Some(replaced);
                    }
                    Some(SyncOutcome::Current | SyncOutcome::PeerBehind) => peer.recovering = false,
                    _ => {}
                }
                let tip = lock_history(&history)?.chain().tip;
                peer.observation = outcome.map(|outcome| (outcome, tip));
            }
            if conflicted {
                rpc_ready.store(false, Ordering::Release);
                continue;
            }

            let contact = if group {
                let mut history = lock_history(&history)?;
                let current = &history.chain().shell.validator_address;
                if &observed_producer != current {
                    gate.unreachable_since = None;
                    observed_producer = current.clone();
                }
                group_contact(&peers, &config.account, &mut history)?
            } else {
                peers
                    .first()
                    .and_then(|peer| peer.observation.map(|(outcome, _)| outcome))
            };
            if group {
                let tip = lock_history(&history)?.chain().tip;
                gate.startup_sync_verified |= peers.iter().any(|peer| {
                    matches!(
                        peer.outcome(&tip),
                        Some(SyncOutcome::Current | SyncOutcome::Recovered { .. })
                    )
                });
            }
            gate.observe(contact.as_ref());
            {
                let mut history = lock_history(&history)?;
                let chain = history.chain();
                let startup_ready = standalone || gate.startup_sync_verified;
                let ready =
                    startup_ready && rpc::local_ready(chain, &config.account, signer.public_key())?;
                rpc_ready.store(startup_ready, Ordering::Release);
                let became_ready = ready && !reported_ready;
                reported_ready = ready;
                let tip = chain.tip;
                let changed = tip != observed_tip
                    && peers.iter().any(|peer| {
                        matches!(
                            peer.outcome(&tip),
                            Some(SyncOutcome::Current | SyncOutcome::Recovered { .. })
                        )
                    });
                if changed {
                    reconcile_inbox(&inbox, &history)?;
                    if let Some(file) = &file_confirmation {
                        reconcile_inbox(&file.inbox, &history)?;
                    }
                }
                if became_ready || changed || replaced_tip.is_some() {
                    let mut status = runtime_report(&mut history, &archive)?;
                    if became_ready {
                        if standalone {
                            status["standalone"] = Value::Bool(true);
                        }
                        emit("ready", status.clone())?;
                    }
                    if let Some(replaced_tip) = replaced_tip {
                        let mut recovery = status.clone();
                        recovery["oldTip"] = hex::encode(replaced_tip).into();
                        emit("recovered", recovery)?;
                    }
                    if changed {
                        emit("synced", status)?;
                    }
                    observed_tip = tip;
                }
            }

            if stopping.load(Ordering::Acquire) {
                return Ok(());
            }
            if let Some(file) = &mut file_confirmation {
                file.tick(
                    &history,
                    &config.account,
                    &signer,
                    &peers[0],
                    &archive,
                    &stopping,
                )?;
            }
            if let Some(status) = try_produce(
                &history,
                &archive,
                &config.account,
                &signer,
                contact.as_ref(),
                &mut gate,
                &proposal,
                &inbox,
                file_confirmation.as_ref(),
                &mut last_inbox_issue,
            )? {
                observed_tip = lock_history(&history)?.chain().tip;
                emit("produced", status)?;
            }
            thread::sleep(POLL_INTERVAL);
        }
    })();
    stopping.store(true, Ordering::Release);
    let mut first_error = result.err();
    if let Some(file) = &mut file_confirmation
        && let Err(error) = file.join_worker()
    {
        first_error.get_or_insert(error);
    }
    for server in servers {
        let joined = server
            .join()
            .map_err(|_| NodeError::Storage("peer worker panicked".into()))
            .and_then(|result| result);
        if let Err(error) = joined {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_chain::{inbox::Operation, network::init_pair};
    use crate::unixfs::describe_bytes;

    #[test]
    fn contact_loss_cannot_unpause_an_authenticated_conflict() {
        let mut gate = ProductionGate::default();
        gate.observe(Some(&SyncOutcome::Unavailable));
        assert!(!gate.startup_sync_verified);

        gate.observe(Some(&SyncOutcome::Current));
        gate.observe(Some(&SyncOutcome::PeerRecovering));
        gate.observe(Some(&SyncOutcome::Unavailable));
        assert!(gate.startup_sync_verified);
        assert!(gate.peer_recovery_pending);

        gate.observe(Some(&SyncOutcome::PeerBehind));
        assert!(!gate.peer_recovery_pending);
        assert!(!gate.can_take_over(0));
    }

    #[test]
    fn restart_commits_the_exact_signed_file_block_and_clears_only_a_durable_copy() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        init_pair(&first, &root.path().join("second"), 30_000).unwrap();
        let proposal = SignedProposal { directory: &first };
        let contents = b"original staged FILE bytes";
        let file = describe_bytes(contents).unwrap();
        let (config, history, archive) = NodeConfig::open(&first).unwrap();
        archive.stage(&file.cid, contents).unwrap();
        let chain = history.chain();
        let signer = config.signer(&first, chain).unwrap();
        let upload = prepare_operation(
            chain,
            &config.account,
            &signer,
            &Operation::Upload {
                cid: file.cid.clone(),
                size: contents.len() as u64,
            },
        )
        .unwrap();
        let timestamp = chain.shell.timestamp_ms + chain.genesis.params.block_interval_ms;
        let signed = chain
            .propose(
                timestamp,
                config.account.clone(),
                vec![upload],
                &archive,
                &signer,
            )
            .unwrap();
        let original = encode_block(&signed).unwrap();
        proposal.stage(&original).unwrap();
        drop(history);

        let object = first.join("objects").join(&file.cid);
        fs::remove_file(&object).unwrap();
        let (config, mut history, archive) = NodeConfig::open(&first).unwrap();
        assert!(reject_pending_proposal(&first).is_err());
        assert!(
            proposal
                .recover(&mut history, &archive, &config.account)
                .is_err()
        );
        assert_eq!(history.chain().shell.index, 0);
        assert_eq!(fs::read(proposal.path()).unwrap(), original);

        let mut staged = archive.open_wallet_upload().unwrap();
        staged.write_all(contents).unwrap();
        archive
            .retain_wallet_upload(&file.cid, file.size, staged)
            .unwrap();
        proposal
            .recover(&mut history, &archive, &config.account)
            .unwrap();
        assert!(!archive.has_object(&file.cid, file.size));
        reconcile_wallet_uploads(&archive, &history, &Inbox::new(&first), None).unwrap();
        archive.verify(&file.cid, file.size).unwrap();
        assert_eq!(
            history.encoded_block(1).unwrap().as_deref(),
            Some(original.as_slice())
        );
        assert!(history.tip_receipts()[0].success);
        assert!(!proposal.path().exists());

        proposal.stage(&original).unwrap();
        drop(history);
        let (config, mut history, archive) = NodeConfig::open(&first).unwrap();
        proposal
            .recover(&mut history, &archive, &config.account)
            .unwrap();
        assert_eq!(history.chain().shell.index, 1);
        assert_eq!(
            history.encoded_block(1).unwrap().as_deref(),
            Some(original.as_slice())
        );
        assert!(!proposal.path().exists());
    }

    #[test]
    fn restart_retains_conflicting_signed_proposal_and_canonical_history() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        init_pair(&first, &root.path().join("second"), 30_000).unwrap();
        let (config, mut history, archive) = NodeConfig::open(&first).unwrap();
        let chain = history.chain();
        let signer = config.signer(&first, chain).unwrap();
        let timestamp = chain.shell.timestamp_ms + chain.genesis.params.block_interval_ms;
        let signed_at = |time| {
            chain
                .propose(time, config.account.clone(), Vec::new(), &archive, &signer)
                .unwrap()
        };
        let original = encode_block(&signed_at(timestamp)).unwrap();
        let conflicting = signed_at(timestamp + 1);
        let proposal = SignedProposal { directory: &first };
        proposal.stage(&original).unwrap();
        history.commit(&conflicting).unwrap();
        drop(history);

        let (config, mut history, archive) = NodeConfig::open(&first).unwrap();
        assert!(
            proposal
                .recover(&mut history, &archive, &config.account)
                .is_err()
        );
        assert_eq!(fs::read(proposal.path()).unwrap(), original);
        assert_eq!(
            history.encoded_block(1).unwrap().unwrap(),
            encode_block(&conflicting).unwrap()
        );
        assert_eq!(history.chain().shell.index, 1);
    }
}
