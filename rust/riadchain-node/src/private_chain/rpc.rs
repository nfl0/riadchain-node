//! Authenticated unary Connect RPC for the private wallet.

use super::history::{History, SignedBlockRead, TransactionOutcome};
use super::inbox::{Inbox, Operation, Pending};
use super::network::{
    capability_escrow, lock_history, unsigned_contract, unsigned_delegated, unsigned_key_rotation,
    unsigned_operation, unsigned_retirement, wall_time_ms, wallet_validity,
};
use super::recent_receipts::ReceiptCacheLimits;
use super::{
    Address, Amount, Chain, FileArchive, HOSTED_FILE_PEER_ACKS, NodeError, Result, SignedBlock,
    SignedTx, TransactionId, TransactionPayload, TransactionType, TxWitness,
};
use crate::executor::{ExecutionReceipt, TransactionExecutor, validate_capability_authorization};
use crate::pb;
use crate::read_snapshot::{ContractReadSnapshot, ReadSessions};
use crate::rpc_types::RpcError;
use crate::state::{ContractEvent, ContractValue, DeviceCapability, TokenRecord};
use crate::transaction::{CapabilityAuthorization, ContractPayload, FilePayload, Transaction};
use crate::unixfs::{describe_reader, validate_cid};
use crate::wire::CONNECT_PROTO_CONTENT_TYPE;
use crate::wire_conversions::{
    capability_to_proto, contract_event_to_proto, receipt_to_proto, transaction_from_proto,
    transaction_to_proto,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, StatusCode, body::Incoming, header};
use hyper_util::rt::{TokioIo, TokioTimer};
use prost::Message;
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const PREFIX: &str = "/riadchain.v1.NetworkService/";
const CHUNK: usize = 1024 * 1024;
const MESSAGE_OVERHEAD: usize = 128 * 1024;
const MAX_CLIENTS: usize = 8;
const MAX_CONTRACT_CODE: usize = 64 * 1024;
const MAX_CONTRACT_ARGS: usize = 32 * 1024;
const MAX_VIEW_RESPONSE: usize = 256 * 1024;
const BLOCK_READ_BUDGET: u64 = 2 * 1024 * 1024;
const MAX_BLOCK_DETAIL_BYTES: usize = 1024 * 1024;
const HISTORICAL_REPLAY_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_EVENT_OFFSET: u32 = 10_000;
const UPLOAD_IDLE: Duration = Duration::from_secs(120);

pub(super) struct RpcConfig {
    pub(super) listen: SocketAddr,
    pub(super) token: Zeroizing<String>,
    pub(super) allowed_origins: Vec<String>,
    pub(super) receipt_cache_limits: ReceiptCacheLimits,
}

struct Upload {
    id: TransactionId,
    file: tempfile::NamedTempFile,
    received: u64,
    expires: Instant,
    complete: bool,
}

struct State {
    directory: PathBuf,
    account: Address,
    local_public_key: Vec<u8>,
    startup_ready: Arc<AtomicBool>,
    history: Arc<Mutex<History>>,
    archive: Arc<FileArchive>,
    upload: Mutex<Option<Upload>>,
    archive_check: Mutex<Option<(super::Hash, Instant, bool)>>,
    read_sessions: Arc<ReadSessions>,
    historical_replay: Arc<Semaphore>,
    block_reads: Arc<Semaphore>,
}

pub(super) fn local_ready(chain: &Chain, account: &Address, public_key: &[u8]) -> Result<bool> {
    if chain.shell.validator_address != *account {
        return Ok(true);
    }
    Ok(!chain.is_provisional()
        && chain.signer_authorized(account, public_key)?
        && super::consensus::production_eligible(
            &chain.state,
            account,
            chain.genesis.params.min_stake_satoshis,
        )?)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn(
    config: RpcConfig,
    directory: PathBuf,
    account: Address,
    local_public_key: Vec<u8>,
    history: Arc<Mutex<History>>,
    archive: Arc<FileArchive>,
    stopping: Arc<AtomicBool>,
    startup_ready: Arc<AtomicBool>,
) -> Result<JoinHandle<Result<()>>> {
    let listener = TcpListener::bind(config.listen)?;
    listener.set_nonblocking(true)?;
    let state = Arc::new(State {
        directory,
        account,
        local_public_key,
        startup_ready,
        history,
        archive,
        upload: Mutex::new(None),
        archive_check: Mutex::new(None),
        read_sessions: Arc::new(ReadSessions::default()),
        historical_replay: Arc::new(Semaphore::new(1)),
        block_reads: Arc::new(Semaphore::new(1)),
    });
    let builder = std::thread::Builder::new().name("network-rpc".into());
    Ok(builder.spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)?;
            let config = Arc::new(config);
            let mut clients = tokio::task::JoinSet::new();
            let mut stop_poll = tokio::time::interval(Duration::from_millis(50));
            loop {
                if stopping.load(Ordering::Acquire) {
                    clients.shutdown().await;
                    return Ok(());
                }
                tokio::select! {
                    _ = stop_poll.tick() => state.read_sessions.reap(),
                    _ = clients.join_next(), if !clients.is_empty() => {}
                    accepted = listener.accept(), if clients.len() < MAX_CLIENTS => {
                        let (stream, _) = accepted?;
                        let (config, state, stopping) = (config.clone(), state.clone(), stopping.clone());
                        clients.spawn(async move {
                            let service = hyper::service::service_fn(|request| {
                                serve(request, &state, &config, &stopping)
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(Duration::from_secs(5))
                                .keep_alive(false)
                                .serve_connection(TokioIo::new(stream), service).await;
                        });
                    }
                }
            }
        })
    })?)
}

async fn serve(
    request: Request<Incoming>,
    state: &Arc<State>,
    config: &RpcConfig,
    stopping: &Arc<AtomicBool>,
) -> std::result::Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let (parts, body) = request.into_parts();
    let origins = parts.headers.get_all(header::ORIGIN);
    let mut supplied_origins = origins.iter();
    let origin = supplied_origins.next();
    let allowed_origin = origin.filter(|value| {
        value
            .to_str()
            .is_ok_and(|origin| config.allowed_origins.iter().any(|item| item == origin))
    });
    if supplied_origins.next().is_some() || origin.is_some() && allowed_origin.is_none() {
        return Ok(error_response(
            403,
            "permission_denied",
            "browser origin is not allowed",
        ));
    }
    if parts.method == hyper::Method::OPTIONS {
        let allowed = allowed_origin.is_some()
            && parts.uri.query().is_none()
            && parts.uri.path().starts_with(PREFIX)
            && parts
                .headers
                .get(header::ACCESS_CONTROL_REQUEST_METHOD)
                .is_some_and(|value| value == "POST");
        if !allowed {
            return Ok(error_response(
                400,
                "invalid_argument",
                "invalid browser preflight",
            ));
        }
        let mut reply = response(204, CONNECT_PROTO_CONTENT_TYPE, Vec::new());
        cors_headers(&mut reply, allowed_origin);
        reply.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            hyper::header::HeaderValue::from_static("POST"),
        );
        reply.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_HEADERS,
            hyper::header::HeaderValue::from_static("Authorization, Content-Type, Connect-Protocol-Version, Connect-Timeout-Ms, X-User-Agent"));
        return Ok(reply);
    }
    let credentials = parts.headers.get_all(header::AUTHORIZATION);
    let mut values = credentials.iter();
    let supplied = values
        .next()
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "));
    let mut reply = if values.next().is_some()
        || !supplied.is_some_and(|value| bool::from(value.ct_eq(config.token.as_bytes())))
    {
        error_response(401, "unauthenticated", "RPC bearer token required")
    } else if parts.method != hyper::Method::POST || parts.uri.query().is_some() {
        error_response(400, "invalid_argument", "expected a unary Connect POST")
    } else if parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        != Some(CONNECT_PROTO_CONTENT_TYPE)
    {
        error_response(415, "invalid_argument", "expected application/proto")
    } else if let Some(method) = parts.uri.path().strip_prefix(PREFIX) {
        let limit = if method == "StageFile" {
            CHUNK + MESSAGE_OVERHEAD
        } else {
            MESSAGE_OVERHEAD
        };
        match tokio::time::timeout(Duration::from_secs(8), Limited::new(body, limit).collect())
            .await
        {
            Ok(Ok(body)) if !stopping.load(Ordering::Acquire) => {
                match dispatch_request(state, method, body.to_bytes(), stopping).await {
                    Ok(bytes) => response(200, CONNECT_PROTO_CONTENT_TYPE, bytes),
                    Err(error) => {
                        let (code, message) = match error.status {
                            400 => ("invalid_argument", error.message.as_str()),
                            404 => ("not_found", error.message.as_str()),
                            409 => ("aborted", error.message.as_str()),
                            410 => ("failed_precondition", error.message.as_str()),
                            429 => ("resource_exhausted", error.message.as_str()),
                            503 => ("unavailable", error.message.as_str()),
                            _ => ("internal", "node storage or execution failed"),
                        };
                        error_response(error.status, code, message)
                    }
                }
            }
            Ok(Ok(_)) => error_response(503, "unavailable", "node stopping"),
            Ok(Err(_)) => error_response(413, "resource_exhausted", "request exceeds byte limit"),
            Err(_) => error_response(408, "deadline_exceeded", "request body timed out"),
        }
    } else {
        error_response(404, "unimplemented", "unknown network RPC path")
    };
    cors_headers(&mut reply, allowed_origin);
    Ok(reply)
}

fn cors_headers(reply: &mut Response<Full<Bytes>>, origin: Option<&hyper::header::HeaderValue>) {
    reply.headers_mut().insert(
        header::VARY,
        hyper::header::HeaderValue::from_static("Origin"),
    );
    if let Some(origin) = origin {
        reply
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    }
}

fn response(status: u16, mime: &str, bytes: Vec<u8>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(bytes)));
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        mime.parse().expect("static content type"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

fn error_response(status: u16, code: &str, message: &str) -> Response<Full<Bytes>> {
    response(
        status,
        "application/json",
        serde_json::json!({ "code": code, "message": message })
            .to_string()
            .into_bytes(),
    )
}

type Call<T> = std::result::Result<T, RpcError>;

fn parse<T: Message + Default>(bytes: Bytes) -> Call<T> {
    T::decode(bytes).map_err(|_| RpcError::bad_request("invalid protobuf request"))
}

#[derive(Default)]
struct CancelHistoricalReplay(Arc<AtomicBool>);

impl Drop for CancelHistoricalReplay {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn replay_cancelled(stopping: &AtomicBool, disconnected: &AtomicBool, started: Instant) -> bool {
    stopping.load(Ordering::Acquire)
        || disconnected.load(Ordering::Acquire)
        || started.elapsed() >= HISTORICAL_REPLAY_TIMEOUT
}

async fn dispatch_request(
    state: &Arc<State>,
    method: &str,
    bytes: Bytes,
    stopping: &Arc<AtomicBool>,
) -> Call<Vec<u8>> {
    if matches!(method, "GetBlock" | "ListAccountTransactions") {
        let account_history = method == "ListAccountTransactions";
        let permit = state
            .block_reads
            .clone()
            .try_acquire_owned()
            .map_err(|_| RpcError {
                status: 429,
                message: "a signed block read is already running".into(),
            })?;
        let state = state.clone();
        return tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if account_history {
                state
                    .list_account_transactions(parse(bytes)?)
                    .map(|page| page.encode_to_vec())
            } else {
                state
                    .get_block(parse(bytes)?)
                    .map(|block| block.encode_to_vec())
            }
        })
        .await
        .map_err(|_| RpcError::internal("signed block read worker failed"))?;
    }
    if method == "GetBlockExecution" {
        let request = parse(bytes)?;
        let cancellation = CancelHistoricalReplay::default();
        let disconnected = cancellation.0.clone();
        let state = state.clone();
        let stopping = stopping.clone();
        let started = Instant::now();
        return tokio::task::spawn_blocking(move || {
            state
                .get_block_execution(request, || {
                    replay_cancelled(&stopping, &disconnected, started)
                })
                .map(|page| page.encode_to_vec())
        })
        .await
        .map_err(|_| RpcError::internal("block execution read worker failed"))?;
    }
    if method != "ListEvents" {
        return state.dispatch(method, bytes);
    }
    let request: pb::NetworkEventPageRequest = parse(bytes)?;
    if !request.historical {
        return state
            .list_recent_events(request)
            .map(|page| page.encode_to_vec());
    }
    let permit = state
        .historical_replay
        .clone()
        .try_acquire_owned()
        .map_err(|_| RpcError {
            status: 429,
            message: "a historical replay is already running".into(),
        })?;
    let cancellation = CancelHistoricalReplay::default();
    let disconnected = cancellation.0.clone();
    let state = state.clone();
    let stopping = stopping.clone();
    let started = Instant::now();
    // Hold the permit until the worker cooperatively stops, even if its HTTP
    // request disappears while it is replaying the signed history.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        state
            .list_historical_events(request, || {
                replay_cancelled(&stopping, &disconnected, started)
            })
            .map(|page| page.encode_to_vec())
    })
    .await
    .map_err(|_| RpcError::internal("historical replay worker failed"))?
}

impl State {
    fn dispatch(&self, method: &str, bytes: Bytes) -> Call<Vec<u8>> {
        macro_rules! call {
            ($name:ident) => {{ self.$name(parse(bytes)?)?.encode_to_vec() }};
        }
        Ok(match method {
            "GetStatus" => call!(status),
            "GetAccount" => call!(account),
            "ListAccountTokens" => call!(list_account_tokens),
            "GetAccountToken" => call!(get_account_token),
            "PrepareTransfer" => call!(prepare_transfer),
            "PrepareKeyRotation" => call!(prepare_key_rotation),
            "PrepareFile" => call!(prepare_file),
            "PrepareFileRetirement" => call!(prepare_file_retirement),
            "GetTransaction" => call!(get_transaction),
            "Submit" => call!(submit),
            "SimulateTransaction" => call!(simulate_transaction),
            "StageFile" => call!(stage_file),
            "ReadFile" => call!(read_file),
            "PrepareContractDeploy" => call!(prepare_contract_deploy),
            "PrepareContractCall" => call!(prepare_contract_call),
            "GetCapability" => call!(get_capability),
            "PrepareCapabilityGrant" => call!(prepare_capability_grant),
            "PrepareCapabilityTopUp" => call!(prepare_capability_top_up),
            "PrepareCapabilityRevoke" => call!(prepare_capability_revoke),
            "PrepareDelegatedContractCall" => call!(prepare_delegated_contract_call),
            "PrepareDelegatedFile" => call!(prepare_delegated_file),
            "OpenReadSession" => call!(open_read_session),
            "CloseReadSession" => call!(close_read_session),
            "CallContractView" => call!(call_contract_view),
            "GetContractCodeIdentity" => call!(get_contract_code_identity),
            "ListBlocks" => call!(list_blocks),
            "ListFiles" => call!(list_files),
            _ => return Err(RpcError::not_found("unknown network RPC method")),
        })
    }

    fn status(&self, _: pb::EmptyRequest) -> Call<pb::NetworkStatus> {
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        let mut cached = self
            .archive_check
            .lock()
            .map_err(|_| RpcError::internal("archive check unavailable"))?;
        let valid = match *cached {
            Some((tip, time, valid))
                if tip == chain.tip && time.elapsed() < Duration::from_secs(2) =>
            {
                valid
            }
            _ => {
                let valid = chain.verify_live_files(&self.archive).is_ok();
                *cached = Some((chain.tip, Instant::now(), valid));
                valid
            }
        };
        Ok(pb::NetworkStatus {
            chain_id: chain.genesis.chain_id.to_string(),
            genesis_hash: hex::encode(chain.pin),
            height: chain.shell.index,
            tip_hash: hex::encode(chain.tip),
            state_root: hex::encode(chain.tree.root()),
            producer: chain.shell.validator_address.to_string(),
            provisional: chain.is_provisional(),
            archive_verified: valid,
            ready: valid && self.ready_at(&history)?,
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            minimum_stake: Some(chain.genesis.params.min_stake_satoshis.to_string()),
        })
    }

    fn list_blocks(&self, request: pb::NetworkBlockPageRequest) -> Call<pb::NetworkBlockPage> {
        let limit = page_limit(request.limit, 20)?;
        if request.before_height.is_some() && request.anchor.is_none() {
            return Err(RpcError::bad_request(
                "continued block history requires its original anchor",
            ));
        }
        let mut history = lock_history(&self.history)?;
        let anchor = history_anchor(&mut history, &request.genesis_hash, request.anchor)?;
        let pin = history.chain().pin;
        let mut height = match request.before_height {
            Some(before) if before > 1 && before <= anchor.height => before - 1,
            Some(_) => {
                return Err(RpcError::bad_request(
                    "block cursor is outside the anchored history",
                ));
            }
            None => anchor.height,
        };
        let mut blocks = Vec::with_capacity(limit);
        let mut bytes = 0u64;
        while height > 0 && blocks.len() < limit {
            let cost = history
                .indexed_block_bytes(height)
                .ok_or_else(|| RpcError::internal("missing signed block index"))?;
            if !blocks.is_empty() && bytes.saturating_add(cost) > BLOCK_READ_BUDGET {
                break;
            }
            let block = history
                .block(height)?
                .ok_or_else(|| RpcError::internal("missing signed block"))?;
            let hash = hex::encode(block.id(&history.chain().genesis, &pin)?);
            blocks.push(block_summary(&block, hash));
            bytes = bytes.saturating_add(cost);
            height -= 1;
        }
        Ok(pb::NetworkBlockPage {
            genesis_hash: request.genesis_hash,
            anchor: Some(anchor),
            blocks,
            before_height: (height > 0).then_some(height + 1),
        })
    }

    fn get_block(&self, request: pb::NetworkBlockRequest) -> Call<pb::NetworkBlockDetail> {
        let limit = page_limit(request.limit, 20)?;
        if request.height == 0 {
            return Err(RpcError::bad_request("expected a signed block height"));
        }
        if request.offset > 0 && request.expected_block_hash.is_none() {
            return Err(RpcError::bad_request(
                "continued block details require the original block hash",
            ));
        }
        let (_, history, block, hash) = self.read_query_block(
            request.height,
            &request.genesis_hash,
            request.expected_block_hash.as_deref(),
        )?;
        let offset = request.offset as usize;
        if offset > 0 && offset >= block.transactions.len() {
            return Err(RpcError::bad_request(
                "block transaction cursor is out of range",
            ));
        }
        let fees = block
            .transactions
            .iter()
            .try_fold(Amount::ZERO, |sum, item| {
                sum.checked_add(
                    history
                        .block_outcome(&item.original_id(), block.height)?
                        .fee_charged,
                )
            })?;
        let outcomes = block
            .transactions
            .iter()
            .enumerate()
            .skip(offset)
            .take(limit)
            .map(|(index, item)| {
                let id = item.original_id();
                let outcome = history.block_outcome(&id, block.height)?;
                Ok((index as u32, item, id, outcome))
            })
            .collect::<Result<Vec<_>>>()?;
        let chain = history.chain();
        let tip_height = chain.shell.index;
        let subsidy = if block.provisional {
            Amount::ZERO
        } else {
            chain.genesis.params.block_subsidy_satoshis
        };
        let mut detail = pb::NetworkBlockDetail {
            genesis_hash: request.genesis_hash,
            block: Some(block_summary(&block, hash.clone())),
            signature: block.signature.clone(),
            succession: block.succession.as_ref().map(|proof| pb::SuccessionProof {
                tx_id: proof.tx_id.to_string(),
                output_index: proof.output_index,
                amount: proof.amount.to_string(),
            }),
            transactions: Vec::with_capacity(limit),
            next_offset: None,
            block_subsidy: subsidy.to_string(),
            transaction_fees: fees.to_string(),
            reward_beneficiary: (!block.provisional).then(|| block.producer.to_string()),
            tip_height,
        };
        drop(history);
        // Reserve the largest continuation field and four bytes per bounded
        // nested message for its tag and length prefix.
        let mut size = detail.encoded_len() + 6;
        for (index, item, id, outcome) in outcomes {
            let row = block_transaction(index, item, &id, outcome, &hash, &detail.genesis_hash)?;
            let cost = row.encoded_len() + 4;
            if size + cost > MAX_BLOCK_DETAIL_BYTES {
                if detail.transactions.is_empty() {
                    return Err(RpcError::internal(
                        "signed transaction exceeds block detail budget",
                    ));
                }
                break;
            }
            size += cost;
            detail.transactions.push(row);
        }
        let next = offset + detail.transactions.len();
        detail.next_offset = (next < block.transactions.len()).then_some(next as u32);
        Ok(detail)
    }

    fn list_account_transactions(
        &self,
        request: pb::NetworkAccountTransactionRequest,
    ) -> Call<pb::NetworkAccountTransactionPage> {
        let limit = page_limit(request.limit, 20)?;
        let address = Address::parse_pq_account(request.address)?;
        if request.before.is_some() && request.anchor.is_none() {
            return Err(RpcError::bad_request(
                "continued account history requires its original anchor",
            ));
        }
        let (anchor, anchor_reader, positions) = {
            let mut history = lock_history(&self.history)?;
            let anchor = history_anchor(&mut history, &request.genesis_hash, request.anchor)?;
            let before = request.before.map(|cursor| (cursor.height, cursor.index));
            if before.is_some_and(|(height, _)| height == 0 || height > anchor.height) {
                return Err(RpcError::bad_request(
                    "account history cursor is outside the anchored history",
                ));
            }
            let positions = history
                .account_positions(&address, anchor.height, before, limit + 1)
                .map_err(|error| match error {
                    NodeError::QueryIndex(_) => {
                        RpcError::unavailable("account history index is unavailable")
                    }
                    _ => error.into(),
                })?;
            let reader = history.block_reader(anchor.height)?;
            (anchor, reader, positions)
        };

        let mut transactions = Vec::with_capacity(limit.min(positions.len()));
        let mut bytes = 0u64;
        let page_positions = &positions[..positions.len().min(limit)];
        for group in page_positions.chunk_by(|left, right| left.height == right.height) {
            let height = group[0].height;
            let (mut reader, cost) = {
                let history = lock_history(&self.history)?;
                let cost = history.indexed_block_bytes(height).ok_or_else(|| {
                    conflict("the requested signed history anchor is unavailable")
                })?;
                if !transactions.is_empty() && bytes.saturating_add(cost) > BLOCK_READ_BUDGET {
                    break;
                }
                let reader = history.block_reader(height)?.ok_or_else(|| {
                    conflict("the requested signed history anchor is unavailable")
                })?;
                (reader, cost)
            };
            let observed = reader.read();
            let mut history = lock_history(&self.history)?;
            let (block, _) = history
                .finish_block_read(&reader, observed)?
                .ok_or_else(|| conflict("the requested signed history anchor is unavailable"))?;
            for position in group {
                let item = block
                    .transactions
                    .get(position.index as usize)
                    .ok_or_else(|| {
                        RpcError::internal("invalid indexed account history position")
                    })?;
                let id = item.original_id();
                let outcome = history.block_outcome(&id, height)?;
                let (kind, _, _) = signed_transaction_details(item)?;
                transactions.push(pb::NetworkAccountTransaction {
                    height,
                    index: position.index,
                    id: id.to_string(),
                    kind: kind.into(),
                    timestamp_ms: block.timestamp,
                    success: outcome.success,
                    input_owner: position.input_owner,
                    output_recipient: position.output_recipient,
                    signer: position.signer,
                });
            }
            bytes = bytes.saturating_add(cost);
        }
        if let Some(reader) = anchor_reader
            && !lock_history(&self.history)?.is_block_read_current(&reader)?
        {
            return Err(conflict(
                "the requested signed history anchor is unavailable",
            ));
        }
        let before = transactions
            .last()
            .filter(|_| positions.len() > transactions.len())
            .map(|last| pb::NetworkAccountTransactionCursor {
                height: last.height,
                index: last.index,
            });
        Ok(pb::NetworkAccountTransactionPage {
            genesis_hash: request.genesis_hash,
            address: address.to_string(),
            anchor: Some(anchor),
            transactions,
            before,
        })
    }

    fn read_query_block(
        &self,
        height: u64,
        genesis_hash: &str,
        expected: Option<&str>,
    ) -> Call<(
        SignedBlockRead,
        MutexGuard<'_, History>,
        SignedBlock,
        String,
    )> {
        if height == 0 {
            return Err(RpcError::bad_request("expected a signed block height"));
        }
        if expected.is_some_and(|hash| {
            hash.len() != 96
                || !hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            return Err(RpcError::bad_request(
                "expected a canonical signed block hash",
            ));
        }
        let reader = {
            let history = lock_history(&self.history)?;
            check_pin(history.chain(), genesis_hash)?;
            history.block_reader(height)?
        };
        let mut reader = match reader {
            Some(reader) => reader,
            None if expected.is_some() => {
                return Err(conflict("the originally signed block is unavailable"));
            }
            None => return Err(RpcError::not_found("signed block not found")),
        };
        let result = reader.read();
        let mut history = lock_history(&self.history)?;
        let (block, hash) = history
            .finish_block_read(&reader, result)?
            .ok_or_else(|| conflict("the originally signed block is unavailable"))?;
        let hash = hex::encode(hash);
        if expected.is_some_and(|expected| expected != hash) {
            return Err(conflict("the originally signed block is unavailable"));
        }
        Ok((reader, history, block, hash))
    }

    fn get_block_execution(
        &self,
        request: pb::NetworkBlockExecutionRequest,
        cancelled: impl Fn() -> bool,
    ) -> Call<pb::NetworkBlockExecution> {
        let limit = page_limit(request.limit, 20)?;
        let read_permit = self.block_reads.try_acquire().map_err(|_| RpcError {
            status: 429,
            message: "a signed block read is already running".into(),
        })?;
        let (reader, mut history, block, hash) = self.read_query_block(
            request.height,
            &request.genesis_hash,
            Some(&request.expected_block_hash),
        )?;
        let anchor = pb::NetworkHistoryPoint {
            height: block.height,
            block_hash: hash,
        };
        let page = if let Some(receipts) = history.recent_receipts(block.height) {
            drop(history);
            execution_page(&request, anchor, &block, &receipts, limit, false)?
        } else {
            let mut replay = history.replay_reader(block.height)?;
            drop(history);
            // Drop the block-read seat so an older execution query cannot delay
            // normal signed-envelope reads. It uses the same replay seat as events.
            drop(read_permit);
            let _permit = self.historical_replay.try_acquire().map_err(|_| RpcError {
                status: 429,
                message: "a historical replay is already running".into(),
            })?;
            let mut page = None;
            replay.scan_receipts(block.height, cancelled, |height, hash, receipts| {
                if height != block.height || hex::encode(hash) != anchor.block_hash {
                    return Err(NodeError::Storage(
                        "replay returned another signed block".into(),
                    ));
                }
                page = Some(execution_page(
                    &request,
                    anchor.clone(),
                    &block,
                    receipts,
                    limit,
                    true,
                ));
                Ok(ControlFlow::Break(()))
            })?;
            page.ok_or_else(|| RpcError::internal("missing replayed block execution"))??
        };
        if !lock_history(&self.history)?.is_block_read_current(&reader)? {
            return Err(conflict("the originally signed block is unavailable"));
        }
        Ok(page)
    }

    fn list_files(&self, request: pb::NetworkFilePageRequest) -> Call<pb::NetworkFilePage> {
        let limit = page_limit(request.limit, 50)?;
        let after = request
            .after_upload_id
            .as_deref()
            .map(parse_file_cursor)
            .transpose()?;
        if after.is_some() && request.expected_tip_hash.is_none() {
            return Err(RpcError::bad_request(
                "continued FILE history requires its original tip",
            ));
        }
        let mut history = lock_history(&self.history)?;
        let anchor = history_anchor(&mut history, &request.genesis_hash, None)?;
        if request
            .expected_tip_hash
            .is_some_and(|expected| expected != anchor.block_hash)
        {
            return Err(conflict("the FILE history tip has changed"));
        }
        let chain = history.chain();
        let mut page = chain.files.uploads_after(after);
        let files = (&mut page)
            .take(limit)
            .map(|(id, file)| {
                let upload_id = hex::encode(id);
                let owner = Address::from_pq_account(file.owner);
                let height = history
                    .confirmed_height(&TransactionId::from_bytes(*id))
                    .ok_or_else(|| RpcError::internal("missing FILE upload outcome"))?;
                Ok(pb::NetworkFileReference {
                    upload_id,
                    owner: owner.to_string(),
                    cid: file.cid.clone(),
                    size: file.size,
                    retired: file.retired,
                    height,
                })
            })
            .collect::<Call<Vec<_>>>()?;
        let next = page
            .next()
            .and_then(|_| files.last().map(|last| last.upload_id.clone()));
        Ok(pb::NetworkFilePage {
            genesis_hash: request.genesis_hash,
            anchor: Some(anchor),
            files,
            after_upload_id: next,
        })
    }

    fn list_recent_events(
        &self,
        request: pb::NetworkEventPageRequest,
    ) -> Call<pb::NetworkEventPage> {
        let (address, limit) = event_query(&request)?;
        let (anchor, from_height, cache) = {
            let mut history = lock_history(&self.history)?;
            let anchor =
                history_anchor(&mut history, &request.genesis_hash, request.anchor.clone())?;
            let tip_height = history.chain().shell.index;
            let cache = history.recent_events();
            let floor = if anchor.height == 0 {
                1
            } else {
                cache
                    .start_height()
                    .unwrap_or_else(|| tip_height.saturating_add(1))
            };
            let from_height = if request.from_height == 0 {
                floor
            } else {
                request.from_height
            };
            if from_height < floor
                || (anchor.height != 0 && anchor.height < floor && anchor.height != tip_height)
            {
                return Err(conflict(
                    "event range is outside the recent cache; request historical replay explicitly",
                ));
            }
            if from_height > anchor.height.max(floor) {
                return Err(RpcError::bad_request(
                    "event range starts above the anchored height",
                ));
            }
            (anchor, from_height, cache.clone())
        };

        let name = request.event_name.as_deref();
        let mut total = 0;
        let mut selected = Vec::with_capacity(limit);
        let events = cache
            .events()
            .skip_while(|event| event.block_index > anchor.height)
            .take_while(|event| event.block_index >= from_height);
        for event in events.filter(|event| matches_event(event, &address, name)) {
            if total >= u64::from(request.offset) && selected.len() < limit {
                selected.push(encode_event(event));
            }
            total += 1;
        }

        let mut history = lock_history(&self.history)?;
        let anchor = history_anchor(&mut history, &request.genesis_hash, Some(anchor))?;
        event_page(request, anchor, from_height, total, selected.into_iter())
    }

    fn list_historical_events(
        &self,
        request: pb::NetworkEventPageRequest,
        cancelled: impl Fn() -> bool,
    ) -> Call<pb::NetworkEventPage> {
        let (address, limit) = event_query(&request)?;
        let (anchor, from_height, mut replay) = {
            let mut history = lock_history(&self.history)?;
            let anchor =
                history_anchor(&mut history, &request.genesis_hash, request.anchor.clone())?;
            let upper = match request.before_height {
                Some(before) if before >= 2 && before - 1 <= anchor.height => before - 1,
                Some(_) => return Err(RpcError::bad_request("invalid older event window")),
                None => anchor.height,
            };
            let from_height = historical_event_start(upper, request.from_height)?;
            let replay = history.replay_reader(upper)?;
            (anchor, from_height, replay)
        };

        // The public page is newest-first, while replay executes oldest-first.
        // Count first so a deep offset never requires buffering extra payloads.
        let name = request.event_name.as_deref();
        let mut total = 0u64;
        replay.scan_receipts(from_height, &cancelled, |_, _, receipts| {
            total = total
                .checked_add(matching_events(receipts, &address, name).count() as u64)
                .ok_or_else(|| NodeError::Storage("historical event count overflow".into()))?;
            Ok(ControlFlow::Continue(()))
        })?;
        let end = total.saturating_sub(u64::from(request.offset));
        let start = end.saturating_sub(limit as u64);
        let mut selected = Vec::with_capacity(limit);
        if start < end {
            let mut matched = 0u64;
            replay.scan_receipts(from_height, &cancelled, |_, _, receipts| {
                for event in matching_events(receipts, &address, name) {
                    if matched >= start {
                        selected.push(encode_event(event));
                    }
                    matched += 1;
                    if matched == end {
                        return Ok(ControlFlow::Break(()));
                    }
                }
                Ok(ControlFlow::Continue(()))
            })?;
            if selected.len() as u64 != end - start {
                return Err(RpcError::internal("historical event replay changed"));
            }
        }

        // A signed prefix read from disk must still be canonical when the RPC
        // replies, including when succession replaced the live history file.
        let mut history = lock_history(&self.history)?;
        let anchor = history_anchor(&mut history, &request.genesis_hash, Some(anchor))?;
        event_page(
            request,
            anchor,
            from_height,
            total,
            selected.into_iter().rev(),
        )
    }

    fn account(&self, request: pb::NetworkAccountRequest) -> Call<pb::NetworkAccount> {
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        let address = Address::parse_pq_account(request.address)?;
        let authority = chain.account_authority(&address);
        Ok(pb::NetworkAccount {
            address: address.to_string(),
            public_key: authority
                .map(|value| value.public_key.clone())
                .unwrap_or_default(),
            balance: chain.state.balance_of(&address)?.to_string(),
            genesis_hash: hex::encode(chain.pin),
            key_epoch: authority.map(|value| value.key_epoch).unwrap_or(0),
            reward_balance: Some(chain.state.validator_reward_balance(&address)?.to_string()),
        })
    }

    fn list_account_tokens(
        &self,
        request: pb::NetworkAccountTokensRequest,
    ) -> Call<pb::NetworkAccountTokensPage> {
        let address = Address::parse_pq_account(request.address)?;
        let limit = page_limit(request.limit, 20)?;
        let after = request
            .after_token_id
            .as_deref()
            .map(parse_token_id)
            .transpose()?
            .unwrap_or(0);
        let mut history = lock_history(&self.history)?;
        let anchor = history_anchor(&mut history, &request.genesis_hash, None)?;
        let chain = history.chain();
        let page = chain.state.account_token_page(&address, after, limit + 1)?;
        let after_token_id = page.get(limit).map(|_| page[limit - 1].0.to_string());
        let tokens = page
            .into_iter()
            .take(limit)
            .map(|(id, balance)| {
                let record = chain.state.tokens().records().get(&id)?.ok_or_else(|| {
                    RpcError::internal("token owner index has no registry record")
                })?;
                token_row(id, balance, record)
            })
            .collect::<Call<Vec<_>>>()?;
        Ok(pb::NetworkAccountTokensPage {
            genesis_hash: hex::encode(chain.pin),
            address: address.to_string(),
            anchor: Some(anchor),
            tokens,
            after_token_id,
        })
    }

    fn get_account_token(
        &self,
        request: pb::NetworkAccountTokenRequest,
    ) -> Call<pb::NetworkAccountTokenResponse> {
        let address = Address::parse_pq_account(request.address)?;
        let id = parse_token_id(&request.token_id)?;
        if id == 0 {
            return Err(RpcError::bad_request("expected a positive token ID"));
        }
        let mut history = lock_history(&self.history)?;
        let anchor = history_anchor(&mut history, &request.genesis_hash, None)?;
        let chain = history.chain();
        let state = chain.state.tokens();
        let token = state
            .records()
            .get(&id)?
            .map(|record| token_row(id, state.balance_of(id, &address)?, record))
            .transpose()?;
        Ok(pb::NetworkAccountTokenResponse {
            genesis_hash: hex::encode(chain.pin),
            address: address.to_string(),
            anchor: Some(anchor),
            token,
        })
    }

    fn prepare_transfer(&self, req: pb::NetworkTransferRequest) -> Call<pb::NetworkDraft> {
        self.prepare(
            &req.genesis_hash,
            Address::parse_pq_account(req.sender)?,
            &Operation::Transfer {
                recipient: Address::parse_pq_account(req.recipient)?,
                amount: req.amount.parse()?,
            },
        )
    }

    fn prepare_key_rotation(
        &self,
        request: pb::NetworkKeyRotationRequest,
    ) -> Call<pb::NetworkDraft> {
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        self.producer(&history)?;
        check_pin(chain, &request.genesis_hash)?;
        let owner = Address::parse_pq_account(request.sender)?;
        let (tx, input) = unsigned_key_rotation(chain, &owner, &request.new_public_key)?;
        make_draft(chain, tx, input)
    }

    fn prepare_file_retirement(
        &self,
        request: pb::NetworkFileRetirementRequest,
    ) -> Call<pb::NetworkDraft> {
        let owner = Address::parse_pq_account(request.sender)?;
        let upload = TransactionId::parse(request.upload_id)?;
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        check_pin(chain, &request.genesis_hash)?;
        self.producer(&history)?;
        let (tx, input) = unsigned_retirement(chain, &owner, &upload)?;
        let fee = input.checked_sub(tx.outputs[0].amount_satoshis)?;
        wallet_draft(chain, tx, input, fee, None, Some(upload))
    }

    fn prepare_file(&self, req: pb::NetworkFileRequest) -> Call<pb::NetworkDraft> {
        self.prepare(
            &req.genesis_hash,
            Address::parse_pq_account(req.sender)?,
            &Operation::Upload {
                cid: req.cid,
                size: req.size,
            },
        )
    }

    fn prepare(&self, pin: &str, sender: Address, operation: &Operation) -> Call<pb::NetworkDraft> {
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        self.producer(&history)?;
        check_pin(chain, pin)?;
        let (tx, input) = unsigned_operation(chain, &sender, operation)?;
        make_draft(chain, tx, input)
    }

    fn prepare_contract_deploy(
        &self,
        request: pb::NetworkDeployContractRequest,
    ) -> Call<pb::NetworkDraft> {
        let authority = request
            .upgrade_authority
            .map(Address::parse_pq_account)
            .transpose()?;
        self.prepare_contract(
            &request.genesis_hash,
            Address::parse_pq_account(request.sender)?,
            ContractPayload::Deploy {
                code: request.code,
                salt: request.salt,
                upgrade_authority: authority,
            },
            request.gas_limit,
        )
    }

    fn prepare_contract_call(
        &self,
        request: pb::NetworkCallContractRequest,
    ) -> Call<pb::NetworkDraft> {
        self.prepare_contract(
            &request.genesis_hash,
            Address::parse_pq_account(request.sender)?,
            ContractPayload::Call {
                contract_address: Address::parse_pq_contract(request.contract_address)?,
                method: request.method,
                data: contract_call_args(&request.args_json)?,
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: None,
            },
            request.gas_limit,
        )
    }

    fn prepare_contract(
        &self,
        pin: &str,
        sender: Address,
        payload: ContractPayload,
        gas: u64,
    ) -> Call<pb::NetworkDraft> {
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        self.producer(&history)?;
        check_pin(chain, pin)?;
        check_contract(&payload, Some(gas), false)?;
        let (tx, input) = unsigned_contract(chain, &sender, payload, gas)?;
        make_draft(chain, tx, input)
    }

    fn get_capability(
        &self,
        request: pb::NetworkCapabilityRequest,
    ) -> Call<pb::NetworkCapabilityResponse> {
        let id = TransactionId::parse(request.capability_id)?;
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        check_pin(chain, &request.genesis_hash)?;
        if chain.is_provisional() {
            return Err(RpcError::unavailable(
                "capability reads require an ordinary signed tip",
            ));
        }
        Ok(pb::NetworkCapabilityResponse {
            genesis_hash: hex::encode(chain.pin),
            capability: Some(capability_to_proto(&lookup_capability(chain, &id)?)),
        })
    }

    fn prepare_capability_grant(
        &self,
        mut request: pb::NetworkCapabilityGrantRequest,
    ) -> Call<pb::NetworkDraft> {
        if request.methods.is_empty() || request.methods.len() > 32 {
            return Err(RpcError::bad_request("expected 1 to 32 capability methods"));
        }
        request.methods.sort();
        request.methods.dedup();
        self.prepare_contract(
            &request.genesis_hash,
            Address::parse_pq_account(request.sender)?,
            ContractPayload::GrantCapability {
                delegate: Address::parse_pq_account(request.delegate)?,
                contract_address: Address::parse_pq_contract(request.contract_address)?,
                methods: request.methods,
                expires_at_height: request.expires_at_height,
                max_gas_per_call: request.max_gas_per_call,
                max_calls_per_block: request.max_calls_per_block,
                delegate_as_actor: request.delegate_as_actor,
                fee_budget_satoshis: request.fee_budget.parse()?,
                storage_budget_bytes: request.storage_budget_bytes,
            },
            request.gas_limit,
        )
    }

    fn prepare_capability_top_up(
        &self,
        request: pb::NetworkCapabilityTopUpRequest,
    ) -> Call<pb::NetworkDraft> {
        self.prepare_contract(
            &request.genesis_hash,
            Address::parse_pq_account(request.sender)?,
            ContractPayload::TopUpCapability {
                capability_id: TransactionId::parse(request.capability_id)?,
                amount_satoshis: request.amount.parse()?,
            },
            request.gas_limit,
        )
    }

    fn prepare_capability_revoke(
        &self,
        request: pb::NetworkCapabilityRevokeRequest,
    ) -> Call<pb::NetworkDraft> {
        self.prepare_contract(
            &request.genesis_hash,
            Address::parse_pq_account(request.sender)?,
            ContractPayload::RevokeCapability {
                capability_id: TransactionId::parse(request.capability_id)?,
            },
            request.gas_limit,
        )
    }

    fn prepare_delegated_contract_call(
        &self,
        request: pb::NetworkDelegatedContractRequest,
    ) -> Call<pb::NetworkDraft> {
        let capability_id = TransactionId::parse(request.capability_id)?;
        self.prepare_delegated(
            &request.genesis_hash,
            Address::parse_pq_account(request.delegate)?,
            &capability_id,
            TransactionPayload::Contract(ContractPayload::Call {
                contract_address: Address::parse_pq_contract(request.contract_address)?,
                method: request.method,
                data: contract_call_args(&request.args_json)?,
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: Some(CapabilityAuthorization {
                    capability_id: capability_id.clone(),
                    sequence: request.sequence,
                    signature: String::new(),
                }),
            }),
            Some(request.gas_limit),
        )
    }

    fn prepare_delegated_file(
        &self,
        request: pb::NetworkDelegatedFileRequest,
    ) -> Call<pb::NetworkDraft> {
        let capability_id = TransactionId::parse(request.capability_id)?;
        self.prepare_delegated(
            &request.genesis_hash,
            Address::parse_pq_account(request.delegate)?,
            &capability_id,
            TransactionPayload::File(FilePayload {
                cid: request.cid,
                size: request.size,
                storage: "helia".into(),
                mime_type: None,
                filename: None,
                authorization: Some(CapabilityAuthorization {
                    capability_id: capability_id.clone(),
                    sequence: request.sequence,
                    signature: String::new(),
                }),
            }),
            None,
        )
    }

    fn prepare_delegated(
        &self,
        pin: &str,
        delegate: Address,
        capability_id: &TransactionId,
        payload: TransactionPayload,
        gas_limit: Option<u64>,
    ) -> Call<pb::NetworkDraft> {
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        self.producer(&history)?;
        check_pin(chain, pin)?;
        let capability = lookup_capability(chain, capability_id)?;
        if capability.delegate != delegate {
            return Err(RpcError::bad_request(
                "capability delegate does not match grant",
            ));
        }
        let tx = unsigned_delegated(chain, payload, gas_limit, capability.expires_at_height)?;
        check_wallet_payload(chain, &tx, true)?;
        make_delegated_draft(chain, tx, &capability)
    }

    fn read_height(&self, pin: &str) -> Call<u64> {
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        check_pin(chain, pin)?;
        Ok(chain.shell.index)
    }

    fn capture_contract_read_snapshot(&self, pin: &str) -> Call<ContractReadSnapshot> {
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        check_pin(chain, pin)?;
        if chain.is_provisional() {
            return Err(RpcError::unavailable(
                "contract views require an ordinary signed tip",
            ));
        }
        let mut executor = TransactionExecutor::new(super::Witnesses::default());
        // Charlie still uses the native 32-byte execution context projection.
        // The RPC anchor carries the full commitments from the same snapshot.
        executor.bind_chain_context(
            chain.genesis.chain_id.clone(),
            super::engine_hash(&chain.pin)?,
        );
        let vm = executor.vm(chain.genesis.params.vm_limits.clone(), super::RULES);
        let context = executor
            .chain_context()
            .cloned()
            .ok_or_else(|| RpcError::internal("missing authenticated view context"))?;
        Ok(ContractReadSnapshot::with_anchor(
            chain.state.contract_read_snapshot()?,
            vm,
            context,
            read_anchor(chain),
        ))
    }

    fn open_read_session(
        &self,
        request: pb::NetworkOpenReadSessionRequest,
    ) -> Call<pb::OpenReadSessionResponse> {
        if let Some(expected) = &request.expected_block_hash
            && (expected.len() != 96
                || !expected
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        {
            return Err(RpcError::bad_request("expected a full 48-byte block hash"));
        }
        self.read_sessions
            .observe_height(self.read_height(&request.genesis_hash)?);
        self.read_sessions
            .open_validated(request.expected_block_hash.as_deref(), || {
                self.capture_contract_read_snapshot(&request.genesis_hash)
            })
    }

    fn close_read_session(
        &self,
        request: pb::NetworkCloseReadSessionRequest,
    ) -> Call<pb::CloseReadSessionResponse> {
        self.read_height(&request.genesis_hash)?;
        self.read_sessions.close(&request.id)
    }

    fn get_contract_code_identity(
        &self,
        request: pb::NetworkContractCodeIdentityRequest,
    ) -> Call<pb::NetworkContractCodeIdentityResponse> {
        let address = Address::parse_pq_contract(request.contract_address)?;
        if !address.is_contract() {
            return Err(RpcError::bad_request("expected a contract address"));
        }
        self.read_sessions
            .observe_height(self.read_height(&request.genesis_hash)?);
        let permit = self.read_sessions.acquire(&request.read_session_id)?;
        let snapshot = permit.snapshot();
        let (hash, size, upgrade_authority) = snapshot.contract_code_identity(&address)?;
        Ok(pb::NetworkContractCodeIdentityResponse {
            address: address.to_string(),
            code_hash: hex::encode(hash),
            code_bytes: size,
            read_anchor: Some(snapshot.anchor.clone()),
            upgrade_authority: upgrade_authority.map(|authority| authority.to_string()),
        })
    }

    fn call_contract_view(
        &self,
        request: pb::NetworkCallViewRequest,
    ) -> Call<pb::NetworkCallViewResponse> {
        let address = Address::parse_pq_contract(request.contract_address)?;
        if !address.is_contract() {
            return Err(RpcError::bad_request("expected a contract address"));
        }
        check_method(&request.method)?;
        if request.args_json.len() > MAX_CONTRACT_ARGS {
            return Err(RpcError::bad_request("contract arguments exceed 32 KiB"));
        }
        let data = if request.args_json.is_empty() {
            ContractValue::Record(Default::default())
        } else {
            crate::wire::decode_contract_rpc_json(&request.args_json).map_err(RpcError::from)?
        };
        if !matches!(data, ContractValue::Record(_)) {
            return Err(RpcError::bad_request(
                "contract view arguments must be a record",
            ));
        }

        if let Some(id) = request.read_session_id.as_deref() {
            self.read_sessions
                .observe_height(self.read_height(&request.genesis_hash)?);
            let permit = self.read_sessions.acquire(id)?;
            return run_contract_view(permit.snapshot(), &address, &request.method, &data);
        }
        let snapshot = self.capture_contract_read_snapshot(&request.genesis_hash)?;
        run_contract_view(&snapshot, &address, &request.method, &data)
    }

    fn ready_at(&self, history: &History) -> Call<bool> {
        Ok(self.startup_ready.load(Ordering::Acquire)
            && !history.has_conflict()
            && local_ready(history.chain(), &self.account, &self.local_public_key)?)
    }

    fn producer(&self, history: &History) -> Call<()> {
        if history.has_conflict() {
            return Err(RpcError::unavailable(
                "production is frozen by conflicting signed histories",
            ));
        }
        let chain = history.chain();
        if chain.is_provisional() || self.account != chain.shell.validator_address {
            return Err(RpcError::unavailable(
                "submit to the current ordinary producer",
            ));
        }
        if !self.ready_at(history)? {
            return Err(RpcError::unavailable(
                "local producer requires startup sync, an active signing key, and minimum stake",
            ));
        }
        Ok(())
    }

    fn get_transaction(&self, request: pb::GetTxByIdRequest) -> Call<pb::NetworkTransaction> {
        let id = TransactionId::parse(request.tx_id)?;
        let mut history = lock_history(&self.history)?;
        transaction_status(&mut history, &self.directory, &id)
    }

    fn simulate_transaction(
        &self,
        request: pb::NetworkSimulationRequest,
    ) -> Call<pb::NetworkSimulation> {
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        self.producer(&history)?;
        if request
            .expected_block_hash
            .is_some_and(|hash| hash != hex::encode(chain.tip))
        {
            return Err(conflict("signed simulation tip changed"));
        }
        let original = decode_wallet_submission(
            chain,
            request
                .original
                .ok_or_else(|| RpcError::bad_request("signed original required"))?,
        )?;
        original.verified_witnesses(chain)?;
        let receipt = simulate_candidate(chain, &original)?;
        Ok(pb::NetworkSimulation {
            id: original.original_id().to_string(),
            success: receipt.success,
            gas_used: receipt.gas_used,
            fee_charged: receipt.fee_charged.to_string(),
            gas_refund: receipt.gas_refund.to_string(),
            event_count: receipt.events.len() as u32,
            read_anchor: Some(read_anchor(chain)),
            max_fee: receipt
                .fee_charged
                .checked_add(receipt.gas_refund)?
                .to_string(),
        })
    }

    fn submit(&self, request: pb::NetworkSubmitRequest) -> Call<pb::NetworkTransaction> {
        let (item, inbox, waits_for_peer) = {
            let mut history = lock_history(&self.history)?;
            let item = decode_wallet_submission(history.chain(), request)?;
            let existing = transaction_status(&mut history, &self.directory, &item.original_id())?;
            let waits_for_peer = file_waiting_enabled(history.chain())
                && matches!(item.tx.payload, TransactionPayload::File(_));
            let inbox = if waits_for_peer {
                Inbox::file_waiting(&self.directory)
            } else {
                Inbox::new(&self.directory)
            };
            if waits_for_peer && existing.status != "unknown" {
                check_retained_file(&mut history, &inbox, &existing, &item)?;
                return Ok(existing);
            }
            if let Err(error) = item.verified_witnesses(history.chain())
                && !confirmed_original(&mut history, &existing, &item)?
            {
                return Err(error.into());
            }
            if existing.status != "unknown" {
                return Ok(existing);
            }
            self.producer(&history)?;
            if inbox.pending()?.is_some() {
                return Err(conflict("a transaction already occupies the node inbox"));
            }
            (item, inbox, waits_for_peer)
        };
        let id = item.original_id();
        let archived = if let TransactionPayload::File(file) = &item.tx.payload
            && self.archive.verify(&file.cid, file.size).is_ok()
        {
            if waits_for_peer {
                self.archive
                    .verify_durable(&file.cid, file.size)
                    .map_err(RpcError::internal)?;
            }
            true
        } else {
            false
        };
        let mut history = lock_history(&self.history)?;
        let existing = transaction_status(&mut history, &self.directory, &id)?;
        if existing.status != "unknown" {
            if waits_for_peer {
                check_retained_file(&mut history, &inbox, &existing, &item)?;
            }
            return Ok(existing);
        }
        self.producer(&history)?;
        if inbox.pending()?.is_some() {
            return Err(conflict("a transaction already occupies the node inbox"));
        }
        check_candidate(history.chain(), &item)?;
        let mut staging = self
            .upload
            .lock()
            .map_err(|_| RpcError::internal("upload slot unavailable"))?;
        // Only an executable original can reserve durable staging. Its bytes
        // remain outside the archive until signed history confirms them.
        if let TransactionPayload::File(file) = &item.tx.payload
            && !archived
        {
            self.archive
                .reconcile_wallet_uploads(&history.chain().files, Some(&file.cid))
                .map_err(RpcError::internal)?;
            if staging
                .as_ref()
                .is_some_and(|upload| upload.id == id && upload.complete)
            {
                let upload = staging.take().expect("the completed upload slot is locked");
                self.archive
                    .retain_wallet_upload(&file.cid, file.size, upload.file)
                    .map_err(RpcError::internal)?;
            } else if self
                .archive
                .open_candidate_file(&file.cid, file.size)
                .is_err()
            {
                return Err(conflict("stage all original FILE bytes before submitting"));
            }
        }
        inbox.admit_wallet(item)?;
        if staging.as_ref().is_some_and(|upload| upload.id == id) {
            *staging = None;
        }
        transaction_status(&mut history, &self.directory, &id)
    }

    fn stage_file(
        &self,
        mut request: pb::NetworkStageFileRequest,
    ) -> Call<pb::NetworkStageFileResponse> {
        if request.content.is_empty() || request.content.len() > CHUNK {
            return Err(RpcError::bad_request("expected 1 to 1048576 staged bytes"));
        }
        let history = lock_history(&self.history)?;
        let chain = history.chain();
        let item = decode_wallet_submission(
            chain,
            request
                .signed
                .take()
                .ok_or_else(|| RpcError::bad_request("signed FILE required"))?,
        )?;
        item.verified_witnesses(chain)?;
        let TransactionPayload::File(file) = &item.tx.payload else {
            return Err(RpcError::bad_request(
                "signed transaction is not a FILE upload",
            ));
        };
        let end = request
            .offset
            .checked_add(request.content.len() as u64)
            .filter(|end| *end <= file.size)
            .ok_or_else(|| RpcError::bad_request("FILE chunk exceeds signed content length"))?;
        if chain.state.is_transaction_confirmed(&item.tx.id)? {
            drop(history);
            return verify_existing_chunk(&self.archive, &file.cid, file.size, &request);
        }
        self.producer(&history)?;
        check_expiry(chain, &item)?;
        if item.tx.capability_authorization().is_some() {
            check_wallet_capability(chain, &item.tx)?;
        }
        let waits_for_peer = file_waiting_enabled(chain);
        let inbox = if waits_for_peer {
            Inbox::file_waiting(&self.directory)
        } else {
            Inbox::new(&self.directory)
        };
        let pending = inbox.pending()?;
        let known = matches!(&pending, Some(Pending::Wallet(waiting))
            if waiting.original_id() == item.original_id());
        if waits_for_peer && pending.is_some() && !known {
            return Err(conflict("the original FILE is waiting for its peer"));
        }
        drop(history);
        if self.archive.has_object(&file.cid, file.size) {
            return verify_existing_chunk(&self.archive, &file.cid, file.size, &request);
        }
        if known {
            let mut saved = self
                .archive
                .open_candidate_file(&file.cid, file.size)
                .map_err(RpcError::internal)?;
            saved
                .seek(SeekFrom::Start(request.offset))
                .map_err(NodeError::from)?;
            let mut bytes = vec![0; request.content.len()];
            saved.read_exact(&mut bytes).map_err(NodeError::from)?;
            return check_saved_chunk(&bytes, file.size, &request);
        }
        let mut slot = self
            .upload
            .lock()
            .map_err(|_| RpcError::internal("upload slot unavailable"))?;
        if slot
            .as_ref()
            .is_some_and(|upload| upload.expires <= Instant::now())
        {
            *slot = None;
        }
        if slot.is_none() && request.offset == 0 {
            *slot = Some(Upload {
                id: item.tx.id.clone(),
                file: self
                    .archive
                    .open_wallet_upload()
                    .map_err(RpcError::internal)?,
                received: 0,
                expires: Instant::now() + UPLOAD_IDLE,
                complete: false,
            });
        }
        let Some(upload) = slot.as_mut().filter(|upload| upload.id == item.tx.id) else {
            return Err(conflict(
                "resume at offset zero or wait for the current upload",
            ));
        };
        let reader = upload.file.as_file_mut();
        if request.offset < upload.received && end <= upload.received {
            reader
                .seek(SeekFrom::Start(request.offset))
                .map_err(NodeError::from)?;
            let mut previous = vec![0; request.content.len()];
            reader.read_exact(&mut previous).map_err(NodeError::from)?;
            if previous != request.content {
                return Err(conflict("staged bytes differ at the original offset"));
            }
        } else if request.offset == upload.received {
            reader
                .seek(SeekFrom::Start(request.offset))
                .map_err(NodeError::from)?;
            reader
                .write_all(&request.content)
                .map_err(NodeError::from)?;
            upload.received = end;
        } else {
            return Err(conflict(
                "FILE chunk offset does not equal the next expected offset",
            ));
        }
        if upload.received == file.size && !upload.complete {
            reader.seek(SeekFrom::Start(0)).map_err(NodeError::from)?;
            let observed = describe_reader(reader.take(file.size + 1))?;
            if observed.cid != file.cid || observed.size != file.size {
                *slot = None;
                return Err(RpcError::bad_request(
                    "staged FILE does not match signed CID and size",
                ));
            }
            reader.sync_all().map_err(NodeError::from)?;
            upload.complete = true;
        }
        upload.expires = Instant::now() + UPLOAD_IDLE;
        Ok(pb::NetworkStageFileResponse {
            next_offset: upload.received,
            complete: upload.complete,
        })
    }

    fn read_file(&self, request: pb::NetworkReadFileRequest) -> Call<pb::NetworkFileChunk> {
        validate_cid(&request.cid)?;
        let (pin, size) = {
            let history = lock_history(&self.history)?;
            let chain = history.chain();
            (
                chain.pin,
                chain
                    .files
                    .active_size(&request.cid)
                    .ok_or_else(|| RpcError::not_found("FILE has no active reference"))?,
            )
        };
        if request.offset >= size {
            return Err(RpcError::bad_request(
                "offset is outside the confirmed FILE",
            ));
        }
        let mut content = vec![0; (size - request.offset).min(CHUNK as u64) as usize];
        self.archive
            .read_chunk(&request.cid, size, request.offset, &mut content)
            .map_err(|_| RpcError::unavailable("verified FILE bytes unavailable"))?;
        Ok(pb::NetworkFileChunk {
            genesis_hash: hex::encode(pin),
            size,
            offset: request.offset,
            content,
        })
    }
}

fn historical_event_start(upper: u64, requested: u64) -> Call<u64> {
    let interval = super::checkpoint::INTERVAL;
    if requested == 0 {
        return Ok(upper.saturating_sub(1) / interval * interval + 1);
    }
    if requested > upper.max(1) {
        return Err(RpcError::bad_request(
            "event range starts above the anchored height",
        ));
    }
    if upper.saturating_sub(requested) >= interval {
        return Err(RpcError::bad_request(
            "historical event queries cover at most one checkpoint interval",
        ));
    }
    Ok(requested)
}

fn event_query(request: &pb::NetworkEventPageRequest) -> Call<(Address, usize)> {
    let address = Address::parse_pq_contract(&request.contract_address)?;
    if !address.is_contract()
        || request.offset > MAX_EVENT_OFFSET
        || request.offset > 0 && (request.anchor.is_none() || request.from_height == 0)
        || request.before_height.is_some() && (!request.historical || request.anchor.is_none())
    {
        return Err(RpcError::bad_request(
            "invalid anchored contract event query",
        ));
    }
    if let Some(name) = request.event_name.as_deref() {
        check_method(name)?;
    }
    Ok((address, page_limit(request.limit, 10)?))
}

fn matches_event(event: &ContractEvent, address: &Address, name: Option<&str>) -> bool {
    &event.contract_address == address && name.is_none_or(|name| event.event_name == name)
}

fn matching_events<'a>(
    receipts: &'a [ExecutionReceipt],
    address: &'a Address,
    name: Option<&'a str>,
) -> impl Iterator<Item = &'a ContractEvent> {
    receipts
        .iter()
        .flat_map(|receipt| &receipt.events)
        .filter(move |event| matches_event(event, address, name))
}

fn encode_event(event: &ContractEvent) -> Option<(pb::NetworkEvent, usize)> {
    let wire = contract_event_to_proto(event);
    let encoded = pb::NetworkEvent {
        contract_address: wire.contract_address,
        tx_id: wire.tx_id,
        event_name: wire.event_name,
        data_json: wire.data_json,
        height: event.block_index,
        timestamp_ms: event.timestamp_ms,
        event_index: event.event_index,
    };
    let bytes = encoded.encoded_len() + 8;
    (bytes <= MAX_VIEW_RESPONSE).then_some((encoded, bytes))
}

fn event_page(
    request: pb::NetworkEventPageRequest,
    anchor: pb::NetworkHistoryPoint,
    from_height: u64,
    total: u64,
    selected: impl Iterator<Item = Option<(pb::NetworkEvent, usize)>>,
) -> Call<pb::NetworkEventPage> {
    let mut events = Vec::new();
    let mut bytes = 0usize;
    for item in selected {
        let Some((event, len)) = item else { break };
        bytes += len;
        if bytes > MAX_VIEW_RESPONSE {
            break;
        }
        events.push(event);
    }
    if u64::from(request.offset) < total && events.is_empty() {
        return Err(RpcError::unavailable(
            "contract event exceeds response limit",
        ));
    }
    let next = request.offset + events.len() as u32;
    Ok(pb::NetworkEventPage {
        genesis_hash: request.genesis_hash,
        anchor: Some(anchor),
        events,
        offset: (u64::from(next) < total && next <= MAX_EVENT_OFFSET).then_some(next),
        total,
        from_height,
    })
}

fn page_limit(value: u32, max: u32) -> Call<usize> {
    if !(1..=max).contains(&value) {
        return Err(RpcError::bad_request(format!(
            "page limit must be between 1 and {max}"
        )));
    }
    Ok(value as usize)
}

fn parse_file_cursor(value: &str) -> Call<[u8; 32]> {
    let id = TransactionId::parse(value)?;
    if id.to_string() != value {
        return Err(RpcError::bad_request("expected a canonical FILE cursor"));
    }
    Ok(*id.as_bytes())
}

fn parse_token_id(value: &str) -> Call<u128> {
    value
        .parse::<u128>()
        .ok()
        .filter(|id| id.to_string() == value)
        .ok_or_else(|| RpcError::bad_request("expected a canonical token ID"))
}

fn token_row(id: u128, balance: u128, record: TokenRecord) -> Call<pb::NetworkAccountToken> {
    let kind = match record.token_type {
        0 => "fungible",
        1 => "nft",
        _ => return Err(RpcError::internal("invalid token registry kind")),
    };
    Ok(pb::NetworkAccountToken {
        token_id: id.to_string(),
        name: record.name,
        symbol: record.symbol,
        kind: kind.to_owned(),
        balance: balance.to_string(),
        uri: record.uri,
        creator: record.creator.to_string(),
    })
}

fn history_anchor(
    history: &mut History,
    pin: &str,
    requested: Option<pb::NetworkHistoryPoint>,
) -> Call<pb::NetworkHistoryPoint> {
    history.ensure_healthy()?;
    let chain = history.chain();
    check_pin(chain, pin)?;
    if chain.is_provisional() {
        return Err(RpcError::unavailable(
            "wait for an ordinary signed history tip",
        ));
    }
    let current = pb::NetworkHistoryPoint {
        height: chain.shell.index,
        block_hash: hex::encode(chain.tip),
    };
    let Some(requested) = requested else {
        return Ok(current);
    };
    if requested == current {
        return Ok(current);
    }
    let observed = if requested.height == 0 {
        Some(hex::encode(chain.pin))
    } else if requested.height < current.height {
        let block = history.block(requested.height)?;
        block
            .filter(|block| !block.provisional)
            .map(|block| {
                let chain = history.chain();
                block.id(&chain.genesis, &chain.pin).map(hex::encode)
            })
            .transpose()?
    } else {
        None
    };
    if observed.as_deref() != Some(requested.block_hash.as_str()) {
        return Err(conflict(
            "the requested signed history anchor is unavailable",
        ));
    }
    Ok(requested)
}

fn run_contract_view(
    snapshot: &ContractReadSnapshot,
    address: &Address,
    method: &str,
    data: &ContractValue,
) -> Call<pb::NetworkCallViewResponse> {
    let result = snapshot.execute_view(address, method, data)?;
    let return_value_json = result
        .return_value
        .as_ref()
        .map(crate::wire::encode_contract_rpc_json)
        .transpose()?
        .unwrap_or_else(|| b"null".to_vec());
    if return_value_json.len() > MAX_VIEW_RESPONSE {
        return Err(RpcError::bad_request(
            "contract view response exceeds 256 KiB",
        ));
    }
    Ok(pb::NetworkCallViewResponse {
        return_value_json,
        read_anchor: Some(snapshot.anchor.clone()),
    })
}

fn read_anchor(chain: &Chain) -> pb::ReadAnchor {
    pb::ReadAnchor {
        chain_id: chain.genesis.chain_id.to_string(),
        genesis_hash: hex::encode(chain.pin),
        block_index: chain.shell.index,
        block_hash: hex::encode(chain.tip),
        state_hash: hex::encode(chain.tree.root()),
        protocol_version: chain.shell.protocol_version,
        timestamp_ms: chain.shell.timestamp_ms,
    }
}

fn make_draft(chain: &Chain, tx: Transaction, input: Amount) -> Call<pb::NetworkDraft> {
    let available = input.checked_sub(capability_escrow(&tx.payload))?;
    let fee = tx.outputs.iter().try_fold(available, |remaining, out| {
        remaining.checked_sub(out.amount_satoshis)
    })?;
    wallet_draft(chain, tx, input, fee, None, None)
}

fn make_delegated_draft(
    chain: &Chain,
    tx: Transaction,
    capability: &DeviceCapability,
) -> Call<pb::NetworkDraft> {
    let fee = check_wallet_capability(chain, &tx)?;
    wallet_draft(
        chain,
        tx,
        Amount::ZERO,
        fee,
        Some(capability_to_proto(capability)),
        None,
    )
}

fn wallet_draft(
    chain: &Chain,
    tx: Transaction,
    input: Amount,
    fee: Amount,
    sponsorship: Option<pb::DeviceCapability>,
    retirement: Option<TransactionId>,
) -> Call<pb::NetworkDraft> {
    let signer = match &sponsorship {
        Some(capability) => Address::parse_pq_account(&capability.delegate)?,
        None => tx
            .single_signer()
            .cloned()
            .ok_or_else(|| RpcError::bad_request("wallet input owner required"))?,
    };
    let key_epoch = chain
        .account_authority(&signer)
        .map(|value| value.key_epoch)
        .unwrap_or(0);
    let tx = SignedTx {
        tx,
        retire: retirement,
        witnesses: BTreeMap::new(),
    };
    Ok(pb::NetworkDraft {
        genesis_hash: hex::encode(chain.pin),
        signing_digest: tx.witness_message(&chain.pin, &signer, key_epoch)?.to_vec(),
        transaction: Some(transaction_to_proto(&tx.tx)),
        input_amount: input.to_string(),
        fee: fee.to_string(),
        sponsorship,
        retired_upload_id: tx.retire.as_ref().map(ToString::to_string),
        key_epoch,
    })
}

fn lookup_capability(chain: &Chain, id: &TransactionId) -> Call<DeviceCapability> {
    chain
        .state
        .device_capabilities()
        .get(id)?
        .ok_or_else(|| RpcError::not_found("wallet capability not found"))
}

fn check_wallet_capability(chain: &Chain, tx: &Transaction) -> Call<Amount> {
    let authorization = tx
        .capability_authorization()
        .ok_or_else(|| RpcError::bad_request("capability authorization required"))?;
    let next_height = chain
        .shell
        .index
        .checked_add(1)
        .ok_or_else(|| RpcError::internal("height overflow"))?;
    validate_capability_authorization(&chain.state, tx, next_height)?;
    let capability = lookup_capability(chain, &authorization.capability_id)?;
    let fee = crate::consensus::calculate_required_fee(tx, &chain.genesis.params)?;
    if fee > capability.fee_balance_satoshis {
        return Err(RpcError::bad_request("capability fee vault exhausted"));
    }
    Ok(fee)
}

fn contract_call_args(bytes: &[u8]) -> Call<serde_json::Value> {
    if bytes.len() > MAX_CONTRACT_ARGS {
        return Err(RpcError::bad_request("contract arguments exceed 32 KiB"));
    }
    if bytes.is_empty() {
        return Ok(serde_json::json!({}));
    }
    crate::wire_admission::check_payload_json(bytes)?;
    serde_json::from_slice(bytes)
        .map_err(|_| RpcError::bad_request("invalid contract argument JSON"))
}

fn check_method(method: &str) -> Call<()> {
    if method.is_empty() || method.len() > 128 || method.chars().any(char::is_control) {
        return Err(RpcError::bad_request(
            "expected a contract method of 1 to 128 bytes",
        ));
    }
    Ok(())
}

fn check_contract(payload: &ContractPayload, gas: Option<u64>, delegated: bool) -> Call<()> {
    if !gas.is_some_and(|value| value > 0 && value <= i64::MAX as u64) {
        return Err(RpcError::bad_request(
            "a positive contract gas limit is required",
        ));
    }
    match payload {
        ContractPayload::Deploy {
            code,
            salt,
            upgrade_authority,
        } if !delegated
            && !code.is_empty()
            && code.len() <= MAX_CONTRACT_CODE
            && !salt.is_empty()
            && salt.len() <= 128
            && !salt.chars().any(char::is_control)
            && upgrade_authority
                .as_ref()
                .is_none_or(|address| !address.is_contract()) =>
        {
            Ok(())
        }
        ContractPayload::Call {
            contract_address,
            method,
            data,
            value_satoshis,
            token_spend,
            authorization,
        } if contract_address.is_contract()
            && data.is_object()
            && value_satoshis.is_zero()
            && token_spend.is_none()
            && authorization.is_some() == delegated =>
        {
            check_method(method)?;
            if serde_json::to_vec(data).map_err(NodeError::from)?.len() > MAX_CONTRACT_ARGS {
                return Err(RpcError::bad_request("contract arguments exceed 32 KiB"));
            }
            Ok(())
        }
        ContractPayload::GrantCapability {
            delegate,
            contract_address,
            methods,
            expires_at_height,
            max_gas_per_call,
            max_calls_per_block,
            fee_budget_satoshis,
            ..
        } if !delegated
            && !delegate.is_contract()
            && contract_address.is_contract()
            && !methods.is_empty()
            && methods.len() <= 32
            && methods.windows(2).all(|pair| pair[0] < pair[1])
            && *expires_at_height > 0
            && *max_gas_per_call > 0
            && (1..=1024).contains(max_calls_per_block)
            && !fee_budget_satoshis.is_zero() =>
        {
            for method in methods {
                check_method(method)?;
            }
            Ok(())
        }
        ContractPayload::TopUpCapability {
            amount_satoshis, ..
        } if !delegated && !amount_satoshis.is_zero() => Ok(()),
        ContractPayload::RevokeCapability { .. } if !delegated => Ok(()),
        _ => Err(RpcError::bad_request(
            "expected a bounded deployment, zero-value call, or capability lifecycle action",
        )),
    }
}

fn verify_existing_chunk(
    archive: &FileArchive,
    cid: &str,
    size: u64,
    request: &pb::NetworkStageFileRequest,
) -> Call<pb::NetworkStageFileResponse> {
    let mut bytes = vec![0; request.content.len()];
    archive
        .read_chunk(cid, size, request.offset, &mut bytes)
        .map_err(RpcError::internal)?;
    check_saved_chunk(&bytes, size, request)
}

fn check_saved_chunk(
    bytes: &[u8],
    size: u64,
    request: &pb::NetworkStageFileRequest,
) -> Call<pb::NetworkStageFileResponse> {
    if bytes != request.content {
        return Err(conflict("FILE bytes differ at the original offset"));
    }
    Ok(pb::NetworkStageFileResponse {
        next_offset: size,
        complete: true,
    })
}

fn conflict(message: &str) -> RpcError {
    RpcError {
        status: 409,
        message: message.into(),
    }
}

fn check_pin(chain: &Chain, pin: &str) -> Result<()> {
    if pin != hex::encode(chain.pin) {
        return Err(NodeError::invalid(
            "genesis",
            "signed genesis does not match RPC chain pin",
        ));
    }
    Ok(())
}

fn decode_wallet_submission(chain: &Chain, request: pb::NetworkSubmitRequest) -> Call<SignedTx> {
    check_pin(chain, &request.genesis_hash)?;
    let raw = request
        .transaction
        .ok_or_else(|| RpcError::bad_request("transaction required"))?;
    if raw.inputs.len() > 1
        || raw.outputs.len() > 2
        || raw.payload_json.len() > MESSAGE_OVERHEAD
        || request.signature.len() != chain.genesis.suite.signature_len()
        || request.signer_public_key.len() != chain.genesis.suite.public_key_len()
    {
        return Err(RpcError::bad_request(
            "expected a bounded one-input ML-DSA-65 transaction",
        ));
    }
    let tx = transaction_from_proto(&raw)
        .map_err(|_| RpcError::bad_request("invalid wallet transaction encoding"))?;
    if tx.chain_id != chain.genesis.chain_id || tx.expiry_height.is_none() {
        return Err(RpcError::bad_request(
            "unexpected wallet transaction domain or expiry",
        ));
    }
    let delegated = tx.capability_authorization().is_some();
    let retire = request
        .retired_upload_id
        .map(TransactionId::parse)
        .transpose()?;
    let signer = if let Some(authorization) = tx.capability_authorization() {
        if !tx.inputs.is_empty() || !tx.outputs.is_empty() || !authorization.signature.is_empty() {
            return Err(RpcError::bad_request(
                "unexpected delegated signature or UTXOs",
            ));
        }
        Address::parse_pq_account(
            request
                .delegated_signer
                .ok_or_else(|| RpcError::bad_request("delegated signer required"))?,
        )?
    } else {
        let owner = tx
            .single_signer()
            .ok_or_else(|| RpcError::bad_request("wallet input owner required"))?;
        if request.delegated_signer.is_some()
            || tx.inputs.len() != 1
            || tx.outputs.first().map(|out| &out.address) != Some(owner)
            || tx.outputs.iter().any(|out| out.amount_satoshis.is_zero())
        {
            return Err(RpcError::bad_request("unexpected wallet input or outputs"));
        }
        owner.clone()
    };
    if retire.is_some() {
        if delegated
            || tx.tx_type != TransactionType::Transfer
            || tx.payload != TransactionPayload::Transfer
            || tx.gas_limit.is_some()
            || tx.outputs.len() != 1
        {
            return Err(RpcError::bad_request(
                "invalid owner FILE retirement envelope",
            ));
        }
    } else {
        check_wallet_payload(chain, &tx, delegated)?;
    }
    let item = SignedTx {
        tx,
        retire,
        witnesses: BTreeMap::from([(
            signer,
            TxWitness {
                public_key: request.signer_public_key,
                key_epoch: request.key_epoch,
                signature: request.signature,
            },
        )]),
    };
    item.commitment(&chain.genesis, &chain.pin)?;
    Ok(item)
}

fn confirmed_original(
    history: &mut History,
    observed: &pb::NetworkTransaction,
    item: &SignedTx,
) -> Result<bool> {
    let Some(height) = observed.height.filter(|_| observed.status == "confirmed") else {
        return Ok(false);
    };
    let Some(block) = history.block(height)? else {
        return Err(super::consensus_error(
            "confirmed transaction block is missing",
        ));
    };
    let Some(original) = block
        .transactions
        .iter()
        .find(|tx| tx.original_id() == item.original_id())
    else {
        return Err(super::consensus_error(
            "confirmed transaction is missing from its block",
        ));
    };
    let chain = history.chain();
    Ok(original.commitment(&chain.genesis, &chain.pin)?
        == item.commitment(&chain.genesis, &chain.pin)?)
}

fn check_retained_file(
    history: &mut History,
    inbox: &Inbox<'_>,
    observed: &pb::NetworkTransaction,
    item: &SignedTx,
) -> Call<()> {
    let exact = if observed.status == "confirmed" {
        confirmed_original(history, observed, item)?
    } else if let Some((original, _)) = inbox.retained_file(&item.original_id())? {
        let chain = history.chain();
        original.commitment(&chain.genesis, &chain.pin)?
            == item.commitment(&chain.genesis, &chain.pin)?
    } else {
        false
    };
    if !exact {
        return Err(conflict("signed FILE differs from the retained original"));
    }
    Ok(())
}

fn check_wallet_payload(chain: &Chain, tx: &Transaction, delegated: bool) -> Call<()> {
    let outputs = if delegated { 0 } else { 1 };
    match &tx.payload {
        TransactionPayload::Transfer
            if !delegated
                && tx.tx_type == TransactionType::Transfer
                && tx.gas_limit.is_none()
                && tx.outputs.len() == 2
                && tx.outputs[1].address != tx.outputs[0].address
                && tx.outputs[1].address.is_pq_account() => {}
        TransactionPayload::File(file)
            if tx.tx_type == TransactionType::File
                && tx.gas_limit.is_none()
                && tx.outputs.len() == outputs
                && file.authorization.is_some() == delegated
                && file.storage == "helia"
                && file.filename.is_none()
                && file.mime_type.is_none()
                && file.size > 0
                && file.size <= chain.genesis.params.max_file_bytes =>
        {
            validate_cid(&file.cid)?;
        }
        TransactionPayload::Contract(payload)
            if tx.tx_type == TransactionType::Contract && tx.outputs.len() == outputs =>
        {
            check_contract(payload, tx.gas_limit, delegated)?;
        }
        _ => {
            return Err(RpcError::bad_request(
                "unsupported wallet transaction payload",
            ));
        }
    }
    Ok(())
}

fn check_expiry(chain: &Chain, item: &SignedTx) -> Result<()> {
    if !item.tx.expiry_height.is_some_and(|height| {
        height > chain.shell.index
            && height
                <= chain
                    .shell
                    .index
                    .saturating_add(wallet_validity(&item.tx.payload))
    }) {
        return Err(NodeError::invalid(
            "expiry_height",
            "original wallet transaction is outside its admissible height window",
        ));
    }
    Ok(())
}

/// Run the same ordinary consensus transition without creating a producer signature.
pub(super) fn check_candidate(chain: &Chain, item: &SignedTx) -> Result<()> {
    if !simulate_candidate(chain, item)?.success {
        return Err(NodeError::consensus(
            "wallet transaction candidate did not execute successfully",
        ));
    }
    Ok(())
}

fn simulate_candidate(chain: &Chain, item: &SignedTx) -> Result<ExecutionReceipt> {
    check_expiry(chain, item)?;
    let height = chain
        .shell
        .index
        .checked_add(1)
        .ok_or_else(|| NodeError::consensus("height overflow"))?;
    let timestamp = wall_time_ms()?.max(
        chain
            .shell
            .timestamp_ms
            .saturating_add(chain.genesis.params.block_interval_ms),
    );
    let draft = SignedBlock {
        height,
        timestamp,
        parent: chain.tip,
        producer: chain.shell.validator_address.clone(),
        succession: None,
        provisional: false,
        transactions: vec![item.clone()],
        state_root: [0; 48],
        signature: Vec::new(),
    };
    draft.id(&chain.genesis, &chain.pin)?;
    let (_, receipts) = chain.evaluate(&draft, &[0; 48])?;
    receipts
        .into_iter()
        .find(|receipt| receipt.tx_id == item.tx.id)
        .ok_or_else(|| NodeError::consensus("missing original candidate receipt"))
}

fn file_waiting_enabled(chain: &Chain) -> bool {
    chain.genesis.params.file_min_peer_acks_for_mining == HOSTED_FILE_PEER_ACKS
}

fn block_summary(block: &SignedBlock, hash: String) -> pb::NetworkBlockSummary {
    pb::NetworkBlockSummary {
        height: block.height,
        block_hash: hash,
        parent_hash: hex::encode(block.parent),
        state_root: hex::encode(block.state_root),
        producer: block.producer.to_string(),
        timestamp_ms: block.timestamp,
        transaction_count: block.transactions.len() as u32,
        provisional: block.provisional,
    }
}

fn block_transaction(
    index: u32,
    item: &SignedTx,
    id: &TransactionId,
    outcome: TransactionOutcome,
    block_hash: &str,
    genesis_hash: &str,
) -> Call<pb::NetworkBlockTransaction> {
    let tx = &item.tx;
    let sender = tx.single_signer().or_else(|| {
        if tx.inputs.is_empty() && item.witnesses.len() == 1 {
            item.witnesses.keys().next()
        } else {
            None
        }
    });
    let contract_address = outcome
        .contract_address(item)?
        .map(|address| address.to_string());
    let (kind, method, file) = signed_transaction_details(item)?;
    Ok(pb::NetworkBlockTransaction {
        index,
        id: id.to_string(),
        kind: kind.into(),
        sender: sender.map(ToString::to_string),
        contract_address: contract_address.clone(),
        method: method.map(str::to_owned),
        file_cid: file.map(|file| file.cid.clone()),
        file_size: file.map(|file| file.size),
        retired_upload_id: item.retire.as_ref().map(ToString::to_string),
        receipt: Some(confirmed_transaction_response(
            id,
            outcome,
            block_hash,
            genesis_hash,
            contract_address,
            Some(index),
        )),
        input_count: tx.inputs.len() as u32,
        outputs: tx.outputs.iter().map(pb::TxOutput::from).collect(),
        timestamp_ms: tx.timestamp_ms,
        expiry_height: tx.expiry_height,
        gas_limit: tx.gas_limit,
    })
}

fn signed_transaction_details(
    item: &SignedTx,
) -> Call<(&'static str, Option<&str>, Option<&FilePayload>)> {
    Ok(match &item.tx.payload {
        TransactionPayload::Transfer if item.retire.is_some() => ("file_retirement", None, None),
        TransactionPayload::Transfer => ("transfer", None, None),
        TransactionPayload::File(file) => ("file_upload", None, Some(file)),
        TransactionPayload::Contract(payload) => match payload {
            ContractPayload::Deploy { .. } => ("contract_deploy", None, None),
            ContractPayload::Upgrade { .. } => ("contract_upgrade", None, None),
            ContractPayload::Call { method, .. } => ("contract_call", Some(method.as_str()), None),
            ContractPayload::GrantCapability { .. } => ("capability_grant", None, None),
            ContractPayload::RevokeCapability { .. } => ("capability_revoke", None, None),
            ContractPayload::TopUpCapability { .. } => ("capability_top_up", None, None),
            ContractPayload::ScheduleCall { method, .. } => {
                ("scheduled_call", Some(method.as_str()), None)
            }
            ContractPayload::CancelScheduledCall { .. } => ("scheduled_cancel", None, None),
        },
        TransactionPayload::Coinbase => {
            return Err(RpcError::internal(
                "unexpected coinbase in signed transaction list",
            ));
        }
    })
}

fn confirmed_transaction_response(
    id: &TransactionId,
    outcome: TransactionOutcome,
    block_hash: &str,
    genesis_hash: &str,
    contract_address: Option<String>,
    block_transaction_index: Option<u32>,
) -> pb::NetworkTransaction {
    pb::NetworkTransaction {
        id: id.to_string(),
        status: "confirmed".into(),
        height: Some(outcome.height),
        block_hash: Some(block_hash.into()),
        success: Some(outcome.success),
        genesis_hash: genesis_hash.into(),
        contract_address,
        gas_used: Some(outcome.gas_used),
        fee_charged: Some(outcome.fee_charged.to_string()),
        gas_refund: Some(outcome.gas_refund.to_string()),
        event_count: Some(outcome.event_count),
        block_transaction_index,
    }
}

fn execution_page(
    request: &pb::NetworkBlockExecutionRequest,
    anchor: pb::NetworkHistoryPoint,
    block: &SignedBlock,
    receipts: &[ExecutionReceipt],
    limit: usize,
    replayed: bool,
) -> Call<pb::NetworkBlockExecution> {
    let scheduled_count = receipts
        .len()
        .checked_sub(block.transactions.len())
        .ok_or_else(|| RpcError::internal("missing signed transaction executions"))?;
    let offset = request.offset as usize;
    if offset > 0 && offset >= receipts.len() {
        return Err(RpcError::bad_request(
            "block execution cursor is out of range",
        ));
    }
    let mut page = pb::NetworkBlockExecution {
        genesis_hash: request.genesis_hash.clone(),
        anchor: Some(anchor),
        receipts: Vec::with_capacity(limit),
        next_offset: None,
        total: u32::try_from(receipts.len())
            .map_err(|_| RpcError::internal("too many block executions"))?,
        replayed,
    };
    let base_size = page.encoded_len() + 6;
    let mut size = base_size;
    for (index, receipt) in receipts.iter().enumerate().skip(offset).take(limit) {
        let block_transaction_index = index.checked_sub(scheduled_count);
        let mut wire = receipt_to_proto(receipt, block.height, None);
        wire.block_hash = Some(request.expected_block_hash.clone());
        if let Some(ordinal) = block_transaction_index {
            let signed = &block.transactions[ordinal];
            if receipt.tx_id != signed.tx.id {
                return Err(RpcError::internal(
                    "receipt does not match the signed transaction",
                ));
            }
            if signed.retire.is_some() {
                wire.tx_id = signed.original_id().to_string();
            }
        }
        let mut row = pb::NetworkBlockExecutionReceipt {
            receipt: Some(wire),
            block_transaction_index: block_transaction_index.map(|ordinal| ordinal as u32),
            details_complete: true,
        };
        let mut cost = row.encoded_len() + 4;
        if base_size + cost > MAX_BLOCK_DETAIL_BYTES {
            let receipt = row.receipt.as_mut().expect("receipt was just encoded");
            receipt.events.clear();
            receipt.call_tree.clear();
            row.details_complete = false;
            cost = row.encoded_len() + 4;
        }
        if size + cost > MAX_BLOCK_DETAIL_BYTES {
            if page.receipts.is_empty() {
                return Err(RpcError::internal(
                    "receipt metadata exceeds block execution budget",
                ));
            }
            break;
        }
        page.receipts.push(row);
        size += cost;
    }
    let next = offset + page.receipts.len();
    page.next_offset = (next < receipts.len()).then_some(next as u32);
    Ok(page)
}

fn transaction_status(
    history: &mut History,
    directory: &Path,
    id: &TransactionId,
) -> Call<pb::NetworkTransaction> {
    let inbox = Inbox::new(directory);
    let mut reply = pb::NetworkTransaction {
        id: id.to_string(),
        status: "unknown".into(),
        genesis_hash: hex::encode(history.chain().pin),
        ..Default::default()
    };
    if let Some((outcome, digest, address, index)) = history.outcome(id)? {
        return Ok(confirmed_transaction_response(
            id,
            outcome,
            &hex::encode(digest),
            &reply.genesis_hash,
            address.map(|address| address.to_string()),
            index,
        ));
    } else if file_waiting_enabled(history.chain())
        && let Some((_, rejected)) = Inbox::file_waiting(directory).retained_file(id)?
    {
        reply.status = if rejected { "rejected" } else { "queued" }.into();
    } else if matches!(inbox.pending()?, Some(Pending::Wallet(item)) if &item.original_id() == id) {
        reply.status = "queued".into();
    } else if inbox.was_rejected(id)? {
        reply.status = "rejected".into();
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_chain::{SigningKey, demo::fixture, signatures::Suite};
    use crate::types::PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS;
    use crate::unixfs::describe_bytes;

    #[test]
    fn historical_events_share_the_replay_budget_and_page_window() {
        let interval = super::super::checkpoint::INTERVAL;
        assert_eq!(
            historical_event_start(interval + 2, 0).unwrap(),
            interval + 1
        );
        assert_eq!(historical_event_start(interval + 2, 3).unwrap(), 3);
        assert_eq!(
            historical_event_start(interval + 2, 2).unwrap_err().status,
            400
        );
        let online = AtomicBool::new(false);
        let started = Instant::now();
        assert!(!replay_cancelled(&online, &online, started));
        assert!(replay_cancelled(
            &online,
            &online,
            started - HISTORICAL_REPLAY_TIMEOUT
        ));
        let disconnected = AtomicBool::new(true);
        assert!(replay_cancelled(&online, &disconnected, started));
    }

    #[test]
    fn signed_block_pages_and_historical_execution_share_the_original_scope() {
        let (genesis, signer, other_signer, owner, other) = fixture(Suite::MlDsa65).unwrap();
        let subsidy = genesis.params.block_subsidy_satoshis;
        let pin = genesis.id().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        drop(History::create(path, genesis, pin).unwrap());
        let state = |history| State {
            directory: path.to_path_buf(),
            account: owner.clone(),
            local_public_key: signer.public_key().to_vec(),
            startup_ready: Arc::new(AtomicBool::new(true)),
            history: Arc::new(Mutex::new(history)),
            archive: Arc::new(FileArchive::new(path.join("objects"))),
            upload: Mutex::new(None),
            archive_check: Mutex::new(None),
            read_sessions: Arc::new(ReadSessions::default()),
            historical_replay: Arc::new(Semaphore::new(1)),
            block_reads: Arc::new(Semaphore::new(1)),
        };
        let rpc = state(
            History::open_for_service(path, pin, Some(ReceiptCacheLimits::default())).unwrap(),
        );
        let code = ": main 42 \"Written\" emit-event ;";
        let salt = "signed-block-execution";
        let address =
            crate::executor::derive_contract_deployment_address(&other, code, salt, false).unwrap();
        let signed = |chain: &Chain, tx: Transaction, account: &Address, key: &SigningKey| {
            SignedTx {
                tx,
                retire: None,
                witnesses: BTreeMap::new(),
            }
            .sign_owner(chain, account, key)
            .unwrap()
        };
        let commit = |txs: &dyn Fn(&Chain) -> Vec<SignedTx>| {
            let mut history = lock_history(&rpc.history).unwrap();
            let chain = history.chain();
            let block = chain
                .propose(
                    chain.shell.timestamp_ms + chain.genesis.params.block_interval_ms,
                    owner.clone(),
                    txs(chain),
                    &rpc.archive,
                    &signer,
                )
                .unwrap();
            let id = block.id(&chain.genesis, &pin).unwrap();
            let receipts = history.commit(&block).unwrap();
            (hex::encode(id), block, receipts)
        };
        let amount = Amount::from_satoshis(12_345);
        let (first_hash, first_block, first_receipts) = commit(&|chain| {
            let (transfer, _) = unsigned_operation(
                chain,
                &owner,
                &Operation::Transfer {
                    recipient: other.clone(),
                    amount,
                },
            )
            .unwrap();
            let (deploy, _) = unsigned_contract(
                chain,
                &other,
                ContractPayload::Deploy {
                    code: code.into(),
                    salt: salt.into(),
                    upgrade_authority: None,
                },
                10_000,
            )
            .unwrap();
            vec![
                signed(chain, transfer, &owner, &signer),
                signed(chain, deploy, &other, &other_signer),
            ]
        });
        let mut request = pb::NetworkBlockRequest {
            genesis_hash: hex::encode(pin),
            height: 1,
            limit: 1,
            ..Default::default()
        };
        let first = rpc.get_block(request.clone()).unwrap();
        assert_eq!(first.signature, first_block.signature);
        assert_eq!(first.block.as_ref().unwrap().transaction_count, 2);
        assert_eq!(first.block.as_ref().unwrap().block_hash, first_hash);
        assert_eq!(first.tip_height, 1);
        assert_eq!(first.reward_beneficiary, Some(owner.to_string()));
        let fees = first_receipts[0]
            .fee_charged
            .checked_add(first_receipts[1].fee_charged)
            .unwrap();
        assert_eq!(first.transaction_fees, fees.to_string());
        assert_eq!(first.block_subsidy, subsidy.to_string());
        assert_eq!(
            rpc.account(pb::NetworkAccountRequest {
                address: owner.to_string()
            })
            .unwrap()
            .reward_balance,
            Some(subsidy.checked_add(fees).unwrap().to_string())
        );
        assert_eq!(first.next_offset, Some(1));

        let mut large_receipts = first_receipts.to_vec();
        large_receipts[0].events = (0..48)
            .map(|event_index| ContractEvent {
                contract_address: address.clone(),
                tx_id: first_receipts[0].tx_id.clone(),
                event_name: "LargeValue".into(),
                data: serde_json::Value::String("x".repeat(24 * 1024)),
                block_index: 1,
                timestamp_ms: first_block.timestamp,
                event_index,
            })
            .collect();
        let large = execution_page(
            &pb::NetworkBlockExecutionRequest {
                genesis_hash: request.genesis_hash.clone(),
                height: 1,
                expected_block_hash: first_hash.clone(),
                offset: 0,
                limit: 1,
            },
            pb::NetworkHistoryPoint {
                height: 1,
                block_hash: first_hash.clone(),
            },
            &first_block,
            &large_receipts,
            1,
            false,
        )
        .unwrap();
        assert!(large.encoded_len() <= MAX_BLOCK_DETAIL_BYTES);
        assert_eq!(large.next_offset, Some(1));
        assert!(!large.receipts[0].details_complete);
        let reduced = large.receipts[0].receipt.as_ref().unwrap();
        assert!(reduced.success && reduced.events.is_empty());
        assert_eq!(reduced.event_count, 48);

        let transfer = &first.transactions[0];
        assert_eq!(transfer.index, 0);
        assert_eq!(
            transfer.id,
            first_block.transactions[0].original_id().to_string()
        );
        assert_eq!(transfer.kind, "transfer");
        assert_eq!(transfer.sender.as_deref(), Some(owner.as_str()));
        assert!(
            transfer
                .outputs
                .iter()
                .any(|output| output.address == other.as_str()
                    && output.amount_satoshis == amount.to_string())
        );
        assert_eq!(
            transfer.receipt.as_ref(),
            Some(
                &rpc.get_transaction(pb::GetTxByIdRequest {
                    tx_id: transfer.id.clone()
                })
                .unwrap()
            )
        );

        request.offset = 1;
        assert_eq!(rpc.get_block(request.clone()).unwrap_err().status, 400);
        request.expected_block_hash = Some("0".repeat(96));
        assert_eq!(rpc.get_block(request.clone()).unwrap_err().status, 409);
        request.expected_block_hash = Some(first_hash.clone());
        let second = rpc.get_block(request.clone()).unwrap();
        assert_eq!(second.transactions[0].index, 1);
        assert_eq!(second.transactions[0].kind, "contract_deploy");
        assert_eq!(
            second.transactions[0].contract_address.as_deref(),
            Some(address.as_str())
        );
        assert_eq!(second.next_offset, None);
        request.offset = 2;
        assert_eq!(rpc.get_block(request.clone()).unwrap_err().status, 400);

        let (second_hash, second_block, _) = commit(&|chain| {
            let (call, _) = unsigned_contract(
                chain,
                &other,
                ContractPayload::Call {
                    contract_address: address.clone(),
                    method: "record".into(),
                    data: serde_json::json!({}),
                    value_satoshis: Amount::ZERO,
                    token_spend: None,
                    authorization: None,
                },
                10_000,
            )
            .unwrap();
            vec![signed(chain, call, &other, &other_signer)]
        });
        let query = pb::NetworkBlockExecutionRequest {
            genesis_hash: hex::encode(pin),
            height: 2,
            expected_block_hash: second_hash.clone(),
            limit: 10,
            offset: 0,
        };
        let hot = rpc.get_block_execution(query.clone(), || false).unwrap();
        assert!(!hot.replayed);
        assert_eq!(hot.total, 1);
        assert_eq!(hot.receipts[0].block_transaction_index, Some(0));
        assert!(hot.receipts[0].details_complete);
        let receipt = hot.receipts[0].receipt.as_ref().unwrap();
        assert!(receipt.success);
        assert_eq!(
            receipt.tx_id,
            second_block.transactions[0].original_id().to_string()
        );
        assert_eq!(receipt.block_hash.as_deref(), Some(second_hash.as_str()));
        assert_eq!(receipt.events[0].event_name, "Written");

        let account_query = pb::NetworkAccountTransactionRequest {
            genesis_hash: hex::encode(pin),
            address: other.to_string(),
            limit: 1,
            ..Default::default()
        };
        let account_page = rpc
            .list_account_transactions(account_query.clone())
            .unwrap();
        let recent = &account_page.transactions[0];
        assert_eq!(recent.id, receipt.tx_id);
        assert_eq!(recent.kind, "contract_call");
        assert!(recent.input_owner && recent.signer && recent.success);
        assert_eq!(
            account_page.before,
            Some(pb::NetworkAccountTransactionCursor {
                height: 2,
                index: 0
            })
        );
        commit(&|_| Vec::new());
        let remaining_query = pb::NetworkAccountTransactionRequest {
            anchor: account_page.anchor.clone(),
            before: account_page.before,
            limit: 2,
            ..account_query.clone()
        };
        let remaining = rpc
            .list_account_transactions(remaining_query.clone())
            .unwrap();
        assert_eq!(remaining.anchor, account_page.anchor);
        assert_eq!(remaining.before, None);
        assert_eq!(
            remaining
                .transactions
                .iter()
                .map(|row| row.index)
                .collect::<Vec<_>>(),
            [1, 0]
        );
        let transfer = &remaining.transactions[1];
        assert_eq!(
            transfer.id,
            first_block.transactions[0].original_id().to_string()
        );
        assert!(transfer.output_recipient && !transfer.input_owner && !transfer.signer);
        let wrong_anchor = pb::NetworkAccountTransactionRequest {
            anchor: Some(pb::NetworkHistoryPoint {
                height: 2,
                block_hash: first_hash.clone(),
            }),
            ..account_query
        };
        assert_eq!(
            rpc.list_account_transactions(wrong_anchor)
                .unwrap_err()
                .status,
            409
        );
        let wrong = pb::NetworkBlockExecutionRequest {
            expected_block_hash: first_hash,
            ..query.clone()
        };
        {
            let _lease = rpc.historical_replay.try_acquire().unwrap();
            assert_eq!(
                rpc.get_block_execution(query.clone(), || false).unwrap(),
                hot
            );
            assert_eq!(
                rpc.get_block_execution(wrong, || false).unwrap_err().status,
                409
            );
        }

        drop(rpc);
        let rpc = state(
            History::open_for_service(path, pin, Some(ReceiptCacheLimits::default())).unwrap(),
        );
        assert_eq!(
            rpc.list_account_transactions(remaining_query).unwrap(),
            remaining
        );
        {
            let _lease = rpc.historical_replay.try_acquire().unwrap();
            assert_eq!(
                rpc.get_block_execution(query.clone(), || false).unwrap(),
                hot
            );
        }

        // Reopen with a smaller configured window to exercise the signed-history fallback.
        drop(rpc);
        let limits = ReceiptCacheLimits {
            blocks: std::num::NonZeroU64::new(1).unwrap(),
            ..ReceiptCacheLimits::default()
        };
        let rpc = state(History::open_for_service(path, pin, Some(limits)).unwrap());
        let lease = rpc.historical_replay.try_acquire().unwrap();
        assert_eq!(
            rpc.get_block_execution(query.clone(), || false)
                .unwrap_err()
                .status,
            429
        );
        assert!(
            rpc.get_block(pb::NetworkBlockRequest {
                offset: 0,
                ..request
            })
            .is_ok()
        );
        drop(lease);
        assert_eq!(
            rpc.get_block_execution(query.clone(), || true)
                .unwrap_err()
                .status,
            503
        );
        let old = rpc.get_block_execution(query.clone(), || false).unwrap();
        assert_eq!(
            old,
            pb::NetworkBlockExecution {
                replayed: true,
                ..hot
            }
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn recent_and_historical_events_keep_the_original_anchor() {
        let (genesis, signer, _, owner, _) = fixture(Suite::MlDsa65).unwrap();
        let pin = genesis.id().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let state = |history| {
            Arc::new(State {
                directory: path.to_path_buf(),
                account: owner.clone(),
                local_public_key: signer.public_key().to_vec(),
                startup_ready: Arc::new(AtomicBool::new(true)),
                history: Arc::new(Mutex::new(history)),
                archive: Arc::new(FileArchive::new(path.join("objects"))),
                upload: Mutex::new(None),
                archive_check: Mutex::new(None),
                read_sessions: Arc::new(ReadSessions::default()),
                historical_replay: Arc::new(Semaphore::new(1)),
                block_reads: Arc::new(Semaphore::new(1)),
            })
        };
        drop(History::create(path, genesis, pin).unwrap());
        let rpc = state(
            History::open_for_service(path, pin, Some(ReceiptCacheLimits::default())).unwrap(),
        );
        let code = ": main 1 \"First\" emit-event 2 \"Second\" emit-event ;";
        let salt = "event-replay";
        let address =
            crate::executor::derive_contract_deployment_address(&owner, code, salt, false).unwrap();
        let commit = |payload| {
            let mut history = lock_history(&rpc.history).unwrap();
            let chain = history.chain();
            let (tx, _) = unsigned_contract(chain, &owner, payload, 10_000).unwrap();
            let item = SignedTx {
                tx,
                retire: None,
                witnesses: BTreeMap::new(),
            }
            .sign_owner(chain, &owner, &signer)
            .unwrap();
            let block = chain
                .propose(
                    chain.shell.timestamp_ms + chain.genesis.params.block_interval_ms,
                    owner.clone(),
                    vec![item],
                    &rpc.archive,
                    &signer,
                )
                .unwrap();
            history.commit(&block).unwrap();
            let receipt = history.tip_receipts().last().unwrap();
            assert!(receipt.success);
            receipt.events.clone()
        };
        commit(ContractPayload::Deploy {
            code: code.into(),
            salt: salt.into(),
            upgrade_authority: None,
        });
        let record = || ContractPayload::Call {
            contract_address: address.clone(),
            method: "record".into(),
            data: serde_json::json!({}),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        };
        let expected = commit(record());
        assert_eq!(expected.len(), 2);
        assert!(
            expected
                .iter()
                .all(|event| event.contract_address == address)
        );

        let stopping = Arc::new(AtomicBool::new(false));
        let mut request = pb::NetworkEventPageRequest {
            genesis_hash: hex::encode(pin),
            contract_address: address.to_string(),
            from_height: 2,
            limit: 1,
            ..Default::default()
        };
        let permit = rpc.historical_replay.clone().try_acquire_owned().unwrap();
        let first = dispatch_request(
            &rpc,
            "ListEvents",
            request.encode_to_vec().into(),
            &stopping,
        )
        .await
        .unwrap();
        let first = pb::NetworkEventPage::decode(first.as_slice()).unwrap();
        assert_eq!(first.from_height, 2);
        assert_eq!(first.total, 2);
        assert_eq!(first.events[0].event_name, "Second");
        assert_eq!(first.events[0].height, 2);
        assert_eq!(
            first.events[0].data_json,
            contract_event_to_proto(&expected[1]).data_json
        );
        assert_eq!(first.offset, Some(1));

        let mut historical = request.clone();
        historical.historical = true;
        let error = dispatch_request(
            &rpc,
            "ListEvents",
            historical.encode_to_vec().into(),
            &stopping,
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, 429);
        drop(permit);

        commit(record());
        drop(rpc);
        let rpc = state(
            History::open_for_service(path, pin, Some(ReceiptCacheLimits::default())).unwrap(),
        );
        request.anchor = first.anchor;
        request.offset = first.offset.unwrap();
        let second = dispatch_request(
            &rpc,
            "ListEvents",
            request.encode_to_vec().into(),
            &stopping,
        )
        .await
        .unwrap();
        let second = pb::NetworkEventPage::decode(second.as_slice()).unwrap();
        assert_eq!(second.anchor.as_ref().unwrap().height, 2);
        assert_eq!(second.from_height, 2);
        assert_eq!(second.total, 2);
        assert_eq!(second.events[0].event_name, "First");
        assert_eq!(
            second.events[0].data_json,
            contract_event_to_proto(&expected[0]).data_json
        );
        assert_eq!(second.offset, None);

        let latest = rpc
            .list_recent_events(pb::NetworkEventPageRequest {
                anchor: None,
                offset: 0,
                ..request.clone()
            })
            .unwrap();
        historical.anchor = latest.anchor;
        historical.from_height = 0;
        historical.before_height = Some(3);
        historical.event_name = Some("Second".into());
        let filtered = rpc
            .list_historical_events(historical.clone(), || false)
            .unwrap();
        assert_eq!(filtered.anchor.as_ref().unwrap().height, 3);
        assert_eq!(filtered.from_height, 1);
        assert_eq!(filtered.total, 1);
        assert_eq!(filtered.events, first.events);

        drop(rpc);
        // An ordinary query for a range outside complete cache coverage does
        // not fall back to replay, while an explicit query still succeeds.
        let rpc = state(History::open(path, pin).unwrap());
        let outside = rpc.list_recent_events(request).unwrap_err();
        assert_eq!(outside.status, 409);
        assert_eq!(
            rpc.list_historical_events(historical, || false).unwrap(),
            filtered
        );
    }

    #[test]
    fn hosted_file_keeps_its_exact_original_across_restart_and_ordinary_confirmation() {
        let (mut genesis, owner_key, other_key, owner, other) = fixture(Suite::MlDsa65).unwrap();
        genesis.params.file_min_peer_acks_for_mining = HOSTED_FILE_PEER_ACKS;
        let pin = genesis.id().unwrap();
        genesis.signature = owner_key.sign(&pin).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let state = |history| State {
            directory: path.to_path_buf(),
            account: owner.clone(),
            local_public_key: owner_key.public_key().to_vec(),
            startup_ready: Arc::new(AtomicBool::new(true)),
            history: Arc::new(Mutex::new(history)),
            archive: Arc::new(FileArchive::new(path.join("objects"))),
            upload: Mutex::new(None),
            archive_check: Mutex::new(None),
            read_sessions: Arc::new(ReadSessions::default()),
            historical_replay: Arc::new(Semaphore::new(1)),
            block_reads: Arc::new(Semaphore::new(1)),
        };
        let rpc = state(History::create(path, genesis, pin).unwrap());
        let signed = |draft: pb::NetworkDraft, key: &SigningKey| pb::NetworkSubmitRequest {
            genesis_hash: draft.genesis_hash,
            transaction: draft.transaction,
            signature: key.sign(&draft.signing_digest).unwrap(),
            signer_public_key: key.public_key().to_vec(),
            key_epoch: draft.key_epoch,
            ..Default::default()
        };
        let make_file = |content: &[u8]| {
            let file = describe_bytes(content).unwrap();
            let draft = rpc
                .prepare_file(pb::NetworkFileRequest {
                    genesis_hash: hex::encode(pin),
                    sender: owner.to_string(),
                    cid: file.cid.clone(),
                    size: file.size,
                })
                .unwrap();
            (file, signed(draft, &owner_key))
        };
        let read = |rpc: &State, id: &str| {
            rpc.get_transaction(pb::GetTxByIdRequest { tx_id: id.into() })
                .unwrap()
        };
        let content = b"durable original waiting for its peer";
        let (file, original) = make_file(content);
        let id = original.transaction.as_ref().unwrap().id.clone();
        assert!(rpc.submit(original.clone()).is_err());
        assert_eq!(read(&rpc, &id).status, "unknown");
        assert!(
            rpc.stage_file(pb::NetworkStageFileRequest {
                signed: Some(original.clone()),
                content: content.to_vec(),
                offset: 0,
            })
            .unwrap()
            .complete
        );
        assert_eq!(rpc.submit(original.clone()).unwrap().status, "queued");
        assert!(!rpc.archive.has_object(&file.cid, file.size));
        rpc.archive
            .open_candidate_file(&file.cid, file.size)
            .unwrap();
        let (_, competing) = make_file(b"second upload");
        assert!(
            rpc.stage_file(pb::NetworkStageFileRequest {
                signed: Some(competing),
                content: b"second upload".to_vec(),
                offset: 0,
            })
            .is_err()
        );
        assert!(Inbox::new(path).pending().unwrap().is_none());
        let transfer = signed(
            rpc.prepare_transfer(pb::NetworkTransferRequest {
                genesis_hash: hex::encode(pin),
                sender: other.to_string(),
                recipient: owner.to_string(),
                amount: "1".into(),
            })
            .unwrap(),
            &other_key,
        );
        let transfer_id = rpc.submit(transfer).unwrap().id;
        assert_eq!(read(&rpc, &transfer_id).status, "queued");
        {
            let mut history = lock_history(&rpc.history).unwrap();
            let Some(Pending::Wallet(transaction)) = Inbox::new(path).pending().unwrap() else {
                panic!("the ordinary transfer should occupy the ordinary inbox");
            };
            let chain = history.chain();
            let block = chain
                .propose(
                    chain.shell.timestamp_ms + chain.genesis.params.block_interval_ms,
                    owner.clone(),
                    vec![transaction],
                    &rpc.archive,
                    &owner_key,
                )
                .unwrap();
            history.commit(&block).unwrap();
            Inbox::new(path).clear().unwrap();
        }
        drop(rpc);

        let reopened = state(History::open(path, pin).unwrap());
        assert_eq!(read(&reopened, &transfer_id).success, Some(true));
        assert_eq!(read(&reopened, &id).status, "queued");
        assert_eq!(reopened.submit(original.clone()).unwrap().status, "queued");
        assert!(!reopened.archive.has_object(&file.cid, file.size));
        reopened
            .archive
            .open_candidate_file(&file.cid, file.size)
            .unwrap();
        let mut changed = original.clone();
        changed.signature[0] ^= 1;
        let changed = reopened.submit(changed).expect_err("different witness");
        assert_eq!(changed.status, 409);
        let id_typed = TransactionId::parse(&id).unwrap();
        let waiting = Inbox::file_waiting(path);
        let Some(Pending::Wallet(retained)) = waiting.pending().unwrap() else {
            panic!("the original should survive restart");
        };
        assert_eq!(retained.original_id(), id_typed);
        waiting.reject_wallet(&id_typed).unwrap();
        // Model interruption between publishing the terminal record and
        // deleting the corresponding inbox file.
        waiting.admit_wallet(retained).unwrap();
        drop(reopened);

        let reopened = state(History::open(path, pin).unwrap());
        assert_eq!(read(&reopened, &id).status, "rejected");
        assert_eq!(reopened.submit(original).unwrap().status, "rejected");
        assert!(waiting.was_rejected(&id_typed).unwrap());
        assert!(!Inbox::new(path).was_rejected(&id_typed).unwrap());
    }

    #[test]
    fn readiness_and_preparation_follow_the_local_signer_at_the_current_tip() {
        let (mut genesis, owner_key, replica_key, owner, replica) =
            fixture(Suite::MlDsa65).unwrap();
        let replica_entry = genesis.participants.get_mut(&replica).unwrap();
        replica_entry.allocation = Amount::ZERO;
        replica_entry.initial_producer = false;
        let pin = genesis.id().unwrap();
        genesis.signature = owner_key.sign(&pin).unwrap();
        let subsidy = genesis.params.block_subsidy_satoshis;
        let minimum_stake = genesis.params.min_stake_satoshis;
        let directory = tempfile::tempdir().unwrap();
        let history = Arc::new(Mutex::new(
            History::create(directory.path(), genesis, pin).unwrap(),
        ));
        let archive = Arc::new(FileArchive::new(directory.path().join("objects")));
        let operational = SigningKey::generate(Suite::MlDsa65).unwrap();
        let state = |account: Address, key: &SigningKey| State {
            directory: directory.path().to_path_buf(),
            account,
            local_public_key: key.public_key().to_vec(),
            startup_ready: Arc::new(AtomicBool::new(false)),
            history: history.clone(),
            archive: archive.clone(),
            upload: Mutex::new(None),
            archive_check: Mutex::new(None),
            read_sessions: Arc::new(ReadSessions::default()),
            historical_replay: Arc::new(Semaphore::new(1)),
            block_reads: Arc::new(Semaphore::new(1)),
        };
        let producer_rpc = state(owner.clone(), &operational);
        let replica_rpc = state(replica.clone(), &replica_key);
        let read_account = |address: &Address| {
            let request = pb::NetworkAccountRequest {
                address: address.to_string(),
            };
            let response = producer_rpc
                .dispatch("GetAccount", request.encode_to_vec().into())
                .unwrap();
            pb::NetworkAccount::decode(response.as_slice()).unwrap()
        };
        assert_eq!(read_account(&owner).reward_balance.as_deref(), Some("0"));
        let status = producer_rpc.dispatch("GetStatus", Bytes::new()).unwrap();
        let status = pb::NetworkStatus::decode(status.as_slice()).unwrap();
        assert_eq!(status.minimum_stake, Some(minimum_stake.to_string()));
        let can_prepare = |rpc: &State| {
            rpc.prepare_transfer(pb::NetworkTransferRequest {
                genesis_hash: hex::encode(pin),
                sender: owner.to_string(),
                recipient: replica.to_string(),
                amount: "1".into(),
            })
            .is_ok()
        };

        assert!(!replica_rpc.status(pb::EmptyRequest {}).unwrap().ready);
        replica_rpc.startup_ready.store(true, Ordering::Release);
        assert!(replica_rpc.status(pb::EmptyRequest {}).unwrap().ready);
        assert!(!can_prepare(&replica_rpc));
        producer_rpc.startup_ready.store(true, Ordering::Release);
        assert!(!producer_rpc.status(pb::EmptyRequest {}).unwrap().ready);
        assert!(!can_prepare(&producer_rpc));

        let commit = |method: &str, data, signer: &SigningKey| {
            let mut history = history.lock().unwrap();
            let chain = history.chain();
            let (tx, _) = unsigned_contract(
                chain,
                &owner,
                ContractPayload::Call {
                    contract_address: Address::parse_pq_contract(
                        PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
                    )
                    .unwrap(),
                    method: method.into(),
                    data,
                    value_satoshis: Amount::ZERO,
                    token_spend: None,
                    authorization: None,
                },
                10_000,
            )
            .unwrap();
            let item = SignedTx {
                tx,
                retire: None,
                witnesses: BTreeMap::new(),
            }
            .sign_owner(chain, &owner, &owner_key)
            .unwrap();
            let block = chain
                .propose(
                    chain.shell.timestamp_ms + chain.genesis.params.block_interval_ms,
                    owner.clone(),
                    vec![item],
                    &archive,
                    signer,
                )
                .unwrap();
            history.commit(&block).unwrap();
            let receipt = history.tip_receipts().last().unwrap();
            assert!(receipt.success);
            receipt.fee_charged
        };
        let signer = super::super::network::wallet_address(operational.public_key()).unwrap();
        let fee = commit(
            "setSigner",
            serde_json::json!({
                "signer": signer,
                "public_key": hex::encode(operational.public_key()),
            }),
            &owner_key,
        );
        assert!(producer_rpc.status(pb::EmptyRequest {}).unwrap().ready);
        assert!(can_prepare(&producer_rpc));
        let account = read_account(&owner);
        assert_eq!(account.genesis_hash, hex::encode(pin));
        assert_eq!(
            account.reward_balance,
            Some(subsidy.checked_add(fee).unwrap().to_string())
        );
        assert_eq!(read_account(&replica).reward_balance.as_deref(), Some("0"));

        commit("revokeSigner", serde_json::json!({}), &operational);
        let status = producer_rpc.status(pb::EmptyRequest {}).unwrap();
        assert_eq!(status.height, 2);
        assert!(!status.ready);
        assert!(!can_prepare(&producer_rpc));
        assert!(replica_rpc.status(pb::EmptyRequest {}).unwrap().ready);
    }
}
