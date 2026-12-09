//! Private network setup, pinned peer transport and signed replay.

use super::file_peer::{CHUNK_BYTES, FileOffer, ReceiverStage};
use super::history::{History, MAX_BLOCK_RECORD_BYTES, decode_block, decode_record, encode_record};
use super::inbox::{self, Operation};
use super::peer::{Identity, Session, Transport};
use super::recent_receipts::ReceiptCacheLimits;
use super::*;
use crate::protocol::HARD_MAX_FILE_BYTES;
use crate::storage_io::{path_entry_exists, read_regular_file_bounded};
use crate::transaction::{ContractPayload, FilePayload};
use crate::unixfs::validate_cid;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub(super) const SUITE: Suite = Suite::MlDsa65;
pub(super) const DEFAULT_MIN_STAKE: Amount = Amount::from_satoshis(10_000 * 100_000_000);
pub(super) const MAX_PRIVATE_PEERS: usize = 7;
const CONTROL_LIMIT: usize = 4096;
// The one-input wallet RPC bounds its payload at 128 KiB before adding the
// ML-DSA witness and native CBOR record encoding.
const STAGED_ORIGINAL_LIMIT: usize = 256 * 1024;
const BLOCK_PAGE: u64 = 16;
const MAX_RECOVERY_BLOCKS: u64 = 1024;
const MAX_RECOVERY_BYTES: usize = 64 * 1024 * 1024;
const MAX_LIVE_TIP_AGE: Duration = Duration::from_secs(5);
pub(super) const CONFIG: &str = "node.json";
pub(super) const PEER_SEED: &str = "peer.seed";
pub(super) const PRODUCER_SEED: &str = "producer.seed";
pub(super) const STANDALONE_PERMISSION: &str = ".standalone-genesis-producer";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeConfig {
    #[serde(with = "hash_serde")]
    pub(super) genesis: Hash,
    pub(super) account: Address,
    remote_peers: Vec<RemotePeer>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RemotePeer {
    account: Address,
    public_key: String,
}

impl NodeConfig {
    pub(super) fn load(dir: &Path) -> Result<Self> {
        let bytes = read_bounded(&dir.join(CONFIG), 32 * 1024)?;
        let config: Self = serde_json::from_slice(&bytes).map_err(consensus_error)?;
        if !(1..=MAX_PRIVATE_PEERS).contains(&config.remote_peers.len())
            || !config.account.is_pq_account()
            || config
                .remote_peers
                .iter()
                .any(|peer| peer.account == config.account || !peer.account.is_pq_account())
            || config
                .remote_peers
                .windows(2)
                .any(|pair| pair[0].account >= pair[1].account)
        {
            return Err(consensus_error(
                "expected distinct private peers in account order",
            ));
        }
        Ok(config)
    }

    pub(super) fn transport(&self, dir: &Path) -> Result<Transport> {
        if self.remote_peers.len() != 1 {
            return Err(consensus_error(
                "use run-group with a four-node private network",
            ));
        }
        self.transports(dir)?
            .pop()
            .map(|(_, transport)| transport)
            .ok_or_else(|| consensus_error("missing private peer transport"))
    }

    pub(super) fn transports(&self, dir: &Path) -> Result<Vec<(Address, Transport)>> {
        let seed = read_seed(dir, PEER_SEED)?;
        let identity = Identity::from_seed(&seed)?;
        let mut keys = BTreeSet::new();
        let mut transports = Vec::with_capacity(self.remote_peers.len());
        for peer in &self.remote_peers {
            let remote = hex::decode(&peer.public_key).map_err(consensus_error)?;
            let transport = Transport::new(&self.genesis, &identity, &remote)?;
            if remote == identity.public_key() || !keys.insert(remote) {
                return Err(consensus_error(
                    "private machine identities must be distinct",
                ));
            }
            transports.push((peer.account.clone(), transport));
        }
        Ok(transports)
    }

    pub(super) fn pinned_peer_key(&self, account: &Address) -> Result<Vec<u8>> {
        let peer = self
            .remote_peers
            .iter()
            .find(|peer| &peer.account == account)
            .ok_or_else(|| consensus_error("account is not a configured private peer"))?;
        hex::decode(&peer.public_key).map_err(consensus_error)
    }

    pub(super) fn open(dir: &Path) -> Result<(Self, History, FileArchive)> {
        Self::open_for_service(dir, None)
    }

    pub(super) fn open_for_service(
        dir: &Path,
        receipt_cache_limits: Option<ReceiptCacheLimits>,
    ) -> Result<(Self, History, FileArchive)> {
        let config = Self::load(dir)?;
        let history = History::open_for_service(dir, config.genesis, receipt_cache_limits)?;
        config.check_genesis(history.chain())?;
        Ok((config, history, FileArchive::new(dir.join("objects"))))
    }

    pub(super) fn check_genesis(&self, chain: &Chain) -> Result<()> {
        let genesis = &chain.genesis;
        if self.genesis != chain.pin
            || genesis.suite != SUITE
            || genesis.params.max_file_bytes > HARD_MAX_FILE_BYTES
            || !self.account.is_pq_account()
            || self
                .remote_peers
                .iter()
                .any(|peer| !peer.account.is_pq_account())
        {
            return Err(consensus_error("unsupported private network genesis"));
        }
        if genesis.params.file_min_peer_acks_for_mining == HOSTED_FILE_PEER_ACKS {
            let hosted_participant = |account: &Address| {
                genesis
                    .participants
                    .get(account)
                    .is_some_and(|participant| participant.initial_producer)
            };
            if !hosted_participant(&self.account)
                || self.remote_peers.len() != 1
                || !hosted_participant(&self.remote_peers[0].account)
            {
                return Err(consensus_error(
                    "FILE peer acknowledgement genesis requires its original two machines",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn check_standalone(&self, dir: &Path, chain: &Chain) -> Result<()> {
        self.check_genesis(chain)?;
        if chain.genesis.params.file_min_peer_acks_for_mining != 0 {
            return Err(consensus_error(
                "standalone startup cannot satisfy the signed FILE peer acknowledgement policy",
            ));
        }
        if self.remote_peers.len() != 1
            || self.account != chain.genesis.producer
            || self.account != chain.shell.validator_address
            || chain.is_provisional()
            || standalone_permission(dir, chain)?.is_none()
        {
            return Err(consensus_error(
                "standalone startup requires the original producer and its retained bootstrap permission",
            ));
        }
        Ok(())
    }

    pub(super) fn signer(&self, dir: &Path, chain: &Chain) -> Result<SigningKey> {
        let key = self.load_signer(dir)?;
        if !chain.signer_authorized(&self.account, key.public_key())? {
            return Err(signed_error(
                "local seed is not authorized to produce for this owner",
            ));
        }
        Ok(key)
    }

    pub(super) fn load_signer(&self, dir: &Path) -> Result<SigningKey> {
        let seed = read_seed(dir, PRODUCER_SEED)?;
        SigningKey::from_seed(SUITE, &seed).map_err(signed_error)
    }
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(consensus_error("input file exceeds the size limit"));
    }
    Ok(bytes)
}

fn new_seed() -> Result<Zeroizing<[u8; 32]>> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(signed_error)?;
    Ok(seed)
}

pub(super) fn read_seed(dir: &Path, name: &str) -> Result<Zeroizing<[u8; 32]>> {
    let path = dir.join(name);
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() != 32 {
        return Err(signed_error("invalid permissions or length on local seed"));
    }
    let mut seed = Zeroizing::new([0; 32]);
    let mut file = File::open(path)?;
    file.read_exact(seed.as_mut())?;
    if file.read(&mut [0])? != 0 {
        return Err(signed_error("invalid local seed length"));
    }
    Ok(seed)
}

pub(super) fn write_private(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(name))?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn standalone_permission_digest(pin: &Hash) -> Hash {
    digest(b"riad-pq/standalone-bootstrap/v1", &[pin])
}

pub(super) fn standalone_permission(dir: &Path, chain: &Chain) -> Result<Option<Vec<u8>>> {
    let path = dir.join(STANDALONE_PERMISSION);
    if !path_entry_exists(&path)? {
        return Ok(None);
    }
    let signature = read_regular_file_bounded(&path, SUITE.signature_len() as u64)?;
    SUITE
        .verify(
            chain.genesis.key(&chain.genesis.producer)?,
            &standalone_permission_digest(&chain.pin),
            &signature,
        )
        .map_err(signed_error)?;
    Ok(Some(signature))
}

/// No remote machine may observe this history until disabling standalone startup is durable.
pub(super) fn disable_standalone(dir: &Path, chain: &Chain) -> Result<()> {
    if standalone_permission(dir, chain)?.is_some() {
        fs::remove_file(dir.join(STANDALONE_PERMISSION))?;
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn create_node(
    dir: &Path,
    genesis: &Genesis,
    config: &NodeConfig,
    producer_seed: &[u8; 32],
    peer_seed: &[u8; 32],
) -> Result<()> {
    DirBuilder::new().mode(0o700).create(dir)?;
    File::open(node_parent(dir))?.sync_all()?;
    write_node(dir, genesis, config, producer_seed, peer_seed)
}

fn write_node(
    dir: &Path,
    genesis: &Genesis,
    config: &NodeConfig,
    producer_seed: &[u8; 32],
    peer_seed: &[u8; 32],
) -> Result<()> {
    write_private(dir, PRODUCER_SEED, producer_seed)?;
    write_private(dir, PEER_SEED, peer_seed)?;
    // The configuration is the local trust anchor. Write it after history.
    History::create(dir, genesis.clone(), config.genesis)?;
    write_private(
        dir,
        CONFIG,
        &serde_json::to_vec(config).map_err(consensus_error)?,
    )?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub(super) fn materialize_phone_node(
    dir: &Path,
    genesis: &Genesis,
    operational_seed: &[u8; 32],
    peer_seed: &[u8; 32],
    backup: &Address,
    backup_peer_public_key: &str,
    standalone_signature: &[u8],
) -> Result<()> {
    let name = dir
        .file_name()
        .ok_or_else(|| consensus_error("expected a new private node directory name"))?;
    let destination = node_parent(dir).canonicalize()?.join(name);
    let stage = tempfile::Builder::new()
        .prefix(".riadchain-setup-")
        .tempdir_in(node_parent(&destination))?;
    let config = NodeConfig {
        genesis: genesis.id()?,
        account: genesis.producer.clone(),
        remote_peers: vec![RemotePeer {
            account: backup.clone(),
            public_key: backup_peer_public_key.to_owned(),
        }],
    };
    write_node(stage.path(), genesis, &config, operational_seed, peer_seed)?;
    write_private(stage.path(), STANDALONE_PERMISSION, standalone_signature)?;
    crate::private_chain::backup::publish_new_directory(stage, &destination)
}

fn node_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(super) fn wall_time_ms() -> Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(consensus_error)?;
    u64::try_from(elapsed.as_millis()).map_err(consensus_error)
}

pub(super) fn init_pair(
    first: &Path,
    second: &Path,
    succession_timeout_ms: u64,
) -> Result<serde_json::Value> {
    let (pin, _) = init_network(&[first, second], succession_timeout_ms)?;
    Ok(serde_json::json!({ "genesis": hex::encode(pin) }))
}

pub(super) fn init_network(
    directories: &[&Path],
    succession_timeout_ms: u64,
) -> Result<(Hash, Vec<Address>)> {
    let funding = vec![Amount::from_satoshis(1_000 * 100_000_000); directories.len()];
    let (pin, accounts, _) = init_wallet_network(
        directories,
        succession_timeout_ms,
        &[],
        ProtocolParams::default().min_stake_satoshis,
        &funding,
        false,
        0,
    )?;
    Ok((pin, accounts))
}

pub(super) fn init_wallet_network(
    directories: &[&Path],
    succession_timeout_ms: u64,
    wallets: &[(Address, Vec<u8>, Amount)],
    min_stake: Amount,
    node_funding: &[Amount],
    standalone: bool,
    file_min_peer_acks_for_mining: u64,
) -> Result<(Hash, Vec<Address>, ChainId)> {
    let chain_id = ChainId::parse(format!("riadchain-{}", hex::encode(&new_seed()?[..12])))?;
    let params = ProtocolParams {
        file_min_peer_acks_for_mining,
        ..private_params(succession_timeout_ms, min_stake)
    };
    init_wallet_network_inner(
        directories,
        wallets,
        node_funding,
        standalone,
        chain_id,
        wall_time_ms()?,
        params,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HostedGenesisConfig {
    chain_id: String,
    timestamp_ms: u64,
    protocol_params: ProtocolParams,
}

pub(super) fn init_hosted_network(
    directories: &[&Path],
    wallets: &[(Address, Vec<u8>, Amount)],
    node_funding: &[Amount],
    hosted: HostedGenesisConfig,
) -> Result<(Hash, Vec<Address>, ChainId)> {
    if directories.len() != 2
        || node_funding.len() != 2
        || wallets.len() != 1
        || wallets[0].2.is_zero()
    {
        return Err(consensus_error(
            "hosted genesis requires two exact allocations and one funded customer owner",
        ));
    }
    let chain_id = ChainId::parse(&hosted.chain_id)?;
    if chain_id.as_str() != hosted.chain_id
        || !hosted
            .chain_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        || !(1..=9_007_199_254_740_991).contains(&hosted.timestamp_ms)
        || hosted.protocol_params.network_mode != NetworkMode::Private
        || hosted.protocol_params.file_min_peer_acks_for_mining != HOSTED_FILE_PEER_ACKS
    {
        return Err(consensus_error(
            "hosted genesis requires exact private parameters and one FILE peer acknowledgement",
        ));
    }
    init_wallet_network_inner(
        directories,
        wallets,
        node_funding,
        false,
        chain_id,
        hosted.timestamp_ms,
        hosted.protocol_params,
    )
}

fn init_wallet_network_inner(
    directories: &[&Path],
    wallets: &[(Address, Vec<u8>, Amount)],
    node_funding: &[Amount],
    standalone: bool,
    chain_id: ChainId,
    timestamp: u64,
    params: ProtocolParams,
) -> Result<(Hash, Vec<Address>, ChainId)> {
    params.validate()?;
    let min_stake = params.min_stake_satoshis;
    let file_min_peer_acks_for_mining = params.file_min_peer_acks_for_mining;
    if !(2..=MAX_PRIVATE_PEERS + 1).contains(&directories.len()) {
        return Err(consensus_error(
            "private setup requires two to eight node directories",
        ));
    }
    if standalone && directories.len() != 2 {
        return Err(consensus_error(
            "standalone bootstrap requires one producer and one reserved machine",
        ));
    }
    if file_min_peer_acks_for_mining != 0
        && (file_min_peer_acks_for_mining != HOSTED_FILE_PEER_ACKS
            || standalone
            || directories.len() != 2)
    {
        return Err(consensus_error(
            "FILE peer acknowledgements require exactly two hosted nodes, minimum one, and no standalone startup",
        ));
    }
    let funding = if node_funding.is_empty() {
        let mut allocations = vec![Amount::ZERO; directories.len()];
        allocations[..2].fill(DEFAULT_MIN_STAKE);
        allocations
    } else {
        if node_funding.len() != directories.len() {
            return Err(consensus_error(
                "node funding requires one allocation per node directory",
            ));
        }
        node_funding.to_vec()
    };
    if min_stake.is_zero() || funding[0] < min_stake {
        return Err(consensus_error(
            "minimum stake must be positive and covered by the first node's allocation",
        ));
    }
    let mut unique_directories = BTreeSet::new();
    for dir in directories {
        let name = dir
            .file_name()
            .ok_or_else(|| consensus_error("expected a private node directory name"))?;
        let parent = fs::canonicalize(node_parent(dir))?;
        if path_entry_exists(dir)? || !unique_directories.insert(parent.join(name)) {
            return Err(consensus_error(
                "private fixture requires distinct new node directories",
            ));
        }
    }
    let signing_seeds = (0..directories.len())
        .map(|_| new_seed())
        .collect::<Result<Vec<_>>>()?;
    let peer_seeds = (0..directories.len())
        .map(|_| new_seed())
        .collect::<Result<Vec<_>>>()?;
    let signers = signing_seeds
        .iter()
        .map(|seed| SigningKey::from_seed(SUITE, seed).map_err(signed_error))
        .collect::<Result<Vec<_>>>()?;
    let accounts = signers
        .iter()
        .map(|key| wallet_address(key.public_key()))
        .collect::<Result<Vec<_>>>()?;
    let identities = peer_seeds
        .iter()
        .map(|seed| Identity::from_seed(seed).map_err(NodeError::from))
        .collect::<Result<Vec<_>>>()?;
    if wallets.len() > MAX_ACCOUNTS - directories.len() {
        return Err(consensus_error("too many genesis wallet accounts"));
    }
    let mut participants: BTreeMap<_, _> = accounts
        .iter()
        .cloned()
        .zip(&signers)
        .zip(funding.iter().copied())
        .map(|((alias, key), allocation)| {
            (
                alias,
                Participant {
                    key: key.public_key().to_vec(),
                    allocation,
                    initial_producer: true,
                },
            )
        })
        .collect();
    for (address, key, allocation) in wallets {
        if wallet_address(key)? != *address || participants.contains_key(address) {
            return Err(consensus_error(
                "invalid or duplicate genesis wallet address",
            ));
        }
        participants.insert(
            address.clone(),
            Participant {
                key: key.clone(),
                allocation: *allocation,
                initial_producer: false,
            },
        );
    }
    let mut genesis = Genesis {
        suite: SUITE,
        chain_id,
        timestamp,
        params,
        participants,
        producer: accounts[0].clone(),
        machine: None,
        signature: Vec::new(),
    };
    let pin = genesis.id()?;
    genesis.signature = signers[0].sign(&pin).map_err(signed_error)?;
    for (index, dir) in directories.iter().enumerate() {
        let mut remote_peers: Vec<_> = accounts
            .iter()
            .zip(&identities)
            .enumerate()
            .filter(|(remote, _)| *remote != index)
            .map(|(_, (account, identity))| RemotePeer {
                account: account.clone(),
                public_key: hex::encode(identity.public_key()),
            })
            .collect();
        remote_peers.sort_by(|left, right| left.account.cmp(&right.account));
        let config = NodeConfig {
            genesis: pin,
            account: accounts[index].clone(),
            remote_peers,
        };
        create_node(
            dir,
            &genesis,
            &config,
            &signing_seeds[index],
            &peer_seeds[index],
        )?;
    }
    if standalone {
        let producer = directories[0];
        let permission = signers[0]
            .sign(&standalone_permission_digest(&pin))
            .map_err(signed_error)?;
        write_private(producer, STANDALONE_PERMISSION, &permission)?;
        File::open(producer)?.sync_all()?;
    }
    Ok((pin, accounts, genesis.chain_id))
}

pub(super) fn private_params(succession_timeout_ms: u64, min_stake: Amount) -> ProtocolParams {
    ProtocolParams {
        max_file_bytes: HARD_MAX_FILE_BYTES,
        succession_timeout_ms,
        min_stake_satoshis: min_stake,
        file_min_peer_acks_for_mining: 0,
        ..ProtocolParams::default()
    }
}

/// The manual fixture command does not use the daemon's acknowledgement gate.
pub(super) fn reject_manual_file_ack_append(chain: &Chain) -> Result<()> {
    if chain.genesis.params.file_min_peer_acks_for_mining != 0 {
        return Err(consensus_error(
            "manual append is unavailable with FILE peer acknowledgements; use the daemon and authenticated wallet RPC",
        ));
    }
    Ok(())
}

pub(super) fn wallet_address(key: &[u8]) -> Result<Address> {
    if key.len() != SUITE.public_key_len() {
        return Err(signed_error("expected a raw ML-DSA-65 public key"));
    }
    crate::types::pq_account_address(key)
}

pub(super) fn report(chain: &Chain, archive: &FileArchive) -> serde_json::Value {
    let balances: BTreeMap<_, _> = chain
        .genesis
        .participants
        .keys()
        .map(|address| {
            (
                address.as_str(),
                chain
                    .state
                    .balance_of(address)
                    .ok()
                    .map(|amount| amount.to_string()),
            )
        })
        .collect();
    serde_json::json!({
        "genesis": hex::encode(chain.pin),
        "height": chain.shell.index,
        "tip": hex::encode(chain.tip),
        "stateRoot": hex::encode(chain.tree.root()),
        "producer": chain.shell.validator_address.as_str(),
        "timestampMs": chain.shell.timestamp_ms,
        "succession": chain.shell.is_succession,
        "provisional": chain.is_provisional(),
        "activeFiles": chain.files.active_cids().count(),
        "fileHistoryRecords": chain.files.records().count(),
        "archiveVerified": chain.verify_live_files(archive).is_ok(),
        "balances": balances,
    })
}

pub(super) fn block_transactions(
    block: &SignedBlock,
    receipts: &[ExecutionReceipt],
) -> Vec<serde_json::Value> {
    block
        .transactions
        .iter()
        .map(|item| {
            let receipt = receipts.iter().find(|receipt| receipt.tx_id == item.tx.id);
            let mut result =
                serde_json::json!({ "id": item.original_id().to_string(), "confirmed": true });
            if let Some(upload) = &item.retire {
                result["retiredUploadId"] = upload.to_string().into();
            }
            if let Some(receipt) = receipt {
                result["success"] = serde_json::Value::Bool(receipt.success);
            }
            match &item.tx.payload {
                TransactionPayload::File(file) => {
                    result["type"] = "file".into();
                    result["cid"] = file.cid.clone().into();
                }
                TransactionPayload::Transfer => {
                    result["type"] = "transfer".into();
                    if let Some(output) = item.tx.outputs.get(1) {
                        result["recipient"] = output.address.as_str().into();
                        result["amount"] = output.amount_satoshis.to_string().into();
                    }
                }
                _ => result["type"] = "contract".into(),
            }
            result
        })
        .collect()
}

pub(super) fn runtime_report(
    history: &mut History,
    archive: &FileArchive,
) -> Result<serde_json::Value> {
    let mut status = report(history.chain(), archive);
    let height = history.chain().shell.index;
    if let Some(block) = history.block(height)? {
        status["parent"] = hex::encode(block.parent).into();
        status["successionProof"] = serde_json::json!(&block.succession);
        status["transactions"] =
            serde_json::json!(block_transactions(&block, history.tip_receipts()));
    } else {
        status["parent"] = serde_json::Value::Null;
        status["successionProof"] = serde_json::Value::Null;
        status["transactions"] = serde_json::json!([]);
    }
    Ok(status)
}

pub(super) fn prepare_operation(
    chain: &Chain,
    owner: &Address,
    key: &SigningKey,
    operation: &Operation,
) -> Result<SignedTx> {
    require_local_owner(chain, owner, key)?;
    match operation {
        Operation::Transfer { recipient, amount } => {
            if !recipient.is_pq_account() || recipient == owner || amount.is_zero() {
                return Err(NodeError::invalid(
                    "recipient",
                    "expected a different post-quantum account and a positive amount",
                ));
            }
            spend_to(
                chain,
                owner,
                key,
                TransactionPayload::Transfer,
                None,
                Some((recipient, *amount)),
            )
        }
        Operation::RotateKey { new_public_key } => {
            let (tx, _) = unsigned_key_rotation(chain, owner, new_public_key)?;
            SignedTx {
                tx,
                retire: None,
                witnesses: BTreeMap::new(),
            }
            .sign_owner(chain, owner, key)
        }
        Operation::Upload { cid, size } => spend(
            chain,
            owner,
            key,
            TransactionPayload::File(FilePayload {
                cid: cid.clone(),
                size: *size,
                storage: "helia".into(),
                filename: None,
                mime_type: None,
                authorization: None,
            }),
            None,
        ),
    }
}

fn require_local_owner(chain: &Chain, owner: &Address, key: &SigningKey) -> Result<()> {
    let authorized = chain.account_authority(owner).map_or_else(
        || wallet_address(key.public_key()).is_ok_and(|address| address == *owner),
        |auth| auth.public_key == key.public_key(),
    );
    if !authorized {
        return Err(signed_error("submit owner transactions through the wallet"));
    }
    Ok(())
}

fn append(dir: &Path, operation: &[&str]) -> Result<serde_json::Value> {
    let (config, mut history, archive) = NodeConfig::open(dir)?;
    history.ensure_mutation_allowed()?;
    super::daemon::reject_pending_proposal(dir)?;
    let chain = history.chain();
    reject_manual_file_ack_append(chain)?;
    if chain.is_provisional() {
        return Err(consensus_error(
            "reconcile provisional history before manual block production",
        ));
    }
    chain.verify_live_files(&archive)?;
    let key = config.signer(dir, chain)?;
    if matches!(operation, ["upload" | "retire", _]) {
        require_local_owner(chain, &config.account, &key)?;
    }
    let timestamp = if config.account == chain.shell.validator_address {
        chain
            .shell
            .timestamp_ms
            .checked_add(chain.genesis.params.block_interval_ms)
    } else {
        chain
            .shell
            .timestamp_ms
            .checked_add(chain.genesis.params.succession_timeout_ms)
    }
    .ok_or_else(|| consensus_error("block timestamp overflow"))?;
    let mut transactions = Vec::new();
    let mut uploaded = None;
    match operation {
        ["empty"] => {}
        ["upload", path] => {
            let file = archive
                .stage_path(Path::new(path), chain.genesis.params.max_file_bytes)
                .map_err(NodeError::Storage)?;
            let item = spend(
                chain,
                &config.account,
                &key,
                TransactionPayload::File(FilePayload {
                    cid: file.cid.clone(),
                    size: file.size,
                    storage: "helia".into(),
                    filename: None,
                    mime_type: None,
                    authorization: None,
                }),
                None,
            )?;
            uploaded = Some((file.cid, item.tx.id.to_string()));
            transactions.push(item);
        }
        ["retire", id] => {
            transactions.push(spend(
                chain,
                &config.account,
                &key,
                TransactionPayload::Transfer,
                Some(TransactionId::parse(id)?),
            )?);
        }
        _ => {
            return Err(consensus_error(
                "expected empty, upload PATH, or retire TXID",
            ));
        }
    }
    let block = chain.propose(timestamp, config.account, transactions, &archive, &key)?;
    history.commit(&block)?;
    let mut status = report(history.chain(), &archive);
    if let Some((cid, id)) = uploaded {
        status["cid"] = serde_json::Value::String(cid);
        status["uploadId"] = serde_json::Value::String(id);
    }
    Ok(status)
}

fn spend(
    chain: &Chain,
    owner: &Address,
    key: &SigningKey,
    payload: TransactionPayload,
    retire: Option<TransactionId>,
) -> Result<SignedTx> {
    spend_to(chain, owner, key, payload, retire, None)
}

fn spend_to(
    chain: &Chain,
    owner: &Address,
    key: &SigningKey,
    payload: TransactionPayload,
    retire: Option<TransactionId>,
    payment: Option<(&Address, Amount)>,
) -> Result<SignedTx> {
    let (tx, _) = spend_body(chain, owner, payload, payment, None, 1)?;
    SignedTx {
        tx,
        retire,
        witnesses: BTreeMap::new(),
    }
    .sign_owner(chain, owner, key)
}

pub(super) const RPC_EXPIRY_BLOCKS: u64 = 12;
const RPC_FILE_EXPIRY_BLOCKS: u64 = 120;

pub(super) fn wallet_validity(payload: &TransactionPayload) -> u64 {
    if matches!(payload, TransactionPayload::File(_)) {
        RPC_FILE_EXPIRY_BLOCKS
    } else {
        RPC_EXPIRY_BLOCKS
    }
}

pub(super) fn unsigned_operation(
    chain: &Chain,
    account: &Address,
    operation: &Operation,
) -> Result<(Transaction, Amount)> {
    require_pq_account(account)?;
    match operation {
        Operation::Transfer { recipient, amount } => {
            if recipient == account || !recipient.is_pq_account() || amount.is_zero() {
                return Err(NodeError::invalid(
                    "recipient",
                    "expected a different post-quantum account and a positive amount",
                ));
            }
            spend_body(
                chain,
                account,
                TransactionPayload::Transfer,
                Some((recipient, *amount)),
                None,
                RPC_EXPIRY_BLOCKS,
            )
        }
        Operation::RotateKey { new_public_key } => {
            unsigned_key_rotation(chain, account, new_public_key)
        }
        Operation::Upload { cid, size } => {
            validate_cid(cid)?;
            if *size == 0 || *size > chain.genesis.params.max_file_bytes {
                return Err(NodeError::invalid(
                    "file",
                    "size exceeds the signed network limit",
                ));
            }
            spend_body(
                chain,
                account,
                TransactionPayload::File(FilePayload {
                    cid: cid.clone(),
                    size: *size,
                    storage: "helia".into(),
                    filename: None,
                    mime_type: None,
                    authorization: None,
                }),
                None,
                None,
                RPC_FILE_EXPIRY_BLOCKS,
            )
        }
    }
}

fn require_pq_account(owner: &Address) -> Result<()> {
    if !owner.is_pq_account() {
        return Err(signed_error(
            "expected a fresh post-quantum account address",
        ));
    }
    Ok(())
}

pub(super) fn unsigned_key_rotation(
    chain: &Chain,
    owner: &Address,
    new_public_key: &[u8],
) -> Result<(Transaction, Amount)> {
    require_pq_account(owner)?;
    wallet_address(new_public_key)?;
    let epoch = match chain.account_authority(owner) {
        Some(auth) if auth.key_epoch == u64::MAX || auth.public_key == new_public_key => {
            return Err(signed_error(
                "replacement key must differ and its epoch must be available",
            ));
        }
        Some(auth) => auth.key_epoch,
        None => 0,
    };
    unsigned_contract(
        chain,
        owner,
        crate::transaction::ContractPayload::Call {
            contract_address: Address::parse(
                crate::types::PQ_ACCOUNT_AUTH_SYSTEM_CONTRACT_ADDRESS,
            )?,
            method: "rotate".into(),
            data: serde_json::json!({"expected_epoch": epoch.to_string(), "new_public_key": hex::encode(new_public_key)}),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
        10_000,
    )
}

pub(super) fn unsigned_contract(
    chain: &Chain,
    owner: &Address,
    contract: crate::transaction::ContractPayload,
    gas: u64,
) -> Result<(Transaction, Amount)> {
    require_pq_account(owner)?;
    spend_body(
        chain,
        owner,
        TransactionPayload::Contract(contract),
        None,
        Some(gas),
        RPC_EXPIRY_BLOCKS,
    )
}

pub(super) fn unsigned_retirement(
    chain: &Chain,
    owner: &Address,
    upload: &TransactionId,
) -> Result<(Transaction, Amount)> {
    require_pq_account(owner)?;
    let account = super::stable_account_id(owner)?;
    chain
        .files
        .check_retirement(upload.as_bytes(), &account)
        .map_err(|reason| NodeError::invalid("upload_id", reason))?;
    spend_body(
        chain,
        owner,
        TransactionPayload::Transfer,
        None,
        None,
        RPC_EXPIRY_BLOCKS,
    )
}

pub(super) fn capability_escrow(payload: &TransactionPayload) -> Amount {
    match payload {
        TransactionPayload::Contract(ContractPayload::GrantCapability {
            fee_budget_satoshis,
            ..
        }) => *fee_budget_satoshis,
        TransactionPayload::Contract(ContractPayload::TopUpCapability {
            amount_satoshis, ..
        }) => *amount_satoshis,
        _ => Amount::ZERO,
    }
}

pub(super) fn unsigned_delegated(
    chain: &Chain,
    payload: TransactionPayload,
    gas_limit: Option<u64>,
    expires_at: u64,
) -> Result<Transaction> {
    let tx_type = if matches!(payload, TransactionPayload::File(_)) {
        TransactionType::File
    } else {
        TransactionType::Contract
    };
    let expiry = chain
        .shell
        .index
        .saturating_add(wallet_validity(&payload))
        .min(expires_at);
    engine_tx(Transaction {
        id: TransactionId::from_bytes([0; 32]),
        chain_id: chain.genesis.chain_id.clone(),
        tx_type,
        inputs: Vec::new(),
        outputs: Vec::new(),
        payload,
        timestamp_ms: chain.shell.timestamp_ms,
        expiry_height: Some(expiry),
        gas_limit,
    })
}

fn spend_body(
    chain: &Chain,
    owner: &Address,
    payload: TransactionPayload,
    payment: Option<(&Address, Amount)>,
    gas_limit: Option<u64>,
    validity: u64,
) -> Result<(Transaction, Amount)> {
    let mut utxos = chain.state.utxos_for_address(owner)?;
    // Preserve the deterministic succession proof output on a takeover block.
    if validity == 1 && owner != &chain.shell.validator_address {
        let witness = chain.state.execution_representative_utxo(owner)?;
        utxos.retain(|item| witness.as_ref().is_none_or(|proof| proof.key != item.key));
    }
    let input = utxos
        .into_iter()
        .max_by_key(|item| item.amount)
        .ok_or_else(|| consensus_error("no spendable UTXO for transaction"))?;
    let tx_type = match &payload {
        TransactionPayload::File(_) => TransactionType::File,
        TransactionPayload::Contract(_) => TransactionType::Contract,
        _ => TransactionType::Transfer,
    };
    let mut tx = Transaction {
        id: TransactionId::from_bytes([0; 32]),
        chain_id: chain.genesis.chain_id.clone(),
        tx_type,
        inputs: vec![TxInput {
            tx_id: input.key.tx_id,
            output_index: input.key.output_index,
            address: owner.clone(),
            signature: String::new(),
        }],
        outputs: vec![TxOutput {
            address: owner.clone(),
            amount_satoshis: input.amount,
        }],
        payload,
        timestamp_ms: chain.shell.timestamp_ms,
        expiry_height: chain.shell.index.checked_add(validity),
        gas_limit,
    };
    // Encoding the largest possible change gives an upper bound on the native fee.
    if let Some((recipient, amount)) = payment {
        tx.outputs.push(TxOutput {
            address: recipient.clone(),
            amount_satoshis: amount,
        });
    }
    let fee = consensus::calculate_required_fee(&tx, &chain.genesis.params)?;
    let amount = payment.map_or(Amount::ZERO, |(_, amount)| amount);
    tx.outputs[0].amount_satoshis = input
        .amount
        .checked_sub(amount)?
        .checked_sub(capability_escrow(&tx.payload))?
        .checked_sub(fee)?;
    if tx.outputs[0].amount_satoshis.is_zero() {
        return Err(NodeError::invalid(
            "amount",
            "transaction requires positive change",
        ));
    }
    Ok((engine_tx(tx)?, input.amount))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
enum Request {
    Tip,
    HashAt {
        height: u64,
    },
    Blocks {
        after: u64,
        #[serde(with = "hash_serde")]
        hash: Hash,
    },
    File {
        cid: String,
        size: u64,
    },
    StageFile,
    Done,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
enum Reply {
    Tip {
        height: u64,
        #[serde(with = "hash_serde")]
        hash: Hash,
    },
    Page {
        height: u64,
        #[serde(with = "hash_serde")]
        tip: Hash,
        count: u64,
    },
    File,
    StageFile {
        offer: FileOffer,
        received: u64,
    },
    Done,
    Refused,
    Changed,
}

fn send_control<T: Serialize>(session: &mut Session, message: &T) -> Result<()> {
    let bytes = serde_json::to_vec(message).map_err(consensus_error)?;
    Ok(session.write_frame(&bytes, CONTROL_LIMIT)?)
}

fn peer_protocol_error(message: &'static str) -> NodeError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn unverified_peer_block(error: NodeError) -> NodeError {
    match error {
        NodeError::Consensus(_)
        | NodeError::Invalid { .. }
        | NodeError::Signature(_)
        | NodeError::Encoding(_)
        | NodeError::Json(_)
        | NodeError::ContractExecution { .. }
        | NodeError::Mempool(_) => peer_protocol_error("peer signed block did not validate"),
        error => error,
    }
}

fn local_history_error(error: NodeError) -> NodeError {
    match error {
        error @ (NodeError::Storage(_) | NodeError::ResourceExhausted(_)) => error,
        error => NodeError::Storage(format!("local signed history no longer validates: {error}")),
    }
}

fn read_control<T: for<'de> Deserialize<'de>>(session: &mut Session) -> Result<T> {
    let bytes = session.read_frame(CONTROL_LIMIT)?;
    serde_json::from_slice(&bytes).map_err(|_| peer_protocol_error("invalid peer control message"))
}

pub(super) fn lock_history(history: &Mutex<History>) -> Result<MutexGuard<'_, History>> {
    history
        .lock()
        .map_err(|_| NodeError::Storage("history lock poisoned".into()))
}

fn hash_at(history: &mut History, height: u64) -> Result<Option<Hash>> {
    let chain = history.chain();
    if height == 0 {
        return Ok(Some(chain.pin));
    }
    if height == chain.shell.index {
        return Ok(Some(chain.tip));
    }
    let Some(block) = history.block(height).map_err(local_history_error)? else {
        return Ok(None);
    };
    let chain = history.chain();
    Ok(Some(
        block
            .id(&chain.genesis, &chain.pin)
            .map_err(local_history_error)?,
    ))
}

pub(super) fn serve_shared_session(
    mut session: Session,
    history: &Mutex<History>,
    archive: &FileArchive,
    file_stage: Option<(&Address, &ReceiverStage)>,
) -> Result<()> {
    let mut request = read_control(&mut session)?;
    if matches!(&request, Request::StageFile) {
        session.limit_stage_session();
        let Some((remote, stage)) = file_stage else {
            return send_control(&mut session, &Reply::Refused);
        };
        return serve_staged_file(session, history, archive, remote, stage);
    }
    // Pin a view for this connection so the producer can advance between pages.
    let (height, tip, files) = {
        let history = lock_history(history)?;
        let chain = history.chain();
        (chain.shell.index, chain.tip, chain.files.clone())
    };
    loop {
        match request {
            Request::Tip => send_control(&mut session, &Reply::Tip { height, hash: tip })?,
            Request::HashAt { height: requested } => {
                let hash = {
                    let mut history = lock_history(history)?;
                    if hash_at(&mut history, height)? == Some(tip) && requested <= height {
                        hash_at(&mut history, requested)?
                    } else {
                        None
                    }
                };
                if let Some(hash) = hash {
                    send_control(
                        &mut session,
                        &Reply::Tip {
                            height: requested,
                            hash,
                        },
                    )?;
                } else {
                    return send_control(&mut session, &Reply::Changed);
                }
            }
            Request::Blocks { after, hash } => {
                let rejection = {
                    let mut history = lock_history(history)?;
                    if hash_at(&mut history, height)? != Some(tip) {
                        Some(Reply::Changed)
                    } else if after > height || hash_at(&mut history, after)? != Some(hash) {
                        Some(Reply::Refused)
                    } else {
                        None
                    }
                };
                if let Some(reply) = rejection {
                    return send_control(&mut session, &reply);
                }
                let count = (height - after).min(BLOCK_PAGE);
                send_control(&mut session, &Reply::Page { height, tip, count })?;
                for offset in 1..=count {
                    let bytes = {
                        let mut history = lock_history(history)?;
                        if hash_at(&mut history, height)? != Some(tip) {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "served branch changed",
                            )
                            .into());
                        }
                        history
                            .encoded_block(after + offset)?
                            .ok_or_else(|| NodeError::Storage("history block disappeared".into()))?
                    };
                    session.write_frame(&bytes, MAX_BLOCK_RECORD_BYTES)?;
                }
            }
            Request::File { cid, size } => {
                if files.active_size(&cid) != Some(size) {
                    return send_control(&mut session, &Reply::Refused);
                }
                let file = match archive.open_verified(&cid, size) {
                    Ok(file) => file,
                    Err(_) => return send_control(&mut session, &Reply::Refused),
                };
                send_control(&mut session, &Reply::File)?;
                session.write_file_frame(file, size)?;
            }
            Request::StageFile => return send_control(&mut session, &Reply::Refused),
            Request::Done => {
                send_control(&mut session, &Reply::Done)?;
                session.finish();
                return Ok(());
            }
        }
        request = read_control(&mut session)?;
    }
}

fn check_file_offer(
    history: &Mutex<History>,
    remote: &Address,
    item: &SignedTx,
    offer: &FileOffer,
) -> Result<Option<(u64, bool)>> {
    let history = lock_history(history)?;
    let chain = history.chain();
    if history.has_conflict()
        || chain.is_provisional()
        || chain.genesis.params.file_min_peer_acks_for_mining != HOSTED_FILE_PEER_ACKS
        || chain.shell.validator_address != *remote
    {
        return Ok(None);
    }
    match super::rpc::check_candidate(chain, item) {
        Ok(()) => Ok(Some((
            chain.shell.index,
            chain.files.active_size(&offer.cid) == Some(offer.size),
        ))),
        Err(error @ (NodeError::Storage(_) | NodeError::ResourceExhausted(_))) => Err(error),
        Err(_) => Ok(None),
    }
}

fn serve_staged_file(
    mut session: Session,
    history: &Mutex<History>,
    archive: &FileArchive,
    remote: &Address,
    stage: &ReceiverStage,
) -> Result<()> {
    let original = session.read_frame(STAGED_ORIGINAL_LIMIT)?;
    let item: SignedTx = decode_record(&original, STAGED_ORIGINAL_LIMIT)?;
    let offer = FileOffer::from_original(&item)?;
    let Some((height, active)) = check_file_offer(history, remote, &item, &offer)? else {
        return send_control(&mut session, &Reply::Refused);
    };
    let received = if active
        && archive.verify_durable(&offer.cid, offer.size).is_ok()
        && check_file_offer(history, remote, &item, &offer)?.is_some_and(|(_, active)| active)
    {
        offer.size
    } else {
        let Some(received) = stage.position(&offer, height)? else {
            return send_control(&mut session, &Reply::Refused);
        };
        received
    };
    send_control(
        &mut session,
        &Reply::StageFile {
            offer: offer.clone(),
            received,
        },
    )?;
    if received < offer.size {
        let bytes = session.read_frame(CHUNK_BYTES)?;
        // History can change while reading the chunk. The request still needs
        // the same signed original and current producer before writing it.
        if check_file_offer(history, remote, &item, &offer)?.is_none() {
            return send_control(&mut session, &Reply::Refused);
        }
        let Some(received) = stage.append(&offer, received, &bytes)? else {
            return send_control(&mut session, &Reply::Refused);
        };
        send_control(&mut session, &Reply::StageFile { offer, received })?;
    }
    session.finish();
    Ok(())
}

pub(super) fn stage_to_peer(
    transport: &Transport,
    address: SocketAddr,
    archive: &FileArchive,
    item: &SignedTx,
    stopping: &AtomicBool,
) -> Result<bool> {
    use super::peer::ConnectError;

    let offer = FileOffer::from_original(item)?;
    let original = encode_record(item, STAGED_ORIGINAL_LIMIT)?;
    let mut file = archive
        .open_candidate_file(&offer.cid, offer.size)
        .map_err(NodeError::Storage)?;
    let mut progress = 0;
    for _ in 0..offer.size.div_ceil(CHUNK_BYTES as u64) {
        if stopping.load(Ordering::Acquire) {
            return Ok(false);
        }
        // A separate, short session for each chunk gives concurrent block
        // sync a chance to use the same per-peer listener.
        let mut session = transport
            .connect_for_stage(address)
            .map_err(|error| match error {
                ConnectError::Tcp(error) | ConnectError::Tls(error) => error,
            })?;
        send_control(&mut session, &Request::StageFile)?;
        session.write_frame(&original, STAGED_ORIGINAL_LIMIT)?;
        let Some(received) = stage_progress(&mut session, &offer)? else {
            return Ok(false);
        };
        if received == offer.size {
            return Ok(true);
        }
        if received < progress {
            return Ok(false);
        }
        let count = CHUNK_BYTES.min((offer.size - received) as usize);
        crate::memory::check_buffer_headroom(count)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(count)
            .map_err(|error| NodeError::ResourceExhausted(error.to_string()))?;
        bytes.resize(count, 0);
        file.seek(SeekFrom::Start(received))?;
        file.read_exact(&mut bytes)?;
        session.write_frame(&bytes, CHUNK_BYTES)?;
        let Some(advanced) = stage_progress(&mut session, &offer)? else {
            return Ok(false);
        };
        if advanced != received + count as u64 {
            return Err(peer_protocol_error(
                "peer returned an inconsistent FILE stage offset",
            ));
        }
        if advanced == offer.size {
            return Ok(true);
        }
        progress = advanced;
    }
    Ok(false)
}

fn stage_progress(session: &mut Session, original: &FileOffer) -> Result<Option<u64>> {
    match read_control(session)? {
        Reply::StageFile { offer, received } if &offer == original && received <= offer.size => {
            Ok(Some(received))
        }
        Reply::Refused => Ok(None),
        _ => Err(peer_protocol_error(
            "peer returned a different FILE stage identity",
        )),
    }
}

fn serve(dir: &Path, address: SocketAddr) -> Result<()> {
    let (config, history, archive) = NodeConfig::open(dir)?;
    super::daemon::reject_pending_proposal(dir)?;
    let transport = config.transport(dir)?;
    let listener = TcpListener::bind(address)?;
    disable_standalone(dir, history.chain())?;
    let mut status = report(history.chain(), &archive);
    status["listen"] = serde_json::Value::String(listener.local_addr()?.to_string());
    print_json(&status)?;
    let history = Mutex::new(history);
    for connection in listener.incoming() {
        let stream = connection?;
        let outcome = match transport.accept(stream) {
            Ok(session) => serve_shared_session(session, &history, &archive, None),
            Err(error) => Err(error.into()),
        };
        if let Err(error) = outcome {
            eprintln!("private peer session rejected: {error}");
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SyncOutcome {
    Current,
    PeerBehind,
    PeerRecovering,
    Recovered { replaced_tip: Hash },
    ConflictingHistory,
    Unavailable,
    Retry,
}

fn finish_sync(mut session: Session) -> Result<()> {
    send_control(&mut session, &Request::Done)?;
    if !matches!(read_control::<Reply>(&mut session)?, Reply::Done) {
        return Err(peer_protocol_error("peer did not finish the sync session"));
    }
    session.finish();
    Ok(())
}

fn remote_hash(session: &mut Session, height: u64) -> Result<Hash> {
    send_control(session, &Request::HashAt { height })?;
    match read_control(session)? {
        Reply::Tip {
            height: observed,
            hash,
        } if observed == height => Ok(hash),
        Reply::Changed => {
            Err(io::Error::new(io::ErrorKind::Interrupted, "peer changed branches").into())
        }
        _ => Err(peer_protocol_error(
            "peer returned an inconsistent prefix hash",
        )),
    }
}

fn request_page(session: &mut Session, after: u64, hash: Hash, tip: (u64, Hash)) -> Result<u64> {
    send_control(session, &Request::Blocks { after, hash })?;
    let (height, tip_hash) = tip;
    let remaining = height
        .checked_sub(after)
        .ok_or_else(|| peer_protocol_error("peer history page is behind its cursor"))?;
    match read_control(session)? {
        Reply::Page {
            height: target,
            tip,
            count,
        } if target == height && tip == tip_hash && count == remaining.min(BLOCK_PAGE) => Ok(count),
        Reply::Changed => {
            Err(io::Error::new(io::ErrorKind::Interrupted, "peer changed branches").into())
        }
        _ => Err(peer_protocol_error(
            "peer returned an inconsistent history page",
        )),
    }
}

fn recover_fork(
    mut session: Session,
    history: &Mutex<History>,
    archive: &FileArchive,
    file_stage: Option<&ReceiverStage>,
    remote: (u64, Hash),
    local: (u64, Hash),
) -> Result<SyncOutcome> {
    let (mut shared, mut split) = (0, remote.0.min(local.0));
    while split - shared > 1 {
        let mid = shared + (split - shared) / 2;
        let local_hash = hash_at(&mut *lock_history(history)?, mid)?
            .ok_or_else(|| NodeError::Storage("missing local prefix".into()))?;
        if remote_hash(&mut session, mid)? == local_hash {
            shared = mid;
        } else {
            split = mid;
        }
    }
    if remote.0 - shared > MAX_RECOVERY_BLOCKS || local.0 - shared > MAX_RECOVERY_BLOCKS {
        return Err(peer_protocol_error(
            "unverified peer suffix exceeds the automatic recovery limit",
        ));
    }
    let (mut candidate, local_first, local_first_id, local_provisional) = {
        let mut history = lock_history(history)?;
        let prefix = history.prefix(shared).map_err(local_history_error)?;
        let first = history
            .block(split)
            .map_err(local_history_error)?
            .ok_or_else(|| NodeError::Storage("missing conflicting local block".into()))?;
        // Validate the first block against precisely the same pre-block state.
        let local_first_id = prefix.validate(&first).map_err(local_history_error)?.0.tip;
        let mut provisional = first.provisional;
        if provisional {
            for height in (split + 1)..=local.0 {
                if !history
                    .block(height)
                    .map_err(local_history_error)?
                    .is_some_and(|block| block.provisional)
                {
                    provisional = false;
                    break;
                }
            }
        }
        (prefix, first, local_first_id, provisional)
    };
    let mut blocks = Vec::new();
    let mut size = 0usize;
    let mut remote_provisional = true;
    while candidate.shell.index < remote.0 {
        let count = request_page(&mut session, candidate.shell.index, candidate.tip, remote)?;
        for _ in 0..count {
            let bytes =
                session.read_frame(MAX_BLOCK_RECORD_BYTES.min(MAX_RECOVERY_BYTES - size))?;
            size += bytes.len();
            let block = decode_block(&bytes).map_err(unverified_peer_block)?;
            consensus::validate_live_block_clock(block.timestamp, wall_time_ms()?)
                .map_err(unverified_peer_block)?;
            candidate.apply(&block).map_err(unverified_peer_block)?;
            // The peer's locator guides replay, but only independently
            // validated signed blocks can establish a divergence.
            if blocks.is_empty() && candidate.tip == local_first_id {
                return Err(peer_protocol_error(
                    "peer did not prove the claimed history divergence",
                ));
            }
            remote_provisional &= block.provisional;
            blocks.push(block);
        }
    }
    if candidate.tip != remote.1 {
        return Err(peer_protocol_error(
            "peer history does not reach its announced tip",
        ));
    }
    let preference = if !local_provisional && !remote_provisional {
        ForkPreference::Conflict
    } else {
        let prefix = lock_history(history)?
            .prefix(shared)
            .map_err(local_history_error)?;
        let remote_first = blocks
            .first()
            .ok_or_else(|| peer_protocol_error("missing conflicting peer block"))?;
        fork_preference(
            &prefix,
            &local_first,
            local_provisional,
            remote_first,
            remote_provisional,
        )
        .map_err(local_history_error)?
    };
    match preference {
        ForkPreference::Local => {
            finish_sync(session)?;
            Ok(SyncOutcome::PeerRecovering)
        }
        ForkPreference::Remote => {
            if let Some(stage) = file_stage {
                stage.copy_confirmed(archive, &candidate.files)?;
            }
            hydrate_files(&mut session, archive, active_files(&candidate))?;
            finish_sync(session)?;
            lock_history(history)?.replace_tail(shared, local.1, &blocks, archive)?;
            reconcile_file_stage(history, archive, file_stage)?;
            Ok(SyncOutcome::Recovered {
                replaced_tip: local.1,
            })
        }
        ForkPreference::Conflict => {
            lock_history(history)?.record_conflict(shared, local.1, &blocks)?;
            Ok(SyncOutcome::ConflictingHistory)
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum ForkPreference {
    Local,
    Remote,
    Conflict,
}

fn fork_preference(
    prefix: &Chain,
    local: &SignedBlock,
    local_provisional: bool,
    remote: &SignedBlock,
    remote_provisional: bool,
) -> Result<ForkPreference> {
    let takeover = prefix
        .shell
        .timestamp_ms
        .checked_add(prefix.genesis.params.succession_timeout_ms)
        .ok_or_else(|| consensus_error("takeover timestamp overflow"))?;
    let incumbent = |block: &SignedBlock| {
        !block.provisional
            && block.succession.is_none()
            && block.producer == prefix.shell.validator_address
            && block.timestamp < takeover
    };
    let successor = |block: &SignedBlock, suffix_is_provisional| {
        suffix_is_provisional
            && block.provisional
            && block.succession.is_some()
            && block.producer != prefix.shell.validator_address
            && block.timestamp >= takeover
    };
    if !prefix.is_provisional() && incumbent(local) && successor(remote, remote_provisional) {
        Ok(ForkPreference::Local)
    } else if !prefix.is_provisional() && incumbent(remote) && successor(local, local_provisional) {
        Ok(ForkPreference::Remote)
    } else {
        Ok(ForkPreference::Conflict)
    }
}

fn active_files(chain: &Chain) -> Vec<(String, u64)> {
    chain
        .files
        .active_cids()
        .map(|(cid, size)| (cid.to_owned(), size))
        .collect()
}

fn hydrate_files(
    session: &mut Session,
    archive: &FileArchive,
    active: Vec<(String, u64)>,
) -> Result<()> {
    for (cid, size) in active {
        if archive.verify(&cid, size).is_ok() {
            continue;
        }
        validate_cid(&cid)?;
        send_control(
            session,
            &Request::File {
                cid: cid.clone(),
                size,
            },
        )?;
        if !matches!(read_control::<Reply>(session)?, Reply::File) {
            return Err(
                io::Error::new(io::ErrorKind::NotFound, "peer lacks an active FILE").into(),
            );
        }
        session.with_file_frame(size, |reader| {
            archive
                .stage_reader(&cid, size, reader)
                .map_err(io::Error::other)
        })?;
    }
    Ok(())
}

pub(super) fn sync_shared(
    transport: &Transport,
    address: SocketAddr,
    history: &Mutex<History>,
    archive: &FileArchive,
    file_stage: Option<&ReceiverStage>,
    live: bool,
) -> Result<SyncOutcome> {
    if lock_history(history)?.has_conflict() {
        return Ok(SyncOutcome::ConflictingHistory);
    }
    let mut session = match transport.connect_for_sync(address) {
        Ok(session) => session,
        Err(super::peer::ConnectError::Tcp(error))
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::NetworkUnreachable
            ) =>
        {
            return Ok(SyncOutcome::Unavailable);
        }
        Err(super::peer::ConnectError::Tcp(error) | super::peer::ConnectError::Tls(error)) => {
            return Err(error.into());
        }
    };
    let contact_started = Instant::now();
    send_control(&mut session, &Request::Tip)?;
    let Reply::Tip { height, hash: tip } = read_control(&mut session)? else {
        return Err(peer_protocol_error(
            "peer did not provide its signed history tip",
        ));
    };
    let local = {
        let history = lock_history(history)?;
        (history.chain().shell.index, history.chain().tip)
    };
    let shared_height = height.min(local.0);
    let peer_hash = if shared_height == height {
        tip
    } else {
        remote_hash(&mut session, shared_height)?
    };
    let local_hash = hash_at(&mut *lock_history(history)?, shared_height)?
        .ok_or_else(|| NodeError::Storage("missing local sync prefix".into()))?;
    if local_hash != peer_hash {
        if shared_height == 0 {
            return Err(peer_protocol_error(
                "peer tip disagrees with the pinned genesis",
            ));
        }
        if live {
            return recover_fork(session, history, archive, file_stage, (height, tip), local);
        }
        return Err(consensus_error(
            "peer does not share the local signed history",
        ));
    }
    if height < local.0 {
        finish_sync(session)?;
        reconcile_file_stage(history, archive, file_stage)?;
        return Ok(SyncOutcome::PeerBehind);
    }
    loop {
        let (after, hash) = {
            let history = lock_history(history)?;
            let chain = history.chain();
            (chain.shell.index, chain.tip)
        };
        if after == height {
            if hash != tip {
                return Err(peer_protocol_error(
                    "peer history does not reach its announced tip",
                ));
            }
            break;
        }
        let count = request_page(&mut session, after, hash, (height, tip))?;
        for _ in 0..count {
            let block = decode_block(&session.read_frame(MAX_BLOCK_RECORD_BYTES)?)
                .map_err(unverified_peer_block)?;
            if live {
                consensus::validate_live_block_clock(block.timestamp, wall_time_ms()?)
                    .map_err(unverified_peer_block)?;
            }
            let mut history = lock_history(history)?;
            let chain = history.chain();
            if block.height == height
                && block
                    .id(&chain.genesis, &chain.pin)
                    .map_err(unverified_peer_block)?
                    != tip
            {
                return Err(peer_protocol_error(
                    "peer history does not reach its announced tip",
                ));
            }
            history.commit(&block).map_err(unverified_peer_block)?;
            // A later peer error must not leave a newly confirmed local FILE
            // in staging after this signed block was durably accepted.
            if block
                .transactions
                .iter()
                .any(|item| matches!(item.tx.payload, TransactionPayload::File(_)))
            {
                archive
                    .publish_confirmed_wallet_uploads(&history.chain().files)
                    .map_err(NodeError::Storage)?;
            }
        }
    }

    // Only the fully replayed tip determines which archived objects to fetch.
    let (timestamp, active) = {
        let history = lock_history(history)?;
        let chain = history.chain();
        (chain.shell.timestamp_ms, active_files(chain))
    };
    if live {
        consensus::validate_live_block_clock(timestamp, wall_time_ms()?)?;
    }
    reconcile_file_stage(history, archive, file_stage)?;
    hydrate_files(&mut session, archive, active)?;
    finish_sync(session)?;
    if live && contact_started.elapsed() > MAX_LIVE_TIP_AGE {
        return Ok(SyncOutcome::Retry);
    }
    Ok(SyncOutcome::Current)
}

fn reconcile_file_stage(
    history: &Mutex<History>,
    archive: &FileArchive,
    file_stage: Option<&ReceiverStage>,
) -> Result<()> {
    {
        let history = lock_history(history)?;
        archive
            .publish_confirmed_wallet_uploads(&history.chain().files)
            .map_err(NodeError::Storage)?;
    }
    if let Some(stage) = file_stage {
        let waiting = stage.original_input()?;
        let (files, ordinary_height, spent_original) = {
            let history = lock_history(history)?;
            let chain = history.chain();
            let ordinary = !history.has_conflict() && !chain.is_provisional();
            let spent = match waiting {
                Some((id, input)) if ordinary && chain.state.utxo(&input)?.is_none() => Some(id),
                _ => None,
            };
            (
                chain.files.clone(),
                ordinary.then_some(chain.shell.index),
                spent,
            )
        };
        stage.reconcile(archive, &files, ordinary_height, spent_original.as_ref())?;
    }
    Ok(())
}

fn sync(dir: &Path, address: SocketAddr) -> Result<serde_json::Value> {
    let (config, history, archive) = NodeConfig::open(dir)?;
    history.ensure_mutation_allowed()?;
    super::daemon::reject_pending_proposal(dir)?;
    disable_standalone(dir, history.chain())?;
    let stage = (history.chain().genesis.params.file_min_peer_acks_for_mining
        == HOSTED_FILE_PEER_ACKS)
        .then(|| ReceiverStage::open(dir))
        .transpose()?;
    if let Some(stage) = &stage {
        stage.recover_confirmed(&archive, &history.chain().files)?;
    }
    let history = Mutex::new(history);
    match sync_shared(
        &config.transport(dir)?,
        address,
        &history,
        &archive,
        stage.as_ref(),
        false,
    )? {
        SyncOutcome::Current => Ok(report(lock_history(&history)?.chain(), &archive)),
        SyncOutcome::PeerBehind => Err(consensus_error(
            "peer signed history is behind local history",
        )),
        SyncOutcome::PeerRecovering
        | SyncOutcome::Recovered { .. }
        | SyncOutcome::ConflictingHistory => Err(consensus_error(
            "unexpected automatic recovery during manual sync",
        )),
        SyncOutcome::Unavailable => Err(consensus_error("private peer is unavailable")),
        SyncOutcome::Retry => Err(consensus_error("private peer tip observation expired")),
    }
}

pub(super) fn print_json(value: &serde_json::Value) -> Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, value).map_err(consensus_error)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

pub(super) fn private_address(input: &str) -> Result<SocketAddr> {
    let address: SocketAddr = input.parse().map_err(consensus_error)?;
    let ip = address.ip().to_canonical();
    let private = ip.is_loopback()
        || match ip {
            IpAddr::V4(ip) => ip.is_private(),
            IpAddr::V6(ip) => ip.is_unique_local(),
        };
    if !private {
        return Err(consensus_error(
            "expected an explicit loopback or private IP address",
        ));
    }
    Ok(address)
}

fn timeout_ms(seconds: &str) -> Result<u64> {
    seconds
        .parse::<u64>()
        .map_err(consensus_error)?
        .checked_mul(1_000)
        .ok_or_else(|| consensus_error("succession timeout overflow"))
}

pub(super) fn inspect_stopped(directory: &Path, height: Option<u64>) -> Result<serde_json::Value> {
    let (_, mut history, archive) = NodeConfig::open(directory)?;
    let Some(height) = height else {
        return runtime_report(&mut history, &archive);
    };
    let block = history
        .block(height)?
        .ok_or_else(|| consensus_error("signed block not found"))?;
    let chain = history.chain();
    let receipts = if chain.shell.index == height {
        history.tip_receipts()
    } else {
        &[]
    };
    Ok(serde_json::json!({
        "genesis": hex::encode(chain.pin), "height": height,
        "tip": hex::encode(block.id(&chain.genesis, &chain.pin)?),
        "stateRoot": hex::encode(block.state_root), "producer": block.producer.as_str(),
        "timestampMs": block.timestamp, "succession": block.succession.is_some(),
        "provisional": block.provisional, "parent": hex::encode(block.parent),
        "successionProof": &block.succession,
        "transactions": block_transactions(&block, receipts),
        "archiveVerified": chain.verify_live_files(&archive).is_ok(),
    }))
}

pub(super) fn queue_local(directory: &Path, operation: &[&str]) -> Result<serde_json::Value> {
    let config = NodeConfig::load(directory)?;
    let genesis = History::signed_genesis(directory, config.genesis)?;
    if genesis.genesis.params.file_min_peer_acks_for_mining != 0
        && matches!(operation, ["upload", _])
    {
        return Err(consensus_error(
            "submit FILE uploads through authenticated wallet RPC for peer acknowledgement",
        ));
    }
    require_local_owner(
        &genesis,
        &config.account,
        &config.signer(directory, &genesis)?,
    )?;
    inbox::queue(
        directory,
        operation,
        &FileArchive::new(directory.join("objects")),
        HARD_MAX_FILE_BYTES,
    )
}

/// Run one command for the disposable, ML-DSA-65 private test network.
pub fn run_private_network_command(arguments: &[&str]) -> Result<()> {
    let output = match arguments {
        ["init-pair", first, second] => init_pair(
            Path::new(first),
            Path::new(second),
            ProtocolParams::default().succession_timeout_ms,
        )?,
        ["init-pair", first, second, seconds] => {
            init_pair(Path::new(first), Path::new(second), timeout_ms(seconds)?)?
        }
        ["init-four", first, second, third, fourth, seconds] => {
            let directories = [
                Path::new(first),
                Path::new(second),
                Path::new(third),
                Path::new(fourth),
            ];
            let (pin, accounts) = init_network(&directories, timeout_ms(seconds)?)?;
            serde_json::json!({ "genesis": hex::encode(pin), "accounts": accounts })
        }
        ["run", dir, listen, peer] => {
            return super::daemon::run(
                Path::new(dir),
                private_address(listen)?,
                private_address(peer)?,
            );
        }
        [
            "run-group",
            dir,
            listen_a,
            peer_a,
            listen_b,
            peer_b,
            listen_c,
            peer_c,
        ] => {
            let routes = [
                (private_address(listen_a)?, private_address(peer_a)?),
                (private_address(listen_b)?, private_address(peer_b)?),
                (private_address(listen_c)?, private_address(peer_c)?),
            ];
            return super::daemon::run_group(Path::new(dir), routes);
        }
        ["status", dir] => inspect_stopped(Path::new(dir), None)?,
        ["block", dir, height] => inspect_stopped(
            Path::new(dir),
            Some(height.parse().map_err(consensus_error)?),
        )?,
        ["orphan-block", dir, tip, height] => {
            let dir = Path::new(dir);
            let config = NodeConfig::load(dir)?;
            let height: u64 = height.parse().map_err(consensus_error)?;
            let mut orphan_tip = [0; 48];
            hex::decode_to_slice(tip, &mut orphan_tip).map_err(consensus_error)?;
            let block = History::archived_block(dir, config.genesis, orphan_tip, height)?
                .ok_or_else(|| consensus_error("archived block not found"))?;
            let history = History::open(dir, config.genesis)?;
            serde_json::json!({
                "height": height, "tip": hex::encode(block.id(&history.chain().genesis, &config.genesis)?),
                "stateRoot": hex::encode(block.state_root), "provisional": block.provisional,
                "succession": block.succession.is_some(), "producer": block.producer.as_str(),
                "genesis": hex::encode(config.genesis), "transactions": block_transactions(&block, &[]),
            })
        }
        ["queue", dir, operation @ ..] => queue_local(Path::new(dir), operation)?,
        ["append", dir, operation @ ..] => append(Path::new(dir), operation)?,
        ["serve", dir, address] => return serve(Path::new(dir), private_address(address)?),
        ["sync", dir, address] => sync(Path::new(dir), private_address(address)?)?,
        _ => {
            return Err(consensus_error(
                "usage: riadchain-network-lab demo | bench COUNT | init-pair A B [SUCCESSION_SECONDS] | init-four A B C D SUCCESSION_SECONDS | run DIR LISTEN PEER | run-group DIR LISTEN_1 PEER_1 LISTEN_2 PEER_2 LISTEN_3 PEER_3 | queue DIR transfer RECIPIENT BASE_UNITS|upload PATH | status DIR | block DIR HEIGHT | orphan-block DIR TIP HEIGHT | append DIR empty|upload PATH|retire TXID | serve DIR ADDRESS | sync DIR ADDRESS",
            ));
        }
    };
    print_json(&output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unverified_blocks_reject_peer_session_but_preserve_storage_errors() {
        assert!(matches!(
            unverified_peer_block(NodeError::consensus("invalid signed block")),
            NodeError::Io(error) if error.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            unverified_peer_block(NodeError::Storage("failed sync".into())),
            NodeError::Storage(_)
        ));
        assert!(matches!(
            unverified_peer_block(NodeError::ResourceExhausted("insufficient memory".into())),
            NodeError::ResourceExhausted(_)
        ));
    }

    #[test]
    fn fork_recovery_requires_a_pre_takeover_incumbent_and_a_wholly_provisional_loser() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first");
        let second = directory.path().join("second");
        init_pair(&first, &second, 30_000).unwrap();
        let (incumbent, history, archive) = NodeConfig::open(&first).unwrap();
        let (successor, _, _) = NodeConfig::open(&second).unwrap();
        let prefix = history.chain();
        let incumbent_key = incumbent.signer(&first, prefix).unwrap();
        let successor_key = successor.signer(&second, prefix).unwrap();
        let takeover = prefix.shell.timestamp_ms + prefix.genesis.params.succession_timeout_ms;
        let incumbent_at = |timestamp| {
            prefix
                .propose(
                    timestamp,
                    incumbent.account.clone(),
                    Vec::new(),
                    &archive,
                    &incumbent_key,
                )
                .unwrap()
        };
        let successor_at = |timestamp| {
            prefix.propose_provisional(
                timestamp,
                successor.account.clone(),
                &archive,
                &successor_key,
            )
        };
        assert!(successor_at(takeover - 1).is_err());
        let claim = successor_at(takeover).unwrap();
        let earlier = incumbent_at(takeover - 1);
        let at_cutoff = incumbent_at(takeover);
        assert_eq!(
            fork_preference(prefix, &earlier, false, &claim, true).unwrap(),
            ForkPreference::Local
        );
        assert_eq!(
            fork_preference(prefix, &claim, true, &earlier, false).unwrap(),
            ForkPreference::Remote
        );
        assert_eq!(
            fork_preference(prefix, &at_cutoff, false, &claim, true).unwrap(),
            ForkPreference::Conflict
        );
        assert_eq!(
            fork_preference(prefix, &earlier, false, &claim, false).unwrap(),
            ForkPreference::Conflict
        );
    }
}
