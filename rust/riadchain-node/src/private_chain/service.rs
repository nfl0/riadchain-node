//! Native daemon and operator entry points for private Riadchain networks.

use super::history::{History, reject_conflict};
use super::network::{self, NodeConfig, print_json};
use super::recent_receipts::ReceiptCacheLimits;
use super::{
    Address, Amount, FileArchive, HOSTED_FILE_PEER_ACKS, Hash, NodeError, Result, backup, daemon,
    hash_serde, rpc::RpcConfig,
};
use crate::storage_guard::{self, StorageConfig, StorageVerification};
use crate::storage_io::{read_regular_file_bounded, read_secret_file};
use clap::Subcommand;
use prost::Message;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Local node configuration for an explicitly pinned private network genesis.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentConfig {
    data_dir: PathBuf,
    storage_root: Option<PathBuf>,
    storage: Option<StorageConfig>,
    network: PrivateNetwork,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateNetwork {
    #[serde(with = "hash_serde")]
    genesis: Hash,
    peers: Vec<PeerRoute>,
    rpc: Option<WalletRpc>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletRpc {
    listen: String,
    token_file: PathBuf,
    #[serde(default)]
    allowed_origins: Vec<String>,
    receipt_cache_blocks: Option<NonZeroU64>,
    receipt_cache_mib: Option<NonZeroUsize>,
}

impl WalletRpc {
    fn receipt_cache_limits(&self) -> Result<ReceiptCacheLimits> {
        let defaults = ReceiptCacheLimits::default();
        let bytes = match self.receipt_cache_mib {
            Some(mib) => mib
                .checked_mul(NonZeroUsize::new(1024 * 1024).unwrap())
                .ok_or_else(|| {
                    NodeError::invalid(
                        "network.rpc.receipt_cache_mib",
                        "receipt cache byte budget exceeds the platform limit",
                    )
                })?,
            None => defaults.bytes,
        };
        Ok(ReceiptCacheLimits {
            blocks: self.receipt_cache_blocks.unwrap_or(defaults.blocks),
            bytes,
        })
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerRoute {
    account: Address,
    listen: String,
    remote: String,
}

/// Public binding verified from the mounted state and its signed genesis.
#[derive(Clone)]
pub struct HostedLeaseScope {
    /// Exact provider persistent volume root.
    pub mount_root: PathBuf,
    /// Machine's data directory on that volume.
    pub data_dir: PathBuf,
    /// Genesis chain identifier.
    pub chain_id: String,
    /// Full 48-byte signed genesis digest in lowercase hex.
    pub genesis_hash: String,
    /// Hosted machine's registered account.
    pub address: Address,
    /// Number of durable FILE acknowledgements required by genesis.
    pub file_min_peer_acks_for_mining: u64,
}

impl DeploymentConfig {
    /// Load the selected node configuration, or report that no file was found.
    pub fn discover(explicit: Option<&Path>) -> Result<Option<Self>> {
        let Some(path) = configuration_path(explicit)? else {
            return Ok(None);
        };
        let bytes = read_regular_file_bounded(&path, 64 * 1024)?;
        let source = std::str::from_utf8(&bytes).map_err(|_| invalid_config())?;
        let mut config: Self = toml::from_str(source).map_err(|_| invalid_config())?;
        if config.data_dir.as_os_str().is_empty() {
            return Err(NodeError::invalid(
                "data_dir",
                "expected a prepared node directory",
            ));
        }
        if config.data_dir.is_relative() {
            let absolute = std::path::absolute(&path)?;
            config.data_dir = absolute
                .parent()
                .ok_or_else(invalid_config)?
                .join(&config.data_dir);
        }
        if let Some(rpc) = &mut config.network.rpc
            && rpc.token_file.is_relative()
        {
            let absolute = std::path::absolute(&path)?;
            rpc.token_file = absolute
                .parent()
                .ok_or_else(invalid_config)?
                .join(&rpc.token_file);
        }
        if let Some(root) = &config.storage_root
            && (!root.is_absolute()
                || config.data_dir != root.join("state")
                || !matches!(
                    config.storage,
                    Some(StorageConfig::Ext4 { .. } | StorageConfig::Zfs { .. })
                ))
        {
            return Err(NodeError::invalid(
                "storage_root",
                "expected a pinned ext4 or ZFS data filesystem with a state directory",
            ));
        }
        config
            .network
            .peers
            .sort_by(|a, b| a.account.cmp(&b.account));
        if config.network.peers.len() > network::MAX_PRIVATE_PEERS
            || config
                .network
                .peers
                .windows(2)
                .any(|p| p[0].account == p[1].account)
        {
            return Err(NodeError::invalid(
                "network.peers",
                "expected at most seven distinct peer accounts",
            ));
        }
        if let Some(storage) = &config.storage {
            storage.validate()?;
            config.check_storage_scope(storage)?;
        }
        Ok(Some(config))
    }

    fn check_storage_scope(&self, storage: &StorageConfig) -> Result<()> {
        if let StorageConfig::Mounted {
            mount_root,
            genesis_hash,
            ..
        } = storage
        {
            if self.data_dir != mount_root.join("state") {
                return Err(NodeError::invalid(
                    "data_dir",
                    "mounted storage requires mount_root/state",
                ));
            }
            if genesis_hash.as_str() != hex::encode(self.network.genesis) {
                return Err(NodeError::invalid(
                    "storage",
                    "mounted storage requires the full configured genesis hash",
                ));
            }
        }
        Ok(())
    }

    fn check_mounted_machine(&self, state: &Path, expected: &Address) -> Result<()> {
        let config = NodeConfig::load(state)?;
        if &config.account != expected || config.genesis != self.network.genesis {
            return Err(NodeError::invalid(
                "storage",
                "prepared machine or genesis differs from the mounted storage identity",
            ));
        }
        let genesis = History::signed_genesis(state, self.network.genesis)?;
        config.check_genesis(&genesis)?;
        // Live startup validates this key against the authenticated current tip.
        config.load_signer(state)?;
        config.transports(state)?;
        Ok(())
    }

    /// Check the configured mount and any existing mounted machine without replaying history.
    pub fn check_storage(&self) -> Result<StorageVerification> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| NodeError::invalid("storage", "pinned data filesystem required"))?;
        self.check_storage_scope(storage)?;
        let root = self.storage_root.as_deref().unwrap_or(&self.data_dir);
        let mut verified = storage_guard::verify(root, storage)?;
        if self.storage_root.is_some() {
            let state = storage_guard::canonical_directory(&self.data_dir)?;
            if state != verified.data_dir.join("state") {
                return Err(NodeError::invalid(
                    "data_dir",
                    "state must be on the pinned filesystem",
                ));
            }
            check_same_mount(&verified.data_dir, &state)?;
            verified.data_dir = state;
        }
        if let StorageConfig::Mounted { node_address, .. } = storage
            && crate::storage_io::path_entry_exists(&verified.data_dir)?
        {
            self.check_mounted_machine(&verified.data_dir, node_address)?;
        }
        Ok(verified)
    }

    /// Bind a fresh mount using a prepared machine image stored outside the mount.
    pub fn initialize_storage(&self, prepared_state: &Path) -> Result<StorageVerification> {
        let Some(
            storage @ StorageConfig::Mounted {
                mount_root,
                node_address,
                ..
            },
        ) = self.storage.as_ref()
        else {
            return Err(NodeError::invalid(
                "storage",
                "init-storage requires kind = mounted",
            ));
        };
        self.check_storage_scope(storage)?;
        let source = storage_guard::canonical_directory(prepared_state)?;
        let mount = storage_guard::canonical_directory(mount_root)?;
        if source.starts_with(&mount) {
            return Err(NodeError::invalid(
                "--prepared-state",
                "prepared machine must be stored outside the target mount",
            ));
        }
        self.check_mounted_machine(&source, node_address)?;
        storage_guard::initialize_mounted_volume(&self.data_dir, storage)
    }

    fn data_directory(&self) -> Result<PathBuf> {
        let path = if self.storage.is_some() {
            self.check_storage()?.data_dir
        } else {
            self.data_dir.clone()
        };
        let config = NodeConfig::load(&path)?;
        if config.genesis != self.network.genesis {
            return Err(NodeError::invalid(
                "network.genesis",
                "prepared node does not match the configured genesis pin",
            ));
        }
        Ok(path)
    }

    fn routes(&self) -> Result<Vec<(Address, SocketAddr, SocketAddr)>> {
        self.network
            .peers
            .iter()
            .map(|peer| {
                Ok((
                    peer.account.clone(),
                    network::private_address(&peer.listen)?,
                    network::private_address(&peer.remote)?,
                ))
            })
            .collect()
    }

    fn rpc(&self) -> Result<Option<RpcConfig>> {
        self.network.rpc.as_ref().map(|rpc| {
            let listen = network::private_address(&rpc.listen)?;
            let text = read_secret_file(&rpc.token_file)?;
            let token = text.trim_end_matches(['\r', '\n']);
            if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic())
                || listen.port() == 0 {
                return Err(NodeError::invalid("network.rpc", "expected a concrete private listener and 32–256 visible ASCII bearer bytes"));
            }
            if self.routes()?.iter().any(|(_, peer, _)| *peer == listen) {
                return Err(NodeError::invalid("network.rpc", "wallet listener overlaps a peer listener"));
            }
            validate_origins(&rpc.allowed_origins)?;
            Ok(RpcConfig {
                listen,
                token: zeroize::Zeroizing::new(token.to_owned()),
                allowed_origins: rpc.allowed_origins.clone(),
                receipt_cache_limits: rpc.receipt_cache_limits()?,
            })
        }).transpose()
    }

    /// Verify the local machine configuration and its exact peer bindings.
    pub fn check(&self) -> Result<serde_json::Value> {
        let directory = self.data_directory()?;
        let routes = self.routes()?;
        daemon::check_configured_routes(&directory, &routes)?;
        let rpc_enabled = self.rpc()?.is_some();
        let machine = NodeConfig::load(&directory)?;
        let genesis = History::signed_genesis(&directory, machine.genesis)?;
        machine.check_genesis(&genesis)?;
        machine.load_signer(&directory)?;
        Ok(json!({
            "configured": true, "mode": "private", "dataDir": directory,
            "genesis": hex::encode(self.network.genesis), "peerCount": routes.len(), "rpcEnabled": rpc_enabled,
            "standaloneBootstrap": routes.is_empty(),
        }))
    }

    /// Public identity from the pinned storage and signed genesis, without live credentials.
    pub fn appliance_identity(
        &self,
        root: &Path,
        storage: &StorageConfig,
    ) -> Result<(String, String, Address, Address, super::ProtocolParams)> {
        if self.storage_root.as_deref() != Some(root) || self.storage.as_ref() != Some(storage) {
            return Err(NodeError::invalid(
                "storage",
                "appliance configuration differs from the pinned filesystem",
            ));
        }
        let directory = self.data_directory()?;
        let machine = NodeConfig::load(&directory)?;
        let chain = History::signed_genesis(&directory, machine.genesis)?;
        machine.check_genesis(&chain)?;
        let genesis_machine = chain.genesis.machine.as_ref().ok_or_else(invalid_config)?;
        let operational = network::wallet_address(&genesis_machine.operational_public_key)?;
        Ok((
            chain.genesis.chain_id.to_string(),
            hex::encode(chain.pin),
            machine.account,
            operational,
            chain.genesis.params.clone(),
        ))
    }

    /// Verify the native configuration required for this two-machine hosted image.
    pub fn hosted_lease_scope(&self) -> Result<HostedLeaseScope> {
        let Some(StorageConfig::Mounted { mount_root, .. }) = &self.storage else {
            return Err(NodeError::invalid(
                "storage",
                "hosted operation requires a pinned mounted volume",
            ));
        };
        let data_dir = self.data_directory()?;
        let routes = self.routes()?;
        if data_dir != mount_root.join("state")
            || routes.len() != 1
            || routes
                .iter()
                .any(|(_, listen, remote)| !listen.ip().is_loopback() || !remote.ip().is_loopback())
            || self.rpc()?.is_none_or(|rpc| !rpc.listen.ip().is_loopback())
        {
            return Err(NodeError::invalid(
                "hosted",
                "expected a mounted state, one exact peer and private RPC",
            ));
        }
        check_same_mount(mount_root, &data_dir)?;
        let machine = NodeConfig::load(&data_dir)?;
        daemon::check_configured_routes(&data_dir, &routes)?;
        let chain = History::signed_genesis(&data_dir, machine.genesis)?;
        machine.check_genesis(&chain)?;
        if chain.genesis.params.file_min_peer_acks_for_mining != HOSTED_FILE_PEER_ACKS {
            return Err(NodeError::invalid(
                "hosted",
                "expected one signed FILE peer acknowledgement",
            ));
        }
        Ok(HostedLeaseScope {
            mount_root: mount_root.clone(),
            data_dir,
            chain_id: chain.genesis.chain_id.to_string(),
            genesis_hash: hex::encode(chain.pin),
            address: machine.account,
            file_min_peer_acks_for_mining: chain.genesis.params.file_min_peer_acks_for_mining,
        })
    }

    /// Replay the stopped ordinary history and verify all currently active FILE bytes.
    pub fn verify_stopped_hosted(&self) -> Result<serde_json::Value> {
        let scope = self.hosted_lease_scope()?;
        let history = History::open_read_only(&scope.data_dir, self.network.genesis)?;
        reject_conflict(&scope.data_dir)?;
        daemon::reject_pending_proposal(&scope.data_dir)?;
        let chain = history.chain();
        if chain.is_provisional() {
            return Err(NodeError::invalid(
                "history",
                "hosted verification requires an ordinary signed tip",
            ));
        }
        chain.verify_live_files(&FileArchive::new(scope.data_dir.join("objects")))?;
        let height = chain.shell.index;
        let block_count = height
            .checked_add(1)
            .ok_or_else(|| NodeError::consensus("hosted history height overflow"))?;
        Ok(
            json!({"replay": {"chainId": scope.chain_id, "genesisHash": scope.genesis_hash,
            "height": height, "blockCount": block_count, "tipHash": hex::encode(chain.tip),
            "stateHash": hex::encode(chain.tree.root())}}),
        )
    }

    /// Query the running daemon using the protected credential and pinned listener.
    pub async fn status(&self) -> Result<serde_json::Value> {
        let error = || NodeError::invalid("status", "authenticated node status unavailable");
        let status = self.live_status().await?;
        let config = self.clone();
        let machine =
            tokio::task::spawn_blocking(move || NodeConfig::load(&config.data_directory()?))
                .await
                .map_err(|_| error())??;
        Ok(json!({
            "ready": status.ready,
            "latest_block_index": status.height,
            "latest_block_hash": status.tip_hash,
            "archive_verified": status.archive_verified,
            "provisional": status.provisional,
            "local": {
                "local_address": machine.account,
                "chain_id": status.chain_id,
                "genesis_hash": status.genesis_hash,
                "daemon": { "daemon_version": status.daemon_version },
            },
        }))
    }

    /// Check live readiness using the configured credential and signed network.
    pub async fn healthcheck(&self) -> Result<()> {
        if !self.live_status().await?.ready {
            return Err(NodeError::invalid(
                "healthcheck",
                "configured node is not ready",
            ));
        }
        Ok(())
    }

    async fn live_status(&self) -> Result<crate::pb::NetworkStatus> {
        let error = || NodeError::invalid("status", "authenticated node status unavailable");
        let status: crate::pb::NetworkStatus =
            self.read_rpc("GetStatus", Vec::new(), error).await?;
        if status.genesis_hash != hex::encode(self.network.genesis) {
            return Err(error());
        }
        Ok(status)
    }

    /// Prove that an original ordinary signed point is still canonical.
    pub async fn verify_block_anchor(
        &self,
        genesis_hash: &str,
        height: u64,
        block_hash: String,
    ) -> Result<()> {
        use crate::pb::{NetworkBlockPage, NetworkBlockPageRequest, NetworkHistoryPoint};
        let error = || NodeError::invalid("anchor", "original signed block unavailable");
        if genesis_hash != hex::encode(self.network.genesis) {
            return Err(error());
        }
        let point = NetworkHistoryPoint { height, block_hash };
        let request = NetworkBlockPageRequest {
            genesis_hash: genesis_hash.into(),
            anchor: Some(point.clone()),
            before_height: None,
            limit: 1,
        };
        let page: NetworkBlockPage = self
            .read_rpc("ListBlocks", request.encode_to_vec(), error)
            .await?;
        let matches = match page.blocks.as_slice() {
            [] => point.height == 0 && point.block_hash == genesis_hash,
            [block] => {
                point.height > 0
                    && block.height == point.height
                    && block.block_hash == point.block_hash
                    && !block.provisional
            }
            _ => false,
        };
        if page.genesis_hash != genesis_hash || page.anchor.as_ref() != Some(&point) || !matches {
            return Err(error());
        }
        Ok(())
    }

    async fn read_rpc<Reply: Message + Default>(
        &self,
        method: &'static str,
        body: Vec<u8>,
        error: impl Fn() -> NodeError,
    ) -> Result<Reply> {
        let rpc = self.rpc()?.ok_or_else(&error)?;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| error())?;
        let mut response = client
            .post(format!(
                "http://{}/riadchain.v1.NetworkService/{method}",
                rpc.listen
            ))
            .header("Content-Type", crate::wire::CONNECT_PROTO_CONTENT_TYPE)
            .header("Connect-Protocol-Version", "1")
            .bearer_auth(rpc.token.as_str())
            .body(body)
            .send()
            .await
            .map_err(|_| error())?;
        if !response.status().is_success() {
            return Err(error());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| error())? {
            if chunk.len() > 4096 - bytes.len() {
                return Err(error());
            }
            bytes.extend_from_slice(&chunk);
        }
        Reply::decode(bytes.as_slice()).map_err(|_| error())
    }

    /// Run the authenticated private node until the native service stops.
    pub fn run(self) -> Result<()> {
        let directory = self.data_directory()?;
        daemon::run_configured(
            &directory,
            self.network.genesis,
            self.routes()?,
            self.rpc()?,
        )
    }

    /// Require an existing configuration for the private node.
    pub fn required(explicit: Option<&Path>) -> Result<Self> {
        Self::discover(explicit)?
            .ok_or_else(|| NodeError::invalid("node.toml", "expected [network] configuration"))
    }
}

fn configuration_path(explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    if let Some(path) = explicit {
        return Ok(Some(path.to_owned()));
    }
    for path in [
        Path::new("node.toml"),
        Path::new("/etc/riadchain/node.toml"),
    ] {
        match path.symlink_metadata() {
            Ok(_) => return Ok(Some(path.to_owned())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(None)
}

/// Report the rule set executed by the private chain and the native setup defaults.
pub fn protocol_capabilities() -> serde_json::Value {
    json!({
        "supported_protocol_versions": [super::RULES.version()],
        "default_protocol_params": super::phone_setup::protocol_params(),
    })
}

fn check_same_mount(root: &Path, state: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
        let mount_id = |path| -> Result<u64> {
            let info = statx(CWD, path, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MNT_ID)
                .map_err(|_| NodeError::invalid("storage", "cannot verify data mount identity"))?;
            if !StatxFlags::from_bits_retain(info.stx_mask).contains(StatxFlags::MNT_ID) {
                return Err(NodeError::invalid(
                    "storage",
                    "data mount identity unavailable",
                ));
            }
            Ok(info.stx_mnt_id)
        };
        if mount_id(root)? == mount_id(state)? {
            return Ok(());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (root, state);
    Err(NodeError::invalid(
        "storage",
        "node state must use the pinned filesystem",
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WalletRegistration {
    address: Address,
    public_key: String,
}

fn validate_origins(origins: &[String]) -> Result<()> {
    if origins.len() > 16 {
        return Err(NodeError::invalid(
            "allowed_origins",
            "too many browser origins",
        ));
    }
    for origin in origins {
        let parsed = reqwest::Url::parse(origin)
            .map_err(|_| NodeError::invalid("allowed_origins", "invalid browser origin"))?;
        let expected = match (parsed.scheme(), parsed.host_str()) {
            ("chrome-extension", Some(id))
                if id.len() == 32 && id.bytes().all(|ch| (b'a'..=b'p').contains(&ch)) =>
            {
                format!("chrome-extension://{id}")
            }
            ("https", Some(_)) => parsed.origin().ascii_serialization(),
            ("http", Some("localhost" | "127.0.0.1" | "[::1]")) => {
                parsed.origin().ascii_serialization()
            }
            _ => {
                return Err(NodeError::invalid(
                    "allowed_origins",
                    "use an extension, HTTPS or loopback origin",
                ));
            }
        };
        if origin != &expected {
            return Err(NodeError::invalid(
                "allowed_origins",
                "expected a canonical origin without a path",
            ));
        }
    }
    Ok(())
}

fn invalid_config() -> NodeError {
    NodeError::invalid(
        "node.toml",
        "invalid TOML or fields for a private Riadchain deployment",
    )
}

/// Admin commands for a private Riadchain deployment.
#[derive(Subcommand)]
pub enum OperatorCommand {
    /// Report support for the single-node phone setup format.
    SetupCapabilities,
    /// Prepare fresh node directories and one signed genesis on a trusted machine.
    Init {
        /// New private node directories in genesis order. The first node starts production.
        #[arg(required = true, value_name = "NEW_NODE_DIR")]
        nodes: Vec<PathBuf>,
        /// Timeout in seconds committed in the signed genesis.
        #[arg(long, default_value_t = 3600)]
        succession_seconds: u64,
        /// Allow the first node to start alone until it enables its reserved peer.
        #[arg(long)]
        standalone: bool,
        /// Sign a disposable network with the accelerated regtest cadence.
        #[arg(long, conflicts_with_all = ["hosted_genesis_config", "succession_seconds", "file_min_peer_acks_for_mining"])]
        regtest: bool,
        /// Require one durable peer copy before confirming FILE uploads on a two-node network.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=1))]
        file_min_peer_acks_for_mining: u64,
        /// Exact private chain identity, timestamp and native protocol parameters approved for hosted setup.
        #[arg(long, value_name = "HOSTED_CONFIG_JSON", conflicts_with_all = ["succession_seconds", "file_min_peer_acks_for_mining", "standalone", "min_stake", "delegate"])]
        hosted_genesis_config: Option<PathBuf>,
        /// Public ML-DSA-65 wallet registrations to fund in the fresh genesis.
        #[arg(long, value_name = "PUBLIC_JSON")]
        wallet: Vec<PathBuf>,
        /// Public ML-DSA-65 service identities enrolled without spendable RDC.
        #[arg(long, value_name = "PUBLIC_JSON")]
        delegate: Vec<PathBuf>,
        /// Genesis allocation per enrolled wallet, in base units.
        #[arg(long, default_value = "50000000")]
        wallet_funding: Amount,
        /// Genesis minimum producer stake, in base units. Defaults to 10,000 RDC.
        #[arg(long)]
        min_stake: Option<Amount>,
        /// Genesis allocations in node directory order. Repeat once per node. By default the first two each receive 10,000 RDC.
        #[arg(long, value_name = "BASE_UNITS")]
        node_funding: Vec<Amount>,
    },
    /// Replay the stopped node's history and verify the FILE archive.
    Inspect {
        /// Inspect this signed block after replay.
        #[arg(long)]
        height: Option<u64>,
    },
    /// Queue a transfer on the local producer.
    Transfer {
        /// Another account registered in the signed genesis.
        recipient: Address,
        /// Amount in the native currency's base units.
        amount: u128,
    },
    /// Stage a native FILE and queue its upload on the local producer.
    Upload {
        /// Local source file.
        path: PathBuf,
    },
    /// Reclaim locally stored bytes for confirmed retirements on a stopped node.
    PruneRetiredFiles,
    /// Copy the stopped node's canonical history and active FILEs into a new backup.
    Backup {
        /// New directory for the verified backup.
        output: PathBuf,
    },
    /// Verify an offline backup against a separately trusted genesis pin.
    VerifyBackup {
        /// Existing private network backup directory.
        backup: PathBuf,
        /// Expected 48-byte signed genesis digest in hexadecimal.
        #[arg(long)]
        genesis: String,
        /// Height of an independently retained ordinary block (not genesis).
        #[arg(long, requires = "confirmed_hash")]
        confirmed_height: Option<NonZeroU64>,
        /// Full 48-byte independently retained ordinary block hash in hex.
        #[arg(long, requires = "confirmed_height", value_parser = parse_confirmed_hash)]
        confirmed_hash: Option<Hash>,
    },
    /// Restore a verified backup with the original, separately retained credentials.
    Restore {
        /// Existing private network backup directory.
        backup: PathBuf,
        /// Original private identity directory.
        credentials: PathBuf,
        /// New directory for the verified restored node.
        output: PathBuf,
        /// Retain the standalone permission only if no peer has ever been enabled.
        #[arg(long)]
        standalone: bool,
    },
    /// Restore a fenced machine identity from a verified surviving peer backup.
    RestoreFromPeer {
        /// Verified backup taken from a surviving node.
        backup: PathBuf,
        /// Separately retained private credentials for the fenced node.
        credentials: PathBuf,
        /// Unused destination for the restored node directory.
        output: PathBuf,
        /// Trusted donor deployment directory containing its public node.json.
        #[arg(long)]
        donor_identity: PathBuf,
        /// Height of the independently retained ordinary block.
        #[arg(long)]
        confirmed_height: u64,
        /// Full 48-byte independently retained ordinary block hash in hex.
        #[arg(long)]
        confirmed_hash: String,
    },
}

impl OperatorCommand {
    /// Execute an operator command using the selected configuration when needed.
    pub fn execute(self, config: Option<&Path>) -> Result<()> {
        let result = match self {
            Self::SetupCapabilities => json!({"genesis_format": "ml-dsa-65"}),
            Self::Init {
                nodes,
                succession_seconds,
                standalone,
                regtest,
                file_min_peer_acks_for_mining,
                hosted_genesis_config,
                wallet,
                delegate,
                wallet_funding,
                min_stake,
                node_funding,
            } => {
                let nodes = nodes.iter().map(PathBuf::as_path).collect::<Vec<_>>();
                let mut wallets = Vec::new();
                for (public_file, funding) in wallet
                    .into_iter()
                    .map(|file| (file, wallet_funding))
                    .chain(delegate.into_iter().map(|file| (file, Amount::ZERO)))
                {
                    let bytes = read_regular_file_bounded(&public_file, 64 * 1024)?;
                    let public: WalletRegistration =
                        serde_json::from_slice(&bytes).map_err(|_| {
                            NodeError::invalid(
                                "wallet",
                                "expected an address and publicKey JSON record",
                            )
                        })?;
                    let key = hex::decode(public.public_key).map_err(|_| {
                        NodeError::invalid("wallet", "expected a hexadecimal ML-DSA-65 public key")
                    })?;
                    wallets.push((public.address, key, funding));
                }
                let (pin, accounts, chain) = if let Some(path) = hosted_genesis_config {
                    let bytes = read_regular_file_bounded(&path, 64 * 1024)?;
                    let hosted = serde_json::from_slice(&bytes).map_err(|_| {
                        NodeError::invalid(
                            "hosted_genesis_config",
                            "expected exact native hosted genesis JSON",
                        )
                    })?;
                    network::init_hosted_network(&nodes, &wallets, &node_funding, hosted)?
                } else if regtest {
                    network::init_regtest_network(
                        &nodes,
                        &wallets,
                        min_stake.unwrap_or(network::DEFAULT_MIN_STAKE),
                        &node_funding,
                        standalone,
                    )?
                } else {
                    let timeout = succession_seconds.checked_mul(1_000).ok_or_else(|| {
                        NodeError::invalid("succession_seconds", "timeout overflow")
                    })?;
                    network::init_wallet_network(
                        &nodes,
                        timeout,
                        &wallets,
                        min_stake.unwrap_or(network::DEFAULT_MIN_STAKE),
                        &node_funding,
                        standalone,
                        file_min_peer_acks_for_mining,
                    )?
                };
                json!({ "genesis": hex::encode(pin), "accounts": accounts, "chainId": chain,
                    "walletAccounts": wallets.iter().map(|(address, _, _)| address).collect::<Vec<_>>() })
            }
            Self::VerifyBackup {
                backup: source,
                genesis,
                confirmed_height,
                confirmed_hash,
            } => {
                let mut pin = [0; 48];
                hex::decode_to_slice(genesis, &mut pin).map_err(|_| {
                    NodeError::invalid(
                        "genesis",
                        "expected the 48-byte trusted genesis digest in hex",
                    )
                })?;
                let confirmed = match (confirmed_height, confirmed_hash) {
                    (Some(height), Some(hash)) => Some((height.get(), hash)),
                    (None, None) => None,
                    _ => {
                        return Err(NodeError::invalid(
                            "confirmation",
                            "provide both --confirmed-height and --confirmed-hash",
                        ));
                    }
                };
                backup::verify(&source, pin, confirmed)?
            }
            Self::Restore {
                backup: source,
                credentials,
                output,
                standalone,
            } => backup::restore(&source, &credentials, &output, standalone)?,
            Self::RestoreFromPeer {
                backup: source,
                credentials,
                output,
                donor_identity,
                confirmed_height,
                confirmed_hash,
            } => {
                let hash = parse_confirmed_hash(&confirmed_hash)
                    .map_err(|error| NodeError::invalid("confirmed_hash", error))?;
                backup::restore_from_peer(
                    &source,
                    &credentials,
                    &output,
                    &donor_identity,
                    (confirmed_height, hash),
                )?
            }
            Self::Inspect { height } => {
                let directory = DeploymentConfig::required(config)?.data_directory()?;
                network::inspect_stopped(&directory, height)?
            }
            Self::Transfer { recipient, amount } => {
                let directory = DeploymentConfig::required(config)?.data_directory()?;
                network::queue_local(
                    &directory,
                    &["transfer", recipient.as_str(), &amount.to_string()],
                )?
            }
            Self::Upload { path } => {
                let directory = DeploymentConfig::required(config)?.data_directory()?;
                network::queue_local(&directory, &["upload", node_path(&path)?])?
            }
            Self::PruneRetiredFiles => {
                let directory = DeploymentConfig::required(config)?.data_directory()?;
                let (_, history, archive) = NodeConfig::open(&directory)?;
                history.ensure_mutation_allowed()?;
                backup::reject_pending(&directory)?;
                let chain = history.chain();
                if chain.is_provisional() {
                    return Err(NodeError::invalid(
                        "prune_retired_files",
                        "wait for an ordinary canonical tip",
                    ));
                }
                let mut count = 0;
                for cid in chain.files.retired_cids() {
                    if archive
                        .prune_after_commit(&chain.files, cid)
                        .map_err(NodeError::Storage)?
                    {
                        count += 1;
                    }
                }
                json!({"pruned": count, "genesis": hex::encode(chain.pin), "height": chain.shell.index })
            }
            Self::Backup { output } => backup::create(
                &DeploymentConfig::required(config)?.data_directory()?,
                &output,
            )?,
        };
        print_json(&result)
    }
}

fn parse_confirmed_hash(value: &str) -> std::result::Result<Hash, &'static str> {
    let mut hash = [0; 48];
    hex::decode_to_slice(value, &mut hash)
        .map_err(|_| "expected the full 48-byte confirmed block hash in hex")?;
    Ok(hash)
}

fn node_path(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| NodeError::invalid("path", "expected a UTF-8 path"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::fs;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: OperatorCommand,
    }

    #[test]
    fn rpc_receipt_cache_settings_default_and_validate_independently() {
        let parse = |settings: &str| {
            toml::from_str::<WalletRpc>(&format!(
                "listen = '127.0.0.1:8545'\ntoken_file = 'rpc.token'\n{settings}"
            ))
        };
        let defaults = parse("").unwrap().receipt_cache_limits().unwrap();
        assert_eq!(defaults.blocks.get(), 10_000);
        assert_eq!(defaults.bytes.get(), 128 * 1024 * 1024);

        let blocks = parse("receipt_cache_blocks = 42")
            .unwrap()
            .receipt_cache_limits()
            .unwrap();
        assert_eq!(blocks.blocks.get(), 42);
        assert_eq!(blocks.bytes, defaults.bytes);

        let budget = parse("receipt_cache_mib = 2")
            .unwrap()
            .receipt_cache_limits()
            .unwrap();
        assert_eq!(budget.blocks, defaults.blocks);
        assert_eq!(budget.bytes.get(), 2 * 1024 * 1024);

        assert!(parse("receipt_cache_blocks = 0").is_err());
        assert!(parse("receipt_cache_mib = 0").is_err());
        let overflowing_mib = usize::MAX / (1024 * 1024) + 1;
        assert!(
            parse(&format!("receipt_cache_mib = {overflowing_mib}"))
                .unwrap()
                .receipt_cache_limits()
                .is_err()
        );
    }

    #[test]
    fn the_service_binds_the_prepared_genesis_and_peer_account() {
        let root = tempfile::tempdir().unwrap();
        let a = root.path().join("a");
        let b = root.path().join("b");
        let (pin, accounts) = network::init_network(&[&a, &b], 30_000).unwrap();
        let path = root.path().join("node.toml");
        let check = |pin: &Hash, peer: &Address| {
            fs::write(
                &path,
                format!(
                    "data_dir = 'a'\n[network]\ngenesis = '{}'\n[[network.peers]]\naccount = '{}'\nlisten = '127.0.0.1:5317'\nremote = '127.0.0.2:5317'\n",
                    hex::encode(pin),
                    peer
                ),
            )
            .unwrap();
            DeploymentConfig::discover(Some(&path))
                .unwrap()
                .unwrap()
                .check()
        };
        assert_eq!(check(&pin, &accounts[1]).unwrap()["configured"], true);
        assert!(check(&[0; 48], &accounts[1]).is_err());
        assert!(check(&pin, &accounts[0]).is_err());
    }

    #[test]
    fn an_initially_unfunded_node_restores_its_signing_identity() {
        let root = tempfile::tempdir().unwrap();
        let producer = root.path().join("producer");
        let peer = root.path().join("peer");
        let backup = root.path().join("backup");
        let restored = root.path().join("restored");
        let first_allocation = Amount::from_satoshis(1_000 * 100_000_000);
        let (pin, accounts, _) = network::init_wallet_network(
            &[&producer, &peer],
            30_000,
            &[],
            crate::ProtocolParams::default().min_stake_satoshis,
            &[first_allocation, Amount::ZERO],
            false,
            0,
        )
        .unwrap();
        let genesis = History::signed_genesis(&peer, pin).unwrap();
        assert_eq!(genesis.genesis.producer, accounts[0]);
        assert_eq!(
            genesis.state.balance_of(&accounts[0]).unwrap(),
            first_allocation
        );
        assert_eq!(
            genesis.state.balance_of(&accounts[1]).unwrap(),
            Amount::ZERO
        );

        backup::create(&peer, &backup).unwrap();
        backup::restore(&backup, &peer, &restored, false).unwrap();
        let machine = NodeConfig::load(&restored).unwrap();
        assert_eq!(machine.account, accounts[1]);
        assert_eq!(
            machine.signer(&restored, &genesis).unwrap().public_key(),
            genesis.genesis.key(&accounts[1]).unwrap()
        );
        for name in [network::PRODUCER_SEED, network::PEER_SEED] {
            assert_eq!(
                fs::read(restored.join(name)).unwrap(),
                fs::read(peer.join(name)).unwrap()
            );
        }
    }

    #[test]
    fn operator_defaults_fund_the_first_two_signing_accounts_for_one_hour_succession() {
        let root = tempfile::tempdir().unwrap();
        let dirs = ["first", "backup", "additional"].map(|name| root.path().join(name));
        Cli::try_parse_from(
            ["test", "init"]
                .into_iter()
                .chain(dirs.iter().map(|dir| node_path(dir).unwrap())),
        )
        .unwrap()
        .command
        .execute(None)
        .unwrap();

        let machines = dirs.each_ref().map(|dir| NodeConfig::load(dir).unwrap());
        let mut genesis = History::signed_genesis(&dirs[0], machines[0].genesis).unwrap();
        let funded = Amount::from_satoshis(1_000_000_000_000);
        assert_eq!(genesis.genesis.producer, machines[0].account);
        assert_eq!(genesis.genesis.params.succession_timeout_ms, 3_600_000);
        assert_eq!(genesis.genesis.params.min_stake_satoshis, funded);
        assert_eq!(genesis.genesis.params.file_min_peer_acks_for_mining, 0);
        for ((dir, machine), expected) in
            dirs.iter()
                .zip(machines.iter())
                .zip([funded, funded, Amount::ZERO])
        {
            assert_eq!(machine.genesis, genesis.pin);
            assert_eq!(
                genesis.state.balance_of(&machine.account).unwrap(),
                expected
            );
            assert!(machine.signer(dir, &genesis).is_ok());
        }

        let backup = &machines[1];
        let signer = backup.signer(&dirs[1], &genesis).unwrap();
        let archive = super::super::FileArchive::new(dirs[1].join("objects"));
        let first_succession = genesis.shell.timestamp_ms + 3_600_000;
        let propose = |timestamp| {
            genesis.propose_provisional(timestamp, backup.account.clone(), &archive, &signer)
        };
        assert!(propose(first_succession - 1).is_err());
        let block = propose(first_succession).unwrap();
        genesis.apply(&block).unwrap();
        assert_eq!(genesis.shell.validator_address, backup.account);
    }

    #[test]
    fn custom_node_funding_follows_genesis_order() {
        let root = tempfile::tempdir().unwrap();
        let a = root.path().join("a");
        let b = root.path().join("b");
        let c = root.path().join("c");
        let stake = Amount::from_satoshis(1_000_000_000);
        let first = Amount::from_satoshis(2_000_000_000);
        let dirs = [a.as_path(), b.as_path(), c.as_path()];
        let prepare = |funding: &[Amount]| {
            network::init_wallet_network(&dirs, 30_000, &[], stake, funding, false, 0)
        };

        assert!(prepare(&[first, Amount::ZERO]).is_err());
        assert!(prepare(&[Amount::ZERO, first, Amount::ZERO]).is_err());
        assert!(dirs.iter().all(|dir| !dir.exists()));

        let allocations = [first, Amount::ZERO, stake];
        let (pin, accounts, _) = prepare(&allocations).unwrap();
        let genesis = History::signed_genesis(&a, pin).unwrap();
        assert_eq!(genesis.genesis.producer, accounts[0]);
        for (account, allocation) in accounts.iter().zip(allocations) {
            assert_eq!(genesis.state.balance_of(account).unwrap(), allocation);
        }
    }

    #[test]
    fn hosted_file_ack_policy_is_signed_and_requires_a_live_peer() {
        let root = tempfile::tempdir().unwrap();
        let a = root.path().join("a");
        let b = root.path().join("b");
        let c = root.path().join("c");
        let dirs = [a.as_path(), b.as_path()];
        let stake = network::DEFAULT_MIN_STAKE;
        let parse = |extra: &[&str]| {
            Cli::try_parse_from(
                [
                    "test",
                    "init",
                    node_path(&a).unwrap(),
                    node_path(&b).unwrap(),
                    "--file-min-peer-acks-for-mining",
                ]
                .into_iter()
                .chain(extra.iter().copied()),
            )
        };
        assert!(parse(&["2"]).is_err());
        assert!(
            parse(&["1", "--standalone"])
                .unwrap()
                .command
                .execute(None)
                .is_err()
        );
        assert!(
            network::init_wallet_network(&[&a, &b, &c], 30_000, &[], stake, &[], false, 1).is_err()
        );
        assert!(root.path().read_dir().unwrap().next().is_none());

        parse(&["1"]).unwrap().command.execute(None).unwrap();
        let pin = NodeConfig::load(&a).unwrap().genesis;
        for dir in dirs {
            let genesis = History::signed_genesis(dir, pin).unwrap();
            let config = NodeConfig::load(dir).unwrap();
            config.check_genesis(&genesis).unwrap();
            assert_eq!(genesis.genesis.params.file_min_peer_acks_for_mining, 1);
            assert!(config.check_standalone(dir, &genesis).is_err());
            assert!(network::reject_manual_file_ack_append(&genesis).is_err());
            assert!(!dir.join(network::STANDALONE_PERMISSION).exists());
            let mut modified = genesis.genesis.clone();
            modified.params.file_min_peer_acks_for_mining = 0;
            assert_ne!(modified.id().unwrap(), pin);
            assert!(modified.verify(&pin).is_err());
        }
    }
}
