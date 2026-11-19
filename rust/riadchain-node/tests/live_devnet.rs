use prost::Message;
use reqwest::{StatusCode, Url, blocking::Client, redirect::Policy};
use riadchain_node::pb;
use std::thread::sleep;
use std::time::{Duration, Instant};

const NETWORK_SERVICE: &str = "/riadchain.v1.NetworkService/";
const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;

#[test]
#[ignore = "requires the local two-node Podman devnet"]
fn native_nodes_produce_and_sync_the_same_signed_block() {
    let producer = endpoint("RIADCHAIN_VALIDATOR_RPC", "http://127.0.0.1:19545");
    let peer = endpoint("RIADCHAIN_BACKUP_RPC", "http://127.0.0.1:19546");
    assert_ne!(producer, peer, "the devnet needs two distinct RPC ports");
    let token = required("RIADCHAIN_NODE_AUTH_TOKEN");
    let genesis = required("RIADCHAIN_DEVNET_GENESIS_HASH");
    let producer_address = required("RIADCHAIN_DEVNET_VALIDATOR_ADDRESS");
    assert_eq!(
        hex::decode(&genesis)
            .expect("invalid devnet genesis digest")
            .len(),
        48
    );
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build the local devnet RPC client");

    let status = |endpoint: &Url| {
        rpc::<pb::NetworkStatus>(&client, endpoint, &token, "GetStatus", Vec::new())
            .ok()
            .filter(|status| status.ready)
            .inspect(|status| {
                assert_eq!(status.genesis_hash, genesis, "different signed genesis");
                assert_eq!(status.producer, producer_address, "unexpected producer");
                assert!(status.archive_verified);
                assert!(!status.provisional);
            })
    };
    let initial = wait_for("producer readiness", || status(&producer));
    let peer_initial = wait_for("peer readiness", || status(&peer));
    assert_eq!(initial.chain_id, peer_initial.chain_id);
    assert_eq!(
        client
            .post(method_url(&producer, "GetStatus"))
            .header("content-type", "application/proto")
            .body(Vec::new())
            .send()
            .expect("request devnet status without credentials")
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let advanced = wait_for("an ordinary new block", || {
        status(&producer).filter(|current| current.height > initial.height)
    });
    let request = pb::NetworkBlockRequest {
        genesis_hash: genesis.clone(),
        height: advanced.height,
        expected_block_hash: Some(advanced.tip_hash.clone()),
        offset: 0,
        limit: 1,
    }
    .encode_to_vec();
    let original =
        rpc::<pb::NetworkBlockDetail>(&client, &producer, &token, "GetBlock", request.clone())
            .expect("read the producer's pinned signed block");
    let block = original.block.as_ref().expect("signed block summary");
    assert_eq!(original.genesis_hash, genesis);
    assert_eq!(block.height, advanced.height);
    assert_eq!(block.block_hash, advanced.tip_hash);
    assert_eq!(block.state_root, advanced.state_root);
    assert_eq!(block.producer, producer_address);
    assert!(!block.provisional);
    assert_eq!(original.signature.len(), ML_DSA_65_SIGNATURE_BYTES);

    wait_for("peer synchronization to the signed height", || {
        status(&peer).filter(|current| current.height >= block.height)
    });
    // An advanced peer can serve the exact same canonical block behind its tip.
    let replicated = rpc::<pb::NetworkBlockDetail>(&client, &peer, &token, "GetBlock", request)
        .expect("read the same signed block from the peer");
    assert_eq!(replicated.genesis_hash, original.genesis_hash);
    assert_eq!(replicated.block, original.block);
    assert_eq!(replicated.signature, original.signature);
}

fn required(name: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("the devnet runner must set {name}"))
}

fn endpoint(name: &str, default: &str) -> Url {
    let endpoint = Url::parse(&std::env::var(name).unwrap_or_else(|_| default.into()))
        .expect("invalid devnet endpoint URL");
    assert_eq!(endpoint.scheme(), "http");
    assert_eq!(endpoint.host_str(), Some("127.0.0.1"));
    assert!(endpoint.port().is_some());
    endpoint
}

fn method_url(endpoint: &Url, method: &str) -> Url {
    endpoint
        .join(&format!("{NETWORK_SERVICE}{method}"))
        .expect("valid network RPC method URL")
}

fn rpc<T: Message + Default>(
    client: &Client,
    endpoint: &Url,
    token: &str,
    method: &str,
    body: Vec<u8>,
) -> Result<T, Box<dyn std::error::Error>> {
    let bytes = client
        .post(method_url(endpoint, method))
        .header("content-type", "application/proto")
        .header("connect-protocol-version", "1")
        .bearer_auth(token)
        .body(body)
        .send()?
        .error_for_status()?
        .bytes()?;
    Ok(T::decode(bytes)?)
}

fn wait_for<T>(condition: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let timeout = Duration::from_secs(30);
    let started = Instant::now();
    while started.elapsed() < timeout {
        if let Some(value) = probe() {
            return value;
        }
        sleep(Duration::from_millis(250));
    }
    panic!("{condition} was not observed within {timeout:?}");
}
