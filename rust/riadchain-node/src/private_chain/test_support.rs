use super::*;

pub(super) fn key(byte: u8) -> SigningKey {
    SigningKey::from_seed(Suite::MlDsa65, &[byte; 32]).unwrap()
}

pub(super) fn signed_genesis(
    chain_id: &str,
    params: ProtocolParams,
    allocations: &[(&SigningKey, Amount, bool)],
    producer: &SigningKey,
    timestamp: u64,
) -> Genesis {
    let mut genesis = Genesis {
        suite: Suite::MlDsa65,
        chain_id: ChainId::parse(chain_id).unwrap(),
        timestamp,
        params,
        participants: allocations
            .iter()
            .map(|(signer, amount, initial_producer)| {
                (
                    wallet_address(signer.public_key()).unwrap(),
                    Participant {
                        key: signer.public_key().to_vec(),
                        allocation: *amount,
                        initial_producer: *initial_producer,
                    },
                )
            })
            .collect(),
        producer: wallet_address(producer.public_key()).unwrap(),
        machine: None,
        signature: Vec::new(),
    };
    genesis.signature = producer.sign(&genesis.id().unwrap()).unwrap();
    genesis
}

pub(super) fn sign(chain: &Chain, tx: Transaction, signer: &SigningKey) -> SignedTx {
    SignedTx {
        tx: engine_tx(tx).unwrap(),
        retire: None,
        witnesses: BTreeMap::new(),
    }
    .sign_owner(chain, &wallet_address(signer.public_key()).unwrap(), signer)
    .unwrap()
}

pub(super) fn produce(
    chain: &mut Chain,
    signer: &SigningKey,
    txs: Vec<SignedTx>,
    archive: &FileArchive,
) -> (SignedBlock, Vec<ExecutionReceipt>) {
    let block = chain
        .propose(
            chain.shell.timestamp_ms + chain.genesis.params.network_mode.block_interval_ms(),
            chain.shell.validator_address.clone(),
            txs,
            archive,
            signer,
        )
        .unwrap();
    let receipts = chain.apply(&block).unwrap();
    (block, receipts)
}
