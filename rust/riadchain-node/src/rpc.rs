use crate::audit::{audit_entries_for_block, audit_history_query_typed, identity_labels};
use crate::canonical::calculate_transaction_id;
use crate::consensus::{calculate_required_fee, validate_file_payload};
use crate::error::{NodeError, Result};
use crate::executor::{ExecutionReceipt, SignatureVerifier, derive_contract_deployment_address};
use crate::node::{RiadNode, TransactionStatus};
use crate::pb;
use crate::protocol::ProtocolParams;
use crate::protocol_version::{SUPPORTED_PROTOCOL_VERSIONS, supports_protocol_version};
use crate::rpc_types::{RpcError, RpcRequest, RpcResponse, RpcResult};
use crate::state::{ContractStorage, ContractValue, UtxoKey};
use crate::transaction::{
    ContractPayload, FilePayload, Transaction, TransactionPayload, TransactionType, TxInput,
    TxOutput,
};
use crate::types::{Address, Amount, BlockHash, TransactionId};
use crate::wire::{
    block_from_proto, block_receipt_to_proto, contract_value_for_rpc, decode_contract_rpc_json,
    encode_contract_rpc_json, file_record_to_info, receipt_to_proto, transaction_from_proto,
};
use prost::Message;
use serde_json::Value;
#[cfg(test)]
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const MAX_PENDING_BY_IDS_REQUEST: usize = 256;
pub(crate) const MAX_PENDING_RESPONSE_COUNT: usize = 256;
pub(crate) const MAX_PENDING_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONTRACT_STORAGE_PAGE_BYTES: usize = 8 * 1024 * 1024;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn bounded_pending_transactions<'a>(
    transactions: impl IntoIterator<Item = &'a Transaction>,
) -> Vec<pb::Transaction> {
    let mut bounded = Vec::new();
    let mut encoded_bytes = 0usize;
    for transaction in transactions.into_iter().take(MAX_PENDING_RESPONSE_COUNT) {
        let message = pb::Transaction::from(transaction);
        let message_bytes = message.encoded_len();
        let transaction_bytes =
            1 + prost::encoding::encoded_len_varint(message_bytes as u64) + message_bytes;
        if encoded_bytes.saturating_add(transaction_bytes) > MAX_PENDING_RESPONSE_BYTES {
            break;
        }
        encoded_bytes = encoded_bytes.saturating_add(transaction_bytes);
        bounded.push(message);
    }
    bounded
}

/// Dispatch one native typed request against an in-memory node.
pub fn dispatch_node_request<V: SignatureVerifier>(
    node: &mut RiadNode<V>,
    request: &RpcRequest,
) -> RpcResult {
    Ok(match request {
        RpcRequest::ChainServiceSubmitBlock(request) => {
            let block = block_from_proto(
                request
                    .block
                    .as_ref()
                    .ok_or_else(|| RpcError::bad_request("block is required"))?,
            )
            .map_err(RpcError::bad_request)?;
            node.accept_block(block.clone()).map_err(RpcError::from)?;
            RpcResponse::ChainServiceSubmitBlock(pb::SubmitBlockResponse {
                accepted: true,
                index: block.index as i64,
                hash: block.hash.to_string(),
            })
        }
        RpcRequest::TxServiceSend(request) => {
            let tx = transaction_from_proto(
                request
                    .tx
                    .as_ref()
                    .ok_or_else(|| RpcError::bad_request("tx is required"))?,
            )
            .map_err(RpcError::bad_request)?;
            let response_tx = pb::Transaction::from(&tx);
            node.submit_transaction(tx).map_err(RpcError::from)?;
            RpcResponse::TxServiceSend(pb::SendTxResponse {
                message: "Transaction accepted".into(),
                tx: Some(response_tx),
            })
        }
        _ => return dispatch_node_query(node, request),
    })
}

/// Shared query dispatch cannot mutate a durable node outside its commit pipeline.
pub(crate) fn dispatch_node_query<V: SignatureVerifier>(
    node: &RiadNode<V>,
    request: &RpcRequest,
) -> RpcResult {
    Ok(match request {
        RpcRequest::HealthCheck(_) | RpcRequest::HealthWatch(_) => {
            let response = pb::HealthCheckResponse {
                status: pb::health_check_response::ServingStatus::Serving as i32,
            };
            if matches!(request, RpcRequest::HealthWatch(_)) {
                RpcResponse::HealthWatch(response)
            } else {
                RpcResponse::HealthCheck(response)
            }
        }
        RpcRequest::NodeServiceGetVersion(_) => {
            RpcResponse::NodeServiceGetVersion(pb::GetVersionResponse {
                daemon_name: "riadchaind".into(),
                daemon_version: env!("CARGO_PKG_VERSION").into(),
                package_name: env!("CARGO_PKG_NAME").into(),
            })
        }
        RpcRequest::NodeServiceGetStatus(_) => {
            RpcResponse::NodeServiceGetStatus(node_status_proto(node)?)
        }
        RpcRequest::NodeServiceGetLocalStatus(_) => {
            RpcResponse::NodeServiceGetLocalStatus(node_local_status_proto(node)?)
        }
        RpcRequest::AccountServiceGetProductionSigner(request) => {
            let owner = Address::parse(&request.owner_address).map_err(RpcError::bad_request)?;
            if owner.kind() != crate::types::AddressKind::Account {
                return Err(RpcError::bad_request(
                    "production owner must be an account address",
                ));
            }
            RpcResponse::AccountServiceGetProductionSigner(pb::GetProductionSignerResponse {
                owner_address: owner.to_string(),
                signer_address: node
                    .state()
                    .production_signer(&owner)
                    .map_err(RpcError::internal)?
                    .map(|address| address.to_string()),
            })
        }
        RpcRequest::NodeServiceGetSyncHealth(_) => {
            RpcResponse::NodeServiceGetSyncHealth(node_sync_health_proto(node))
        }
        RpcRequest::NodeServiceGetLocalSyncState(_) => {
            RpcResponse::NodeServiceGetLocalSyncState(pb::GetLocalSyncStateResponse {
                local_height: node.tip().index as i64,
                local_hash: Some(node.tip().hash.to_string()),
                archival: Some(pb::LocalSyncStateArchival::default()),
            })
        }
        RpcRequest::NodeServiceGetOperatorHealth(_) => {
            let health = node.local_tip_health();
            let tip = node.tip();
            RpcResponse::NodeServiceGetOperatorHealth(pb::OperatorHealthResponse {
                observed_at_unix_ms: now_ms(),
                status: Some(node_status_proto(node)?),
                sync: Some(node_sync_health_proto(node)),
                ready: health.ready,
                local_tip_fresh: health.tip_fresh,
                clock_sane: health.clock_sane,
                fork_alarm: node.fork_alarm().is_some(),
                equivocation_evidence_count: node.equivocation_evidence().len() as u64,
                canonical_storage: Some(pb::OperatorCanonicalStorageHealth {
                    healthy: false,
                    stored_blocks: tip.index.saturating_add(1),
                    canonical_log_bytes: 0,
                    tip_height: tip.index,
                    tip_hash: tip.hash.to_string(),
                    state_hash: tip.state_hash.to_string(),
                }),
                derived_storage: Some(pb::OperatorDerivedStorageHealth {
                    receipt_cache_healthy: true,
                    derived_block_receipts: tip.index,
                    checkpoint_healthy: true,
                    ..Default::default()
                }),
                file_archive: Some(pb::OperatorFileArchiveHealth {
                    committed_files: node.state().files().len().map_err(RpcError::internal)? as u64,
                    missing_files: node.state().files().len().map_err(RpcError::internal)? as u64,
                    degraded: !node
                        .state()
                        .files()
                        .is_empty()
                        .map_err(RpcError::internal)?,
                    ..Default::default()
                }),
                persistent: false,
            })
        }
        RpcRequest::AuditServiceListHistory(request) => {
            let query = audit_history_query_typed(
                &request.cursor,
                request.limit,
                request.identity_registry_address.as_deref(),
            )
            .map_err(RpcError::bad_request)?;
            if let Some(cursor) = &query.cursor {
                let block = node
                    .block_by_height(cursor.height)
                    .ok_or_else(|| RpcError::bad_request("audit cursor height is unavailable"))?;
                if block.hash != cursor.block_hash {
                    return Err(RpcError::bad_request("audit cursor is not canonical"));
                }
            }
            let labels = identity_labels(node.state(), query.identity_registry.as_ref())
                .map_err(RpcError::internal)?;
            let oldest = node.oldest_retained_height();
            let mut entries = Vec::new();
            let mut height = query
                .cursor
                .as_ref()
                .map_or_else(|| node.tip().index, |cursor| cursor.height);
            while let Some(block) = node.block_by_height(height) {
                let mut block_entries =
                    audit_entries_for_block(block, node.block_receipts(height), &labels)
                        .map_err(RpcError::internal)?;
                if let Some(cursor) = query
                    .cursor
                    .as_ref()
                    .filter(|cursor| cursor.height == height)
                {
                    if !block_entries
                        .iter()
                        .any(|entry| entry.item_index == cursor.item_index)
                    {
                        return Err(RpcError::bad_request("audit cursor item is unavailable"));
                    }
                    block_entries.retain(|entry| entry.item_index < cursor.item_index);
                }
                entries.extend(block_entries);
                if entries.len() > query.limit || height == oldest || height == 0 {
                    break;
                }
                height -= 1;
            }
            let has_more = entries.len() > query.limit;
            entries.truncate(query.limit);
            let next_cursor = has_more
                .then(|| entries.last().map(|entry| entry.cursor.clone()))
                .flatten();
            RpcResponse::AuditServiceListHistory(pb::ListAuditHistoryResponse {
                entries: entries.iter().map(audit_entry_proto).collect(),
                next_cursor,
                has_more,
                canonical_complete: oldest == 0,
            })
        }
        RpcRequest::ChainServiceGetTip(_) => RpcResponse::ChainServiceGetTip(pb::GetTipResponse {
            latest_block: Some(peer_block_summary_proto(&node.tip().header())),
        }),
        RpcRequest::ChainServiceGetBlocksAfter(request) => {
            let limit = positive_limit(request.limit, 128, usize::MAX);
            let start_height = if request.height < 0 {
                0
            } else {
                request.height as u64 + 1
            };
            let blocks = (start_height..=node.tip().index)
                .filter_map(|height| node.block_by_height(height))
                .take(limit)
                .map(pb::Block::from)
                .collect();
            RpcResponse::ChainServiceGetBlocksAfter(pb::GetBlocksAfterResponse { blocks })
        }
        RpcRequest::ChainServiceGetBlockByHeight(request) => {
            let height = nonnegative_height(request.height)?;
            let block = node
                .block_by_height(height)
                .ok_or_else(|| RpcError::not_found("block not found"))?;
            RpcResponse::ChainServiceGetBlockByHeight(pb::Block::from(block))
        }
        RpcRequest::ChainServiceGetBlockByHash(request) => {
            let hash = BlockHash::parse(&request.hash).map_err(RpcError::bad_request)?;
            let block = node
                .block_by_hash(&hash)
                .ok_or_else(|| RpcError::not_found("block not found"))?;
            RpcResponse::ChainServiceGetBlockByHash(pb::Block::from(block))
        }
        RpcRequest::ChainServiceGetBlockHeaders(request) => {
            RpcResponse::ChainServiceGetBlockHeaders(pb::GetBlockHeadersResponse {
                headers: node
                    .block_headers(
                        positive_limit(request.limit, 50, usize::MAX),
                        request.offset.max(0) as usize,
                        request.order != "asc",
                    )
                    .iter()
                    .map(pb::BlockHeader::from)
                    .collect(),
            })
        }
        RpcRequest::ChainServiceGetBalance(request) => {
            let address = Address::parse(&request.address).map_err(RpcError::bad_request)?;
            let balance = node.balance(&address).map_err(RpcError::internal)?;
            RpcResponse::ChainServiceGetBalance(pb::GetBalanceResponse {
                address: address.to_string(),
                balance: balance.to_string(),
                reward_balance: node
                    .validator_reward_balance(&address)
                    .map_err(RpcError::internal)?
                    .to_string(),
            })
        }
        RpcRequest::ChainServiceGetTransactionsByAddress(request) => {
            RpcResponse::ChainServiceGetTransactionsByAddress(address_transactions_proto(
                node, request,
            )?)
        }
        RpcRequest::ChainServiceGetUtxos(request) => {
            let address = Address::parse(&request.address).map_err(RpcError::bad_request)?;
            let page_size = positive_limit(request.page_size, 100, 1_000);
            let cursor = if let Some(token) = request.page_token.strip_prefix("k:") {
                let (tx_id, output_index) = token
                    .rsplit_once(':')
                    .ok_or_else(|| RpcError::bad_request("pageToken is invalid"))?;
                Some(UtxoKey {
                    tx_id: TransactionId::parse(tx_id)
                        .map_err(|_| RpcError::bad_request("pageToken is invalid"))?,
                    output_index: output_index
                        .parse()
                        .map_err(|_| RpcError::bad_request("pageToken is invalid"))?,
                })
            } else if request.page_token.is_empty() {
                None
            } else {
                return Err(RpcError::bad_request("pageToken is invalid"));
            };
            let (utxos, has_more) = node
                .utxos_page_after(&address, cursor.as_ref(), page_size)
                .map_err(RpcError::internal)?;
            let next_page_token = if has_more {
                utxos.last().map_or_else(String::new, |utxo| {
                    format!("k:{}:{}", utxo.key.tx_id, utxo.key.output_index)
                })
            } else {
                String::new()
            };
            RpcResponse::ChainServiceGetUtxos(pb::GetUtxosResponse {
                utxos: utxos
                    .iter()
                    .map(|utxo| pb::Utxo {
                        tx_id: utxo.key.tx_id.to_string(),
                        output_index: utxo.key.output_index,
                        amount: utxo.amount.to_string(),
                        address: utxo.address.to_string(),
                        created_at_height: utxo.created_at_height,
                    })
                    .collect(),
                next_page_token,
            })
        }
        RpcRequest::TxServiceGetPending(_) => {
            RpcResponse::TxServiceGetPending(pb::TransactionList {
                transactions: bounded_pending_transactions(node.pending_transaction_refs()),
            })
        }
        RpcRequest::TxServiceGetPendingByIds(request) => {
            if request.tx_ids.len() > MAX_PENDING_BY_IDS_REQUEST {
                return Err(RpcError::bad_request(format!(
                    "txIds must contain at most {MAX_PENDING_BY_IDS_REQUEST} ids"
                )));
            }
            let ids = request
                .tx_ids
                .iter()
                .map(TransactionId::parse)
                .collect::<Result<Vec<_>>>()
                .map_err(RpcError::bad_request)?;
            let pending = node.pending_transaction_refs_by_ids(&ids);
            RpcResponse::TxServiceGetPendingByIds(pb::TransactionList {
                transactions: bounded_pending_transactions(pending),
            })
        }
        RpcRequest::TxServiceGetPendingIds(_) => {
            RpcResponse::TxServiceGetPendingIds(pb::TxIdsResponse {
                tx_ids: node.pending_ids().iter().map(ToString::to_string).collect(),
            })
        }
        RpcRequest::TxServiceGetById(request) => {
            let tx_id = TransactionId::parse(&request.tx_id).map_err(RpcError::bad_request)?;
            let context = node
                .transaction(&tx_id)
                .ok_or_else(|| RpcError::not_found("transaction not found"))?;
            RpcResponse::TxServiceGetById(pb::TransactionContext {
                transaction: Some(pb::Transaction::from(&context.transaction)),
                block_index: context.block_index.map(|height| height as i64),
                block_hash: context.block_hash.map(|hash| hash.to_string()),
                status: transaction_status(context.status).into(),
            })
        }
        RpcRequest::TxServiceGetReceipt(request) => {
            let tx_id = TransactionId::parse(&request.tx_id).map_err(RpcError::bad_request)?;
            let receipt = node
                .receipt(&tx_id)
                .ok_or_else(|| RpcError::not_found("receipt not found"))?;
            let context = node.transaction(&tx_id);
            RpcResponse::TxServiceGetReceipt(receipt_to_proto(
                receipt,
                context
                    .as_ref()
                    .and_then(|entry| entry.block_index)
                    .unwrap_or(0),
                context.as_ref().and_then(|entry| entry.block_hash.as_ref()),
            ))
        }
        RpcRequest::TxServiceSimulate(request) => {
            let tx = transaction_from_proto(
                request
                    .tx
                    .as_ref()
                    .ok_or_else(|| RpcError::bad_request("tx is required"))?,
            )
            .map_err(RpcError::bad_request)?;
            let response = match node.simulate_transaction(tx.clone()) {
                Ok(receipt) => match simulation_fee_proto(node, &tx, &receipt) {
                    Ok(fee) => pb::SimulateResponse {
                        fee: Some(fee),
                        events: if request.include_events {
                            receipt
                                .events
                                .iter()
                                .map(|event| pb::SimulationEvent {
                                    contract_address: event.contract_address.to_string(),
                                    tx_id: event.tx_id.to_string(),
                                    event_name: event.event_name.clone(),
                                    data_json: contract_json_bytes(&event.data),
                                    block_index: event.block_index as i64,
                                    timestamp: event.timestamp_ms as i64,
                                    tx_index: 0,
                                    event_index: event.event_index as i32,
                                })
                                .collect()
                        } else {
                            Vec::new()
                        },
                        execution_status: execution_status(receipt.success).into(),
                        execution_error: receipt.error,
                    },
                    Err(error) => simulation_failure_proto(error)?,
                },
                Err(error) => simulation_failure_proto(error)?,
            };
            RpcResponse::TxServiceSimulate(response)
        }
        RpcRequest::ChainServiceGetBlockReceipts(request) => {
            let height = nonnegative_height(request.height)?;
            let receipt = node
                .block_receipts(height)
                .ok_or_else(|| RpcError::not_found("block receipts not found"))?;
            RpcResponse::ChainServiceGetBlockReceipts(block_receipt_to_proto(receipt))
        }
        RpcRequest::NodeServiceGetProtocolParams(_) => RpcResponse::NodeServiceGetProtocolParams(
            protocol_params_proto(node.state().protocol_params()),
        ),
        RpcRequest::NodeServiceGetProtocolInfo(_) => {
            RpcResponse::NodeServiceGetProtocolInfo(protocol_info_proto(node))
        }
        RpcRequest::ContractServiceGetState(request) => {
            if request.read_session_id.is_some() {
                return Err(RpcError::unavailable(
                    "read session requires the native session dispatcher",
                ));
            }
            RpcResponse::ContractServiceGetState(contract_state_at(
                node.state().contracts(),
                node.state().contract_storage(),
                node.state()
                    .execution_native_balances()
                    .map_err(RpcError::internal)?,
                request,
                None,
            )?)
        }
        RpcRequest::ContractServiceGetEvents(request) => {
            let contract_address = optional_address(&request.contract_address)?;
            let tx_id = (!request.tx_id.is_empty())
                .then(|| TransactionId::parse(&request.tx_id))
                .transpose()
                .map_err(RpcError::bad_request)?;
            let from_block = request.from_block.map(nonnegative_height).transpose()?;
            let to_block = request.to_block.map(nonnegative_height).transpose()?;
            let limit = positive_limit(request.limit, 100, usize::MAX);
            let offset = request.offset.max(0) as usize;
            let event_name =
                (!request.event_name.is_empty()).then_some(request.event_name.as_str());
            let mut events =
                node.contract_events(contract_address.as_ref(), event_name, tx_id.as_ref());
            events.retain(|event| {
                from_block.is_none_or(|height| event.block_index >= height)
                    && to_block.is_none_or(|height| event.block_index <= height)
            });
            if request.order.eq_ignore_ascii_case("desc") {
                events.reverse();
            }
            let total = events.len();
            RpcResponse::ContractServiceGetEvents(pb::GetContractEventsResponse {
                events: events
                    .into_iter()
                    .skip(offset)
                    .take(limit)
                    .map(|event| {
                        let context = node.transaction(&event.tx_id);
                        let tx_index = context
                            .as_ref()
                            .and_then(|context| {
                                context
                                    .block_index
                                    .and_then(|height| node.block_by_height(height))
                            })
                            .and_then(|block| {
                                block
                                    .transactions
                                    .iter()
                                    .position(|tx| tx.id == event.tx_id)
                            })
                            .unwrap_or(0);
                        pb::ContractIndexedEvent {
                            contract_address: event.contract_address.to_string(),
                            tx_id: event.tx_id.to_string(),
                            event_name: event.event_name,
                            data_json: contract_json_bytes(&event.data),
                            block_index: event.block_index as i64,
                            block_hash: context
                                .and_then(|context| context.block_hash)
                                .map(|hash| hash.to_string()),
                            timestamp: event.timestamp_ms as i64,
                            tx_index: tx_index as i32,
                            event_index: event.event_index as i32,
                        }
                    })
                    .collect(),
                limit: limit as i32,
                offset: offset as i32,
                total: total as i32,
                has_more: offset.saturating_add(limit) < total,
            })
        }
        RpcRequest::ContractServicePreviewDeploy(request) => {
            if request.code.is_empty() || request.code.len() > 64 * 1024 {
                return Err(RpcError::bad_request("invalid contract code size"));
            }
            let deployer =
                Address::parse(&request.deployer_address).map_err(RpcError::bad_request)?;
            node.validate_contract(&request.code)
                .map_err(RpcError::from)?;
            let contract_address =
                derive_contract_deployment_address(&deployer, &request.code, &request.salt, false)
                    .map_err(RpcError::bad_request)?;
            RpcResponse::ContractServicePreviewDeploy(pb::PreviewDeployResponse {
                contract_address: contract_address.to_string(),
                deployer_address: deployer.to_string(),
                salt: request.salt.clone(),
                code: request.code.clone(),
            })
        }
        RpcRequest::ContractServiceCallView(request) => {
            if request.read_session_id.is_some() {
                return Err(RpcError::unavailable(
                    "read session requires the native session dispatcher",
                ));
            }
            let address =
                Address::parse(&request.contract_address).map_err(RpcError::bad_request)?;
            let data = if request.args_json.is_empty() {
                ContractValue::Record(Default::default())
            } else {
                decode_contract_rpc_json(&request.args_json).map_err(RpcError::bad_request)?
            };
            let result = node
                .call_contract_view_value(&address, &request.method, data, None)
                .map_err(RpcError::from)?;
            RpcResponse::ContractServiceCallView(pb::CallViewResponse {
                read_anchor: None,
                return_value_json: result
                    .return_value
                    .as_ref()
                    .map(encode_contract_rpc_json)
                    .transpose()
                    .map_err(RpcError::internal)?
                    .unwrap_or_else(|| b"null".to_vec()),
                events: result
                    .events
                    .iter()
                    .map(|event| pb::ContractViewEvent {
                        contract_address: event.contract_address.to_string(),
                        tx_id: event.tx_id.to_string(),
                        name: event.event_name.clone(),
                        data_json: contract_json_bytes(&event.data),
                        timestamp: event.timestamp_ms as i64,
                    })
                    .collect(),
            })
        }
        RpcRequest::TokenServiceGetBalance(request) => {
            let token_id = token_id(&request.token_id)?;
            let owner = Address::parse(&request.owner).map_err(RpcError::bad_request)?;
            let balance = node
                .state()
                .tokens()
                .balances()
                .get(&(token_id, owner.clone()))
                .map_err(RpcError::internal)?
                .unwrap_or(0);
            RpcResponse::TokenServiceGetBalance(pb::GetTokenBalanceResponse {
                token_id: token_id.to_string(),
                owner: owner.to_string(),
                balance: balance.to_string(),
            })
        }
        RpcRequest::TokenServiceGetSupply(request) => {
            let token_id = token_id(&request.token_id)?;
            let record = node
                .state()
                .tokens()
                .records()
                .get(&token_id)
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("token not found"))?;
            RpcResponse::TokenServiceGetSupply(pb::GetTokenSupplyResponse {
                token_id: token_id.to_string(),
                supply: record.supply.to_string(),
            })
        }
        RpcRequest::TokenServiceGetMetadata(request) => {
            let token_id = token_id(&request.token_id)?;
            let record = node
                .state()
                .tokens()
                .records()
                .get(&token_id)
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("token not found"))?;
            RpcResponse::TokenServiceGetMetadata(pb::GetTokenMetadataResponse {
                token_id: token_id.to_string(),
                name: record.name.clone(),
                symbol: record.symbol.clone(),
                r#type: record.token_type.to_string(),
                creator: record.creator.to_string(),
                supply: record.supply.to_string(),
                max_supply: record.max_supply.to_string(),
                uri: record.uri.clone(),
            })
        }
        RpcRequest::FileServicePrepareFileIntent(request) => {
            let result = match build_file_intent(node, request) {
                Ok(tx) => pb::prepare_file_intent_response::Result::Tx(pb::Transaction::from(&tx)),
                Err(NodeError::Consensus(message)) if message == "Insufficient funds" => {
                    pb::prepare_file_intent_response::Result::Error(message)
                }
                Err(error) => return Err(RpcError::bad_request(error)),
            };
            RpcResponse::FileServicePrepareFileIntent(pb::PrepareFileIntentResponse {
                result: Some(result),
            })
        }
        RpcRequest::FileServiceGetProvenance(request) => {
            if request.cid.is_empty() {
                return Err(RpcError::bad_request("cid is required"));
            }
            RpcResponse::FileServiceGetProvenance(file_references_proto(
                node,
                Some(&request.cid),
                None,
                request.limit,
                request.offset,
            )?)
        }
        RpcRequest::FileServiceListByAddress(request) => {
            let address = Address::parse(&request.address).map_err(RpcError::bad_request)?;
            RpcResponse::FileServiceListByAddress(file_references_proto(
                node,
                None,
                Some(&address),
                request.limit,
                request.offset,
            )?)
        }
        RpcRequest::FileServiceGetByCid(request) => {
            let file = node
                .file_by_cid(&request.cid)
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("file not found"))?;
            let count = file_references_proto(node, Some(&request.cid), None, 1, 0)?.total;
            let first = file_references_proto(node, Some(&request.cid), None, 1, count - 1)?;
            let first = first.references.first().ok_or_else(|| {
                RpcError::internal("FILE record is missing its first canonical reference")
            })?;
            let block = node.block_by_height(file.block_index).ok_or_else(|| {
                RpcError::internal("FILE record references missing canonical block")
            })?;
            RpcResponse::FileServiceGetByCid(pb::GetByCidResponse {
                file: Some(file_record_to_info(
                    &file,
                    Some(first),
                    count,
                    false,
                    &block.validator_address,
                )),
            })
        }
        RpcRequest::FileServiceHasContent(request) => {
            RpcResponse::FileServiceHasContent(pb::HasContentResponse {
                cid: request.cid.clone(),
                present: false,
            })
        }
        RpcRequest::FileServiceStat(_) => {
            return Err(RpcError::not_found("file content not found"));
        }
        RpcRequest::FileServiceReadContentChunk(request) => {
            if request.length == 0 || request.length > 65536 {
                return Err(RpcError::bad_request("FILE chunk length must be 1..65536"));
            }
            let record = node
                .state()
                .files()
                .get(&request.cid)
                .map_err(RpcError::internal)?
                .ok_or_else(|| RpcError::not_found("confirmed FILE record not found"))?;
            if request.offset > record.size {
                return Err(RpcError::bad_request("FILE chunk offset exceeds file size"));
            }
            // The shared in-memory adapter has no native archive bytes.
            return Err(RpcError::not_found("file content not found"));
        }
        _ => return Err(RpcError::not_found("unknown service path")),
    })
}

fn nonnegative_height(height: i64) -> std::result::Result<u64, RpcError> {
    u64::try_from(height).map_err(|_| RpcError::bad_request("height must be non-negative"))
}
fn positive_limit(value: i32, default: usize, maximum: usize) -> usize {
    if value > 0 {
        (value as usize).min(maximum)
    } else {
        default.min(maximum)
    }
}
fn optional_address(value: &str) -> std::result::Result<Option<Address>, RpcError> {
    (!value.is_empty())
        .then(|| Address::parse(value))
        .transpose()
        .map_err(RpcError::bad_request)
}
fn token_id(value: &str) -> std::result::Result<u128, RpcError> {
    value
        .parse()
        .map_err(|_| RpcError::bad_request("tokenId must be an unsigned decimal integer"))
}
fn transaction_status(status: TransactionStatus) -> &'static str {
    match status {
        TransactionStatus::Pending => "pending",
        TransactionStatus::Confirmed => "confirmed",
    }
}
fn execution_status(success: bool) -> &'static str {
    if success { "succeeded" } else { "failed" }
}
pub(crate) fn contract_json_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(&contract_value_for_rpc(value)).expect("JSON values are serializable")
}

pub(crate) fn daemon_info_proto() -> pb::DaemonInfo {
    pb::DaemonInfo {
        daemon_name: "riadchaind".into(),
        daemon_version: env!("CARGO_PKG_VERSION").into(),
        package_name: env!("CARGO_PKG_NAME").into(),
    }
}
pub(crate) fn node_local_status_proto<V: SignatureVerifier>(
    node: &RiadNode<V>,
) -> std::result::Result<pb::GetLocalStatusResponse, RpcError> {
    let state = node.state();
    let params = state.protocol_params();
    let health = node.local_tip_health();
    let tip = node.tip();
    let funded = crate::consensus::production_eligible(
        state,
        node.validator_address(),
        params.min_stake_satoshis,
    )
    .map_err(RpcError::internal)?;
    let current = tip.validator_address == *node.validator_address();
    let protocol_info = protocol_info_proto(node);
    let compatible = protocol_info.compatible;
    let window_open = if current {
        health
            .now_ms
            .checked_sub(tip.timestamp_ms)
            .is_some_and(|elapsed| elapsed >= params.block_interval_ms)
    } else if funded && health.now_ms >= tip.timestamp_ms {
        crate::consensus::selected_successor_at(
            state,
            &tip.validator_address,
            params.min_stake_satoshis,
            tip.timestamp_ms,
            health.now_ms,
            params.succession_timeout_ms,
        )
        .map_err(RpcError::internal)?
        .is_some_and(|candidate| candidate.address == *node.validator_address())
    } else {
        false
    };
    let can_produce = funded && health.ready && compatible && window_open;
    Ok(pb::GetLocalStatusResponse {
        daemon: Some(daemon_info_proto()),
        local_address: node.validator_address().to_string(),
        production_owner: node.validator_address().to_string(),
        production_signer_authorized: true,
        chain_id: node.chain_id().to_string(),
        is_validator: current && funded,
        has_local_stake: funded,
        archival: Some(pb::NodeArchivalStatus {
            file_count: node.state().files().len().map_err(RpcError::internal)? as u64,
            missing_file_count: node.state().files().len().map_err(RpcError::internal)? as u64,
            archival_degraded: !node
                .state()
                .files()
                .is_empty()
                .map_err(RpcError::internal)?,
            ..Default::default()
        }),
        protocol_info: Some(protocol_info),
        block_production: Some(pb::BlockProductionStatus {
            can_produce_now: can_produce,
            role: if current && funded {
                "current_producer"
            } else if funded {
                "funded_standby"
            } else {
                "archive"
            }
            .into(),
            summary: if health.fork_alarm {
                "Authenticated fork requires operator recovery"
            } else if !health.ready {
                "Local readiness does not permit block production"
            } else if !compatible {
                "Unsupported protocol version blocks the next height"
            } else if !funded {
                "Archive node: confirmed balance is below production eligibility"
            } else if can_produce {
                "In-memory block construction is eligible"
            } else if current {
                "Current producer is waiting for the next block interval"
            } else {
                "Funded standby is waiting for its succession window"
            }
            .into(),
        }),
        ..Default::default()
    })
}
pub(crate) fn node_status_proto<V: SignatureVerifier>(
    node: &RiadNode<V>,
) -> std::result::Result<pb::GetStatusResponse, RpcError> {
    let health = node.local_tip_health();
    let params = node.state().protocol_params();
    Ok(pb::GetStatusResponse {
        local: Some(node_local_status_proto(node)?),
        latest_block_index: node.tip().index as i64,
        latest_block_hash: Some(node.tip().hash.to_string()),
        block_interval_ms: params.block_interval_ms as i64,
        pending_transactions: node.pending_count() as i64,
        current_validator: Some(node.tip().validator_address.to_string()),
        succession_timeout_ms: params.succession_timeout_ms as i64,
        recoverable: health.ready,
        ready: health.ready,
        state_hash: node.tip().state_hash.to_string(),
        local_tip_fresh: health.tip_fresh,
        clock_sane: health.clock_sane,
        fork_alarm: node.fork_alarm().is_some(),
        ..Default::default()
    })
}
pub(crate) fn node_sync_health_proto<V: SignatureVerifier>(
    node: &RiadNode<V>,
) -> pb::GetSyncHealthResponse {
    pb::GetSyncHealthResponse {
        local_height: node.tip().index as i64,
        local_hash: Some(node.tip().hash.to_string()),
        best_peer_height: node.tip().index as i64,
        archival: Some(pb::LocalSyncStateArchival::default()),
        local_tip: Some(local_tip_health_proto(&node.local_tip_health())),
        caught_up: false,
        peer_comparison_available: false,
        fork_alarm: node.fork_alarm().is_some(),
        ..Default::default()
    }
}

pub(crate) fn local_tip_health_proto(health: &crate::node::LocalTipHealth) -> pb::LocalTipHealth {
    pb::LocalTipHealth {
        now_ms: health.now_ms,
        tip_timestamp_ms: health.tip_timestamp_ms,
        tip_observed_at_ms: health.tip_observed_at_ms,
        tip_age_ms: health.tip_age_ms,
        freshness_window_ms: health.freshness_window_ms,
        clock_sane: health.clock_sane,
        tip_fresh: health.tip_fresh,
        fork_alarm: health.fork_alarm,
        ready: health.ready,
    }
}
pub(crate) fn peer_block_summary_proto(header: &crate::block::BlockHeader) -> pb::PeerBlockSummary {
    pb::PeerBlockSummary {
        index: header.index as i64,
        chain_id: header.chain_id.to_string(),
        timestamp: header.timestamp_ms as i64,
        hash: header.hash.to_string(),
        previous_hash: header.previous_hash.to_string(),
        tx_count: header.tx_count as i32,
        validator_public_key: header.validator_public_key.clone(),
        validator_address: header.validator_address.to_string(),
        is_succession: header.is_succession,
        protocol_version: header.protocol_version,
    }
}
pub(crate) fn audit_entry_proto(entry: &crate::audit::AuditHistoryEntry) -> pb::AuditHistoryEntry {
    pb::AuditHistoryEntry {
        cursor: entry.cursor.clone(),
        block_index: entry.block_index,
        item_index: entry.item_index,
        tx_index: entry.tx_index,
        transaction_id: entry.transaction_id.to_string(),
        canonical_transaction: entry.canonical_transaction,
        timestamp_ms: entry.timestamp_ms,
        kind: entry.kind.clone(),
        summary: entry.summary.clone(),
        actor: entry.actor.as_ref().map(ToString::to_string),
        actor_label: entry.actor_label.clone(),
        target: entry.target.as_ref().map(ToString::to_string),
        target_label: entry.target_label.clone(),
        amount_satoshis: entry.amount_satoshis.clone(),
        status: entry.status.clone(),
        contract_address: entry.contract_address.as_ref().map(ToString::to_string),
        method: entry.method.clone(),
        file_cid: entry.file_cid.clone(),
        events: entry
            .events
            .iter()
            .map(|event| pb::AuditEventSummary {
                contract_address: event.contract_address.to_string(),
                name: event.name.clone(),
            })
            .collect(),
        schedule_id: entry.schedule_id.as_ref().map(ToString::to_string),
    }
}

fn simulation_fee_proto<V: SignatureVerifier>(
    node: &RiadNode<V>,
    tx: &Transaction,
    receipt: &ExecutionReceipt,
) -> Result<pb::FeeAccounting> {
    let max_required_fee = calculate_required_fee(tx, node.state().protocol_params())?;
    let reserved_value = match &tx.payload {
        TransactionPayload::Contract(ContractPayload::Call { value_satoshis, .. }) => {
            *value_satoshis
        }
        TransactionPayload::Contract(ContractPayload::GrantCapability {
            fee_budget_satoshis,
            ..
        }) => *fee_budget_satoshis,
        TransactionPayload::Contract(ContractPayload::TopUpCapability {
            amount_satoshis, ..
        }) => *amount_satoshis,
        _ => Amount::ZERO,
    };
    let capability_funded = matches!(
        &tx.payload,
        TransactionPayload::Contract(ContractPayload::Call {
            authorization: Some(_),
            ..
        }) | TransactionPayload::File(FilePayload {
            authorization: Some(_),
            ..
        })
    );
    let (raw_reserved_amount, reserved_fee_budget) = if capability_funded {
        (max_required_fee, max_required_fee)
    } else {
        let input_total = tx.inputs.iter().try_fold(Amount::ZERO, |total, input| {
            let key = UtxoKey {
                tx_id: input.tx_id.clone(),
                output_index: input.output_index,
            };
            let amount = node
                .state()
                .utxo(&key)?
                .ok_or_else(|| NodeError::consensus("simulation input UTXO is missing"))?
                .amount;
            total.checked_add(amount)
        })?;
        let output_total = tx.outputs.iter().try_fold(Amount::ZERO, |total, output| {
            total.checked_add(output.amount_satoshis)
        })?;
        let raw_reserved_amount = input_total.checked_sub(output_total)?;
        (
            raw_reserved_amount,
            raw_reserved_amount.checked_sub(reserved_value)?,
        )
    };
    let actual_required_fee = max_required_fee.checked_sub(receipt.gas_refund)?;
    let expected_fee_charged = reserved_fee_budget.checked_sub(receipt.gas_refund)?;
    if receipt.fee_charged != expected_fee_charged {
        return Err(NodeError::consensus(
            "simulation fee accounting does not match execution receipt",
        ));
    }
    Ok(pb::FeeAccounting {
        reserved_value: reserved_value.to_string(),
        raw_reserved_amount: raw_reserved_amount.to_string(),
        reserved_fee_budget: reserved_fee_budget.to_string(),
        max_required_fee: max_required_fee.to_string(),
        actual_required_fee: actual_required_fee.to_string(),
        actual_fee_charged: receipt.fee_charged.to_string(),
        gas_used: receipt.gas_used.to_string(),
        gas_refund: receipt.gas_refund.to_string(),
    })
}
fn simulation_failure_proto(
    error: NodeError,
) -> std::result::Result<pb::SimulateResponse, RpcError> {
    let execution_error = match &error {
        NodeError::Signature(reason) => format!("Invalid signature: {reason}"),
        NodeError::Mempool(reason)
            if reason.contains("input amount below outputs") || reason.contains("missing UTXO") =>
        {
            format!("Insufficient funds: {reason}")
        }
        NodeError::Consensus(reason) if reason.contains("input amount below outputs") => {
            format!("Insufficient funds: {reason}")
        }
        _ => error.to_string(),
    };
    let error = RpcError::from(error);
    if error.status != 400 {
        return Err(error);
    }
    Ok(pb::SimulateResponse {
        fee: Some(pb::FeeAccounting {
            reserved_value: "0".into(),
            raw_reserved_amount: "0".into(),
            reserved_fee_budget: "0".into(),
            max_required_fee: "0".into(),
            actual_required_fee: "0".into(),
            actual_fee_charged: "0".into(),
            gas_used: "0".into(),
            gas_refund: "0".into(),
        }),
        events: Vec::new(),
        execution_status: "failed".into(),
        execution_error: Some(execution_error),
    })
}

fn address_transactions_proto<V: SignatureVerifier>(
    node: &RiadNode<V>,
    request: &pb::GetTransactionsByAddressRequest,
) -> std::result::Result<pb::GetTransactionsByAddressResponse, RpcError> {
    let address = Address::parse(&request.address).map_err(RpcError::bad_request)?;
    let limit = positive_limit(request.limit, 50, 200);
    let offset = request.offset.max(0) as usize;
    let mut entries = Vec::new();
    for tx in node.pending_transaction_refs() {
        if let Some(involvement) = transaction_involvement(tx, &address) {
            entries.push((tx, None, involvement));
        }
    }
    for height in 0..=node.tip().index {
        let Some(block) = node.block_by_height(height) else {
            continue;
        };
        for tx in &block.transactions {
            if let Some(involvement) = transaction_involvement(tx, &address) {
                entries.push((tx, Some(block), involvement));
            }
        }
    }
    entries.sort_by(|left, right| {
        right
            .0
            .timestamp_ms
            .cmp(&left.0.timestamp_ms)
            .then_with(|| {
                right
                    .1
                    .map_or(u64::MAX, |block| block.index)
                    .cmp(&left.1.map_or(u64::MAX, |block| block.index))
            })
            .then_with(|| right.0.id.cmp(&left.0.id))
    });
    let total = entries.len();
    let transactions = entries
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(tx, block, involvement)| pb::AddressTransactionEntry {
            transaction: Some(pb::Transaction::from(tx)),
            block_index: block.map(|block| block.index as i64),
            block_hash: block.map(|block| block.hash.to_string()),
            status: if block.is_some() {
                "confirmed"
            } else {
                "pending"
            }
            .into(),
            involvement: involvement.into(),
        })
        .collect::<Vec<_>>();
    let returned = transactions.len();
    Ok(pb::GetTransactionsByAddressResponse {
        address: address.to_string(),
        transactions,
        limit: limit as i32,
        offset: offset as i32,
        total: total as i32,
        has_more: offset.saturating_add(returned) < total,
    })
}
fn transaction_involvement(tx: &Transaction, address: &Address) -> Option<&'static str> {
    match (
        tx.inputs.iter().any(|entry| &entry.address == address),
        tx.outputs.iter().any(|entry| &entry.address == address),
    ) {
        (true, true) => Some("both"),
        (true, false) => Some("input"),
        (false, true) => Some("output"),
        (false, false) => None,
    }
}
fn file_references_proto<V: SignatureVerifier>(
    node: &RiadNode<V>,
    cid: Option<&str>,
    address: Option<&Address>,
    limit: i32,
    offset: i32,
) -> std::result::Result<pb::FileReferenceLookupResponse, RpcError> {
    if node.oldest_retained_height() != 0 {
        return Err(RpcError::unavailable(
            "complete FILE provenance is unavailable from pruned in-memory history",
        ));
    }
    let limit = positive_limit(limit, 50, 200);
    let offset = offset.max(0) as usize;
    let mut references = Vec::new();
    let mut total = 0usize;
    for height in (0..=node.tip().index).rev() {
        let Some(block) = node.block_by_height(height) else {
            continue;
        };
        for (transaction_index, tx) in block.transactions.iter().enumerate().rev() {
            let TransactionPayload::File(file) = &tx.payload else {
                continue;
            };
            if cid.is_some_and(|cid| file.cid != cid) {
                continue;
            }
            // CID pages need actors only for returned entries. Address pages
            // also need them to count matching references accurately.
            let owner = if address.is_some() || (total >= offset && references.len() < limit) {
                tx.file_reference_actor(|id| {
                    if let Some(grant) = block.transactions[..transaction_index]
                        .iter()
                        .find(|tx| tx.id == *id)
                    {
                        return Ok(Some(grant.clone()));
                    }
                    Ok(node
                        .transaction(id)
                        .filter(|grant| {
                            grant.status == TransactionStatus::Confirmed
                                && grant.block_index.is_some_and(|height| height < block.index)
                        })
                        .map(|grant| grant.transaction))
                })
                .map_err(RpcError::from)?
            } else {
                None
            };
            if address.is_some_and(|address| owner.as_ref() != Some(address)) {
                continue;
            }
            let position = total;
            total = total
                .checked_add(1)
                .ok_or_else(|| RpcError::internal("FILE reference count overflow"))?;
            if position < offset || references.len() == limit {
                continue;
            }
            references.push(pb::file_reference_lookup_response::FileReference {
                cid: file.cid.clone(),
                tx_id: tx.id.to_string(),
                address: owner.as_ref().map(ToString::to_string),
                block_index: block.index as i32,
                timestamp: tx.timestamp_ms,
                filename: file.filename.clone(),
                mime_type: file.mime_type.clone(),
                size: file.size,
            });
        }
    }
    let returned = references.len();
    Ok(pb::FileReferenceLookupResponse {
        references,
        limit: limit as i32,
        offset: offset as i32,
        total: i32::try_from(total).map_err(RpcError::internal)?,
        has_more: offset.saturating_add(returned) < total,
    })
}
fn build_file_intent<V: SignatureVerifier>(
    node: &RiadNode<V>,
    request: &pb::PrepareFileIntentRequest,
) -> Result<Transaction> {
    let sender = Address::parse(&request.sender_address)?;
    let file = request
        .file
        .as_ref()
        .ok_or_else(|| NodeError::invalid("file", "is required"))?;
    let payload = FilePayload {
        cid: file.cid.clone(),
        size: file.size,
        storage: if file.storage.is_empty() {
            "helia".into()
        } else {
            file.storage.clone()
        },
        filename: optional_trimmed_string(&file.filename),
        mime_type: optional_trimmed_string(&file.mime_type),
        authorization: None,
    };
    validate_file_payload(&payload, node.state().protocol_params())?;
    let expiry_height = request
        .expiry_height
        .map(|height| {
            u64::try_from(height)
                .map_err(|_| NodeError::invalid("expiry_height", "must be non-negative"))
        })
        .transpose()?;
    if expiry_height.is_some_and(|height| height <= node.tip().index) {
        return Err(NodeError::invalid(
            "expiry_height",
            "must be greater than the current height",
        ));
    }
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| NodeError::Storage("system clock is before Unix epoch".into()))?
        .as_millis()
        .try_into()
        .map_err(|_| NodeError::Storage("system time exceeds u64 milliseconds".into()))?;
    let mut selected = Vec::new();
    let mut gathered = Amount::ZERO;
    let mut cursor = None;
    loop {
        let (utxos, has_more) = node.utxos_page_after(&sender, cursor.as_ref(), 64)?;
        for utxo in utxos {
            cursor = Some(utxo.key.clone());
            gathered = gathered.checked_add(utxo.amount)?;
            selected.push(utxo);
            if let Some(tx) = build_funded_file_candidate(
                node,
                &sender,
                &payload,
                timestamp_ms,
                expiry_height,
                &selected,
                gathered,
            )? {
                return Ok(tx);
            }
        }
        if !has_more {
            break;
        }
    }
    Err(NodeError::consensus("Insufficient funds"))
}
fn optional_trimmed_string(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

pub(crate) fn protocol_params_proto(params: &ProtocolParams) -> pb::ProtocolParamsResponse {
    pb::ProtocolParamsResponse {
        network_mode: params.network_mode.as_str().to_owned(),
        block_interval_ms: params.block_interval_ms as i32,
        block_subsidy_satoshis: params.block_subsidy_satoshis.to_string(),
        min_stake_satoshis: params.min_stake_satoshis.to_string(),
        succession_timeout_ms: params.succession_timeout_ms as i32,
        max_tx_bytes: params.max_tx_bytes as i32,
        max_file_bytes: params.max_file_bytes as i32,
        max_block_bytes: params.max_block_bytes as i32,
        max_transactions_per_block: params.max_transactions_per_block as i32,
        max_outputs_per_transaction: params.max_outputs_per_transaction as i32,
        mempool_max_age_ms: params.mempool_max_age_ms as i32,
        file_min_peer_acks_for_mining: params.file_min_peer_acks_for_mining as i32,
        file_peer_ack_ttl_ms: params.file_peer_ack_ttl_ms as i32,
        fee_schedule: Some(pb::protocol_params_response::FeeSchedule {
            base_fee_satoshis: params.fee_schedule.base_fee_satoshis.to_string(),
            byte_rate_satoshis: params.fee_schedule.byte_rate_satoshis.to_string(),
            gas_rate_satoshis: params.fee_schedule.gas_rate_satoshis.to_string(),
            gas_units_per_satoshi: params.fee_schedule.gas_units_per_satoshi.to_string(),
            storage_rate_satoshis: params.fee_schedule.storage_rate_satoshis.to_string(),
        }),
        gas_schedule: Some(pb::protocol_params_response::GasSchedule {
            max_gas_per_tx: params.gas_schedule.max_gas_per_tx.to_string(),
            block_gas_limit: params.gas_schedule.block_gas_limit.to_string(),
        }),
        vm_limits: Some(pb::protocol_params_response::VmLimits {
            max_stack_depth: params.vm_limits.max_stack_depth as i32,
            max_return_stack_depth: params.vm_limits.max_return_stack_depth as i32,
            max_memory_cells: params.vm_limits.max_memory_cells as i32,
            max_instructions: params.vm_limits.max_instructions as i32,
            max_string_chars: params.vm_limits.max_string_chars as i32,
            max_array_length: params.vm_limits.max_array_length as i32,
            max_big_int_bits: params.vm_limits.max_big_int_bits as i32,
            max_pow_exponent: params.vm_limits.max_pow_exponent as i32,
        }),
    }
}
pub(crate) fn protocol_info_proto<V: SignatureVerifier>(node: &RiadNode<V>) -> pb::ProtocolInfo {
    let next_block_protocol_version = node
        .protocol_schedule()
        .version_at(node.tip().index.saturating_add(1));
    pb::ProtocolInfo {
        active_protocol_version: node.state().active_protocol_version(),
        supported_protocol_versions: SUPPORTED_PROTOCOL_VERSIONS.to_vec(),
        next_block_protocol_version,
        compatible: supports_protocol_version(next_block_protocol_version),
        activations: node
            .protocol_schedule()
            .activations()
            .iter()
            .map(|activation| pb::ProtocolActivation {
                target_protocol_version: activation.target_protocol_version,
                activation_height: activation.activation_height,
            })
            .collect(),
    }
}
fn build_funded_file_candidate<V: SignatureVerifier>(
    node: &RiadNode<V>,
    sender: &Address,
    payload: &FilePayload,
    timestamp_ms: u64,
    expiry_height: Option<u64>,
    selected: &[crate::state::Utxo],
    gathered: Amount,
) -> Result<Option<Transaction>> {
    let inputs = selected
        .iter()
        .map(|utxo| TxInput {
            tx_id: utxo.key.tx_id.clone(),
            output_index: utxo.key.output_index,
            address: sender.clone(),
            signature: String::new(),
        })
        .collect::<Vec<_>>();
    let mut change = gathered;
    for _ in 0..16 {
        let outputs = (!change.is_zero())
            .then(|| TxOutput {
                address: sender.clone(),
                amount_satoshis: change,
            })
            .into_iter()
            .collect::<Vec<_>>();
        let mut tx = Transaction {
            id: TransactionId::parse("0".repeat(64))?,
            chain_id: node.chain_id().clone(),
            tx_type: TransactionType::File,
            inputs: inputs.clone(),
            outputs,
            payload: TransactionPayload::File(payload.clone()),
            timestamp_ms,
            expiry_height,
            gas_limit: None,
        };
        let mut fee_shape = tx.clone();
        for input in &mut fee_shape.inputs {
            input.signature = "0".repeat(130);
        }
        let fee = calculate_required_fee(&fee_shape, node.state().protocol_params())?;
        let Ok(next_change) = gathered.checked_sub(fee) else {
            return Ok(None);
        };
        if next_change == change || next_change.is_zero() {
            tx.outputs = (!next_change.is_zero())
                .then(|| TxOutput {
                    address: sender.clone(),
                    amount_satoshis: next_change,
                })
                .into_iter()
                .collect();
            tx.id = TransactionId::parse(calculate_transaction_id(&tx)?)?;
            return Ok(Some(tx));
        }
        change = next_change;
    }
    Ok(None)
}

pub(crate) fn contract_state_at(
    contracts: &crate::state_table::StateTable<Address, crate::state::ContractRecord>,
    storage: &ContractStorage,
    native_balances: &crate::state_table::StateTable<Address, Amount>,
    request: &pb::GetContractStateRequest,
    read_anchor: Option<pb::ReadAnchor>,
) -> std::result::Result<pb::GetContractStateResponse, RpcError> {
    let address = Address::parse(&request.address).map_err(RpcError::bad_request)?;
    let cursor = (!request.storage_cursor.is_empty()).then_some(request.storage_cursor.as_str());
    let after_slot = decode_storage_cursor(cursor).map_err(RpcError::bad_request)?;
    let limit = positive_limit(request.storage_limit, 100, 1_000);
    let (storage, storage_has_more) = contract_storage_page(storage, &address, after_slot, limit)?;
    let next_storage_cursor = storage_has_more
        .then(|| {
            storage
                .last()
                .map(|entry| encode_storage_cursor(&entry.slot))
        })
        .flatten();
    Ok(pb::GetContractStateResponse {
        contract: contracts
            .get(&address)
            .map_err(RpcError::internal)?
            .map(|contract| pb::ContractInfo {
                address: contract.address.to_string(),
                code: contract.code.to_string(),
                deployed_tx_id: Some(contract.deployed_tx_id.to_string()),
                upgrade_authority: contract.upgrade_authority.as_ref().map(ToString::to_string),
            })
            .or_else(|| {
                let code = match address.as_str() {
                    "0x0000000000000000000000000000000000001000" => "native token system contract",
                    crate::executor::REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS => {
                        "native validator reward vault"
                    }
                    crate::executor::PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS => {
                        "native limited production signer authorization"
                    }
                    _ => return None,
                };
                Some(pb::ContractInfo {
                    address: address.to_string(),
                    code: code.to_owned(),
                    deployed_tx_id: None,
                    upgrade_authority: None,
                })
            }),
        balance: native_balances
            .get(&address)
            .map_err(RpcError::internal)?
            .unwrap_or(Amount::ZERO)
            .to_string(),
        storage,
        storage_cursor: cursor.map(str::to_owned),
        storage_has_more,
        next_storage_cursor,
        read_anchor,
    })
}

/// Bound selected storage fields by encoded protobuf bytes as well as row count.
/// JSON escaping can expand a compact binary value several times over.
fn contract_storage_page(
    storage: &ContractStorage,
    address: &Address,
    after_slot: Option<&str>,
    limit: usize,
) -> std::result::Result<(Vec<pb::ContractStorageEntry>, bool), RpcError> {
    let mut page = Vec::new();
    let mut bytes = 0usize;
    let mut cursor = after_slot.map(str::to_owned);
    loop {
        let entries = storage
            .page(address, "", cursor.as_deref(), 16)
            .map_err(RpcError::internal)?;
        let complete = entries.len() < 16;
        for (slot, value) in entries {
            if page.len() == limit {
                return Ok((page, true));
            }
            let entry = pb::ContractStorageEntry {
                slot: slot.clone(),
                value_json: encode_contract_rpc_json(&value).map_err(RpcError::internal)?,
            };
            let entry_len = entry.encoded_len();
            let framed_len = 1 + prost::encoding::encoded_len_varint(entry_len as u64) + entry_len;
            if bytes.saturating_add(framed_len) > MAX_CONTRACT_STORAGE_PAGE_BYTES {
                if page.is_empty() {
                    return Err(RpcError::internal(
                        "contract storage entry exceeds response limit",
                    ));
                }
                return Ok((page, true));
            }
            bytes += framed_len;
            cursor = Some(slot);
            page.push(entry);
        }
        if complete {
            return Ok((page, false));
        }
    }
}

pub(crate) fn decode_storage_cursor(cursor: Option<&str>) -> Result<Option<&str>> {
    cursor
        .filter(|cursor| !cursor.is_empty())
        .map(|cursor| {
            cursor.strip_prefix("k:").ok_or_else(|| {
                NodeError::invalid(
                    "storage_cursor",
                    "expected a cursor returned by a previous storage page",
                )
            })
        })
        .transpose()
}

pub(crate) fn encode_storage_cursor(slot: &str) -> String {
    format!("k:{slot}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{NodeIdentity, RuntimeSignatureVerifier};
    use crate::node::GenesisConfig;
    use crate::types::ChainId;
    use serde_json::json;

    #[test]
    fn in_memory_status_uses_aggregate_funding_and_fixed_cadence() {
        let primary = NodeIdentity::from_private_key_hex(&"01".repeat(32)).unwrap();
        let rescue = NodeIdentity::from_private_key_hex(&"02".repeat(32)).unwrap();
        let params = ProtocolParams {
            min_stake_satoshis: Amount::from_satoshis(100_000_000),
            ..ProtocolParams::default()
        };
        let output = |address: &Address, amount| TxOutput {
            address: address.clone(),
            amount_satoshis: Amount::from_satoshis(amount),
        };
        let mut config = GenesisConfig {
            chain_id: ChainId::parse("rpc-funded-status").unwrap(),
            initial_validator: primary.address().clone(),
            production_signers: BTreeMap::new(),
            protocol_params: params.clone(),
            allocations: vec![
                output(primary.address(), 40_000_000),
                output(primary.address(), 60_000_000),
                output(rescue.address(), 100_000_000),
            ],
            // A sane slightly future tip cannot permit future block production.
            timestamp_ms: now_ms() + 1_000,
        };
        let mut node =
            RiadNode::from_genesis(config.clone(), RuntimeSignatureVerifier::DevnetTransactions)
                .unwrap();
        let RpcResponse::NodeServiceGetLocalStatus(current) = dispatch_node_request(
            &mut node,
            &RpcRequest::NodeServiceGetLocalStatus(pb::EmptyRequest::default()),
        )
        .unwrap() else {
            panic!("expected local status");
        };
        assert!(current.is_validator && current.has_local_stake);
        let compatibility = current.protocol_info.unwrap();
        assert_eq!(compatibility.active_protocol_version, 1);
        assert_eq!(compatibility.supported_protocol_versions, vec![1, 2, 3]);
        assert_eq!(compatibility.next_block_protocol_version, 1);
        assert!(compatibility.compatible);
        assert!(compatibility.activations.is_empty());
        assert_eq!(node_status_proto(&node).unwrap().block_interval_ms, 10_000);
        let production = current.block_production.unwrap();
        assert_eq!(production.role, "current_producer");
        assert!(!production.can_produce_now);

        config.timestamp_ms = 0;
        let mut node =
            RiadNode::from_genesis(config, RuntimeSignatureVerifier::DevnetTransactions).unwrap();
        let now = now_ms();
        let representative = crate::consensus::selected_successor_at(
            node.state(),
            primary.address(),
            params.min_stake_satoshis,
            0,
            now,
            params.succession_timeout_ms,
        )
        .unwrap()
        .unwrap();
        node.produce_signed_block(
            now,
            &rescue,
            true,
            Some(crate::SuccessionProof {
                tx_id: representative.key.tx_id,
                output_index: representative.key.output_index,
                amount: representative.amount,
            }),
        )
        .unwrap();
        let RpcResponse::NodeServiceGetStatus(standby) = dispatch_node_request(
            &mut node,
            &RpcRequest::NodeServiceGetStatus(pb::EmptyRequest::default()),
        )
        .unwrap() else {
            panic!("expected status");
        };
        assert_eq!(
            standby.current_validator.as_deref(),
            Some(rescue.address().as_str())
        );
        let local = standby.local.unwrap();
        assert!(!local.is_validator && local.has_local_stake);
        let production = local.block_production.unwrap();
        assert_eq!(production.role, "funded_standby");
        assert!(!production.can_produce_now);
    }

    #[test]
    fn protocol_info_reports_unsupported_next_height_without_mutating_history() {
        use crate::protocol_version::{ProtocolActivation, ProtocolUpgradeSchedule};

        let identity = NodeIdentity::from_private_key_hex(&"03".repeat(32)).unwrap();
        let activation = ProtocolActivation {
            target_protocol_version: 4,
            activation_height: 1,
        };
        let schedule = ProtocolUpgradeSchedule::from_activations(vec![activation]).unwrap();
        let config = GenesisConfig {
            chain_id: ChainId::parse("rpc-local-protocol-schedule").unwrap(),
            initial_validator: identity.address().clone(),
            production_signers: BTreeMap::new(),
            protocol_params: ProtocolParams::default(),
            allocations: vec![TxOutput {
                address: identity.address().clone(),
                amount_satoshis: Amount::from_satoshis(1_000_000_000),
            }],
            timestamp_ms: 0,
        };
        let mut node = RiadNode::from_genesis_with_protocol_schedule(
            config,
            RuntimeSignatureVerifier::DevnetTransactions,
            schedule,
        )
        .unwrap();
        let tip = node.tip().clone();
        let RpcResponse::NodeServiceGetProtocolInfo(info) = dispatch_node_request(
            &mut node,
            &RpcRequest::NodeServiceGetProtocolInfo(pb::EmptyRequest::default()),
        )
        .unwrap() else {
            panic!("expected protocol info");
        };
        assert_eq!(info.active_protocol_version, 1);
        assert_eq!(info.supported_protocol_versions, vec![1, 2, 3]);
        assert_eq!(info.next_block_protocol_version, 4);
        assert!(!info.compatible);
        assert_eq!(
            info.activations,
            vec![pb::ProtocolActivation {
                target_protocol_version: 4,
                activation_height: 1,
            }]
        );
        assert_eq!(
            node_local_status_proto(&node).unwrap().protocol_info,
            Some(info)
        );
        let preview_error = dispatch_node_query(
            &node,
            &RpcRequest::ContractServicePreviewDeploy(pb::PreviewDeployRequest {
                deployer_address: identity.address().to_string(),
                code: ": main 1 ;".into(),
                salt: "preview".into(),
            }),
        )
        .unwrap_err();
        assert_eq!(preview_error.status, 503);
        assert!(matches!(
            node.produce_block(10_000).unwrap_err(),
            NodeError::UnsupportedProtocolVersion {
                protocol_version: 4,
                ..
            }
        ));
        assert_eq!(node.tip(), &tip);
    }

    #[test]
    fn storage_pages_preserve_typed_json_and_report_reserved_keys_as_internal_errors() {
        let owner = Address::parse("0xc100000000000000000000000000000000000000").unwrap();
        let mut storage = ContractStorage::default();
        storage.insert(
            &owner,
            "a",
            json!({"z": "line\n\0", "a": {"__riadchainCanonicalBigInt": "18446744073709551616"}}),
        );
        let (page, more) = contract_storage_page(&storage, &owner, None, 1).unwrap();
        assert!(!more);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].slot, "a");
        assert_eq!(
            page[0].value_json,
            br#"{"a":{"$riadchain.type":"bigint","$riadchain.value":"18446744073709551616"},"z":"line\n\u0000"}"#
        );
        storage.insert(
            &owner,
            "b",
            json!({"nested": [{"$riadchain.value": "ordinary"}]}),
        );
        // The row limit still stops before inspecting the following value.
        assert!(contract_storage_page(&storage, &owner, None, 1).unwrap().1);
        let error = contract_storage_page(&storage, &owner, Some("a"), 1).unwrap_err();
        assert_eq!(error.status, 500);
        assert!(error.message.contains("reserved RPC value keys"));
    }

    #[test]
    fn storage_pages_bound_escaped_binary_values_and_resume_without_gaps() {
        let owner = Address::parse("0xc100000000000000000000000000000000000000").unwrap();
        let mut storage = ContractStorage::default();
        for index in 0..60 {
            storage.insert(
                &owner,
                &format!("slot-{index:03}"),
                Value::String("\u{0001}".repeat(64 * 1024 - 5)),
            );
        }
        let mut cursor = None;
        let mut returned = Vec::new();
        loop {
            let (page, more) =
                contract_storage_page(&storage, &owner, cursor.as_deref(), 1_000).unwrap();
            assert!(!page.is_empty());
            let framed_bytes: usize = page
                .iter()
                .map(|entry| {
                    let len = entry.encoded_len();
                    1 + prost::encoding::encoded_len_varint(len as u64) + len
                })
                .sum();
            assert!(framed_bytes <= MAX_CONTRACT_STORAGE_PAGE_BYTES);
            assert!(page.len() < 60, "byte bound must apply before row limit");
            cursor = page.last().map(|entry| entry.slot.clone());
            returned.extend(page.into_iter().map(|entry| entry.slot));
            if !more {
                break;
            }
        }
        assert_eq!(
            returned,
            (0..60)
                .map(|index| format!("slot-{index:03}"))
                .collect::<Vec<_>>()
        );
        let (page, more) = contract_storage_page(&storage, &owner, None, 1).unwrap();
        assert_eq!(page.len(), 1);
        assert!(more);
    }

    #[test]
    fn contract_storage_ranges_match_filtered_pages() {
        let address = |index| Address::parse(format!("0x{index:040x}")).unwrap();
        let mut storage = ContractStorage::default();
        for contract in [2, 4, 6] {
            for slot in ["", "\0", "a", "a\0", "k:", "k:last", "z", "é", "🦀"] {
                storage.insert(
                    &address(contract),
                    slot,
                    json!({"contract": contract, "slot": slot, "value": [null, true, 42]}),
                );
            }
        }
        // Include missing addresses before, between, and after populated ranges,
        // plus cursors on existing slots, between slots, and beyond the last slot.
        for contract in 0..=8 {
            let address = address(contract);
            for after_slot in [
                None,
                Some(""),
                Some("\0"),
                Some("a"),
                Some("a\0"),
                Some("b"),
                Some("k:"),
                Some("k:last"),
                Some("z"),
                Some("é"),
                Some("🦀"),
                Some("🦁"),
            ] {
                for limit in [1_usize, 2, 8, 9, 10, 1_000] {
                    let expected = storage
                        .iter()
                        .map(Result::unwrap)
                        .filter(|((contract_address, slot), _)| {
                            contract_address == &address
                                && after_slot.is_none_or(|cursor| slot.as_str() > cursor)
                        })
                        .map(|((_, slot), value)| (slot, value))
                        .take(limit.saturating_add(1))
                        .collect::<Vec<_>>();
                    let actual = storage
                        .page(&address, "", after_slot, limit.saturating_add(1))
                        .unwrap();
                    assert_eq!(actual, expected, "{address}: {after_slot:?}, limit {limit}");
                }
            }
        }
        assert_eq!(
            ContractStorage::default()
                .page(&address(2), "", None, 1)
                .unwrap()
                .len(),
            0
        );
    }

    fn pending_transaction(index: usize, filename_bytes: usize) -> Transaction {
        Transaction {
            id: TransactionId::parse(format!("{index:064x}")).unwrap(),
            chain_id: ChainId::parse("pending-bounds-test").unwrap(),
            tx_type: if filename_bytes == 0 {
                TransactionType::Transfer
            } else {
                TransactionType::File
            },
            inputs: Vec::new(),
            outputs: Vec::new(),
            payload: if filename_bytes == 0 {
                TransactionPayload::Transfer
            } else {
                TransactionPayload::File(FilePayload {
                    cid: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned(),
                    size: 0,
                    storage: "helia".to_owned(),
                    filename: Some("x".repeat(filename_bytes)),
                    mime_type: None,
                    authorization: None,
                })
            },
            timestamp_ms: index as u64,
            expiry_height: None,
            gas_limit: None,
        }
    }

    #[test]
    fn pending_transaction_responses_are_count_and_byte_bounded() {
        let transactions = (0..MAX_PENDING_RESPONSE_COUNT + 1)
            .map(|index| pending_transaction(index, 0))
            .collect::<Vec<_>>();
        let visited = std::cell::Cell::new(0);
        let count_bounded = bounded_pending_transactions(
            transactions
                .iter()
                .inspect(|_| visited.set(visited.get() + 1)),
        );
        assert_eq!(
            count_bounded,
            transactions[..MAX_PENDING_RESPONSE_COUNT]
                .iter()
                .map(pb::Transaction::from)
                .collect::<Vec<_>>()
        );
        assert_eq!(visited.get(), MAX_PENDING_RESPONSE_COUNT);

        let large_bytes = MAX_PENDING_RESPONSE_BYTES / 2 + 1;
        let transactions = (0..2)
            .map(|index| pending_transaction(index, large_bytes))
            .collect::<Vec<_>>();
        assert_eq!(
            bounded_pending_transactions(&transactions),
            transactions[..1]
                .iter()
                .map(pb::Transaction::from)
                .collect::<Vec<_>>()
        );
        assert!(bounded_pending_transactions(std::iter::empty()).is_empty());
    }

    fn pending_field_encoded_size(tx: &Transaction) -> usize {
        let message_bytes = pb::Transaction::from(tx).encoded_len();
        1 + prost::encoding::encoded_len_varint(message_bytes as u64) + message_bytes
    }

    fn pending_transaction_with_encoded_size(index: usize, encoded_size: usize) -> Transaction {
        let mut tx = pending_transaction(index, 1);
        let overhead = pending_field_encoded_size(&tx) - 1;
        let mut filename_size = encoded_size.checked_sub(overhead).unwrap();
        loop {
            let TransactionPayload::File(file) = &mut tx.payload else {
                unreachable!();
            };
            file.filename = Some("x".repeat(filename_size));
            let actual = pending_field_encoded_size(&tx);
            if actual == encoded_size {
                break;
            }
            if actual < encoded_size {
                filename_size += encoded_size - actual;
            } else {
                filename_size -= actual - encoded_size;
            }
        }
        tx
    }

    #[test]
    fn pending_response_byte_limit_preserves_the_exact_prefix() {
        let half = MAX_PENDING_RESPONSE_BYTES / 2;
        for (sizes, expected, visited_count) in [
            (vec![half, half, 512], 2, 3),
            (vec![half, half + 1, 512], 1, 2),
            (vec![MAX_PENDING_RESPONSE_BYTES + 1, 512], 0, 1),
            (vec![MAX_PENDING_RESPONSE_BYTES], 1, 1),
        ] {
            let transactions = sizes
                .into_iter()
                .enumerate()
                .map(|(index, bytes)| pending_transaction_with_encoded_size(index, bytes))
                .collect::<Vec<_>>();
            let visited = std::cell::Cell::new(0);
            let bounded = bounded_pending_transactions(
                transactions
                    .iter()
                    .inspect(|_| visited.set(visited.get() + 1)),
            );
            assert_eq!(
                bounded,
                transactions[..expected]
                    .iter()
                    .map(pb::Transaction::from)
                    .collect::<Vec<_>>()
            );
            assert_eq!(visited.get(), visited_count);
            let response = pb::TransactionList {
                transactions: bounded,
            };
            assert!(response.encoded_len() <= MAX_PENDING_RESPONSE_BYTES);
            assert_eq!(
                response.transactions,
                transactions[..expected]
                    .iter()
                    .map(pb::Transaction::from)
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn pending_response_byte_limit_uses_generated_protobuf_size() {
        let mut escaped = pending_transaction(0, 1);
        let TransactionPayload::File(file) = &mut escaped.payload else {
            unreachable!();
        };
        file.filename = Some("\"\\\n".repeat(25));
        let escaped_bytes = pending_field_encoded_size(&escaped);
        let transactions = [
            escaped,
            pending_transaction_with_encoded_size(
                1,
                MAX_PENDING_RESPONSE_BYTES - escaped_bytes + 1,
            ),
            pending_transaction(2, 0),
        ];
        assert_eq!(
            bounded_pending_transactions(&transactions),
            transactions[..1]
                .iter()
                .map(pb::Transaction::from)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn simulation_admission_failures_remain_successful_rpc_results() {
        let insufficient = simulation_failure_proto(NodeError::Mempool(
            "input amount below outputs, attached value, and required fee".to_owned(),
        ))
        .unwrap();
        assert_eq!(insufficient.execution_status, "failed");
        assert!(
            insufficient
                .execution_error
                .unwrap()
                .contains("Insufficient funds")
        );
        assert_eq!(insufficient.fee.unwrap().actual_fee_charged, "0");
        let invalid_signature =
            simulation_failure_proto(NodeError::Signature("signature recovery failed".to_owned()))
                .unwrap();
        assert_eq!(invalid_signature.execution_status, "failed");
        assert!(
            invalid_signature
                .execution_error
                .unwrap()
                .contains("Invalid signature")
        );
    }
}
