use crate::error::{NodeError, Result};
use crate::types::{Address, Amount, ChainId, Height, TransactionId};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// Transaction type values exposed by the public protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransactionType {
    /// File storage reference transaction.
    File,
    /// Contract deploy/call envelope.
    Contract,
    /// UTXO transfer.
    Transfer,
    /// Minted block reward.
    Coinbase,
}

/// Transaction input.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct TxInput {
    /// Referenced transaction id.
    pub tx_id: TransactionId,
    /// Referenced output index.
    pub output_index: u32,
    /// Claimed owner address.
    pub address: Address,
    /// Signature over the transaction signing payload.
    pub signature: String,
}

/// Transaction output.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct TxOutput {
    /// Recipient address.
    pub address: Address,
    /// Output amount.
    pub amount_satoshis: Amount,
}

/// Canonical FILE payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FilePayload {
    /// Content id.
    pub cid: String,
    /// Byte size.
    pub size: u64,
    /// Storage backend identifier.
    pub storage: String,
    /// Optional filename.
    pub filename: Option<String>,
    /// Optional MIME type.
    pub mime_type: Option<String>,
    /// Optional capability-vault authorization for relay-free uploads.
    #[serde(default)]
    pub authorization: Option<CapabilityAuthorization>,
}

/// Replay-resistant proof that a delegated device key may use household funds
/// for one narrowly scoped contract call.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityAuthorization {
    /// Grant transaction that created the capability.
    pub capability_id: TransactionId,
    /// Next sequence number expected by the capability record.
    pub sequence: u64,
    /// Delegate signature over the canonical transaction id.
    #[serde(default)]
    pub signature: String,
}

/// Contract payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContractPayload {
    /// Deploy bytecode/source.
    Deploy {
        /// Contract code.
        code: String,
        /// Explicit deterministic deployment salt.
        #[serde(default)]
        salt: String,
        /// Upgrade authority.
        upgrade_authority: Option<Address>,
    },
    /// Upgrade existing code.
    Upgrade {
        /// Contract address.
        contract_address: Address,
        /// New code.
        new_code: String,
        /// Optional authority update, including an explicit JSON null to renounce.
        #[serde(default, skip_serializing_if = "ContractAuthorityUpdate::is_unchanged")]
        new_authority: ContractAuthorityUpdate,
    },
    /// Call a contract method.
    Call {
        /// Contract address.
        contract_address: Address,
        /// Method name.
        method: String,
        /// JSON call data.
        #[serde(default)]
        data: Value,
        /// Value transferred to the contract.
        value_satoshis: Amount,
        /// Optional capability-bounded token spend intents.
        #[serde(default)]
        token_spend: Option<Value>,
        /// Optional native account-abstraction authorization.
        #[serde(default)]
        authorization: Option<CapabilityAuthorization>,
    },
    /// Grant a device key permission to submit sponsored calls to one contract.
    GrantCapability {
        /// Delegated device or gateway key.
        delegate: Address,
        /// Only contract the key may call.
        contract_address: Address,
        /// Explicit method allowlist.
        methods: Vec<String>,
        /// Last block at which the capability remains valid.
        expires_at_height: Height,
        /// Per-transaction gas ceiling.
        max_gas_per_call: u64,
        /// Maximum accepted calls in one block.
        max_calls_per_block: u32,
        /// When true, contracts observe the delegate as the logical actor.
        delegate_as_actor: bool,
        /// RDC escrow reserved exclusively for capability transaction fees.
        fee_budget_satoshis: Amount,
        /// Maximum FILE bytes the capability may commit.
        storage_budget_bytes: u64,
    },
    /// Permanently revoke a previously granted capability.
    RevokeCapability {
        /// Grant transaction identifier.
        capability_id: TransactionId,
    },
    /// Add RDC to an existing capability fee vault without changing its scope.
    TopUpCapability {
        /// Grant transaction identifier.
        capability_id: TransactionId,
        /// RDC amount reserved for future delegated transaction fees.
        amount_satoshis: Amount,
    },
    /// Store a one-shot contract call for deterministic execution at a future height.
    ScheduleCall {
        /// Contract to call.
        contract_address: Address,
        /// Method name.
        method: String,
        /// JSON call data.
        #[serde(default)]
        data: Value,
        /// First height at which the call must execute.
        execute_at_height: Height,
    },
    /// Cancel a pending scheduled call owned by the transaction signer.
    CancelScheduledCall {
        /// Scheduling transaction identifier.
        schedule_id: TransactionId,
    },
}

/// Tri-state contract authority update that preserves absent versus JSON null.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ContractAuthorityUpdate {
    /// Keep the current authority; the public field is absent.
    #[default]
    Unchanged,
    /// Remove the authority; the public field is explicit JSON null.
    Renounce,
    /// Transfer authority to another address.
    Set(Address),
}

impl ContractAuthorityUpdate {
    pub(crate) fn is_unchanged(&self) -> bool {
        matches!(self, Self::Unchanged)
    }
}

impl Serialize for ContractAuthorityUpdate {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Unchanged | Self::Renounce => serializer.serialize_none(),
            Self::Set(address) => serializer.serialize_str(address.as_str()),
        }
    }
}

impl<'de> Deserialize<'de> for ContractAuthorityUpdate {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::Null => Ok(Self::Renounce),
            Value::String(address) => Address::parse(address)
                .map(Self::Set)
                .map_err(serde::de::Error::custom),
            _ => Err(serde::de::Error::custom(
                "new contract authority must be an address or null",
            )),
        }
    }
}

/// Typed transaction payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransactionPayload {
    /// FILE payload.
    File(FilePayload),
    /// Contract payload.
    Contract(ContractPayload),
    /// Transfer payload; intentionally empty.
    Transfer,
    /// Coinbase payload; intentionally empty.
    Coinbase,
}

/// Chain transaction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Transaction {
    /// Canonical id. Must equal hash of the signing payload.
    pub id: TransactionId,
    /// Chain id.
    pub chain_id: ChainId,
    /// Transaction type.
    #[serde(rename = "type")]
    pub tx_type: TransactionType,
    /// Inputs.
    pub inputs: Vec<TxInput>,
    /// Outputs.
    pub outputs: Vec<TxOutput>,
    /// Typed payload.
    pub payload: TransactionPayload,
    /// Transaction timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Optional expiry height.
    pub expiry_height: Option<Height>,
    /// Optional gas limit.
    pub gas_limit: Option<u64>,
}

impl<'de> Deserialize<'de> for Transaction {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct BinaryTransaction {
            id: TransactionId,
            chain_id: ChainId,
            #[serde(rename = "type")]
            tx_type: TransactionType,
            inputs: Vec<TxInput>,
            outputs: Vec<TxOutput>,
            payload: TransactionPayload,
            timestamp_ms: u64,
            expiry_height: Option<Height>,
            gas_limit: Option<u64>,
        }

        if !deserializer.is_human_readable() {
            let raw = BinaryTransaction::deserialize(deserializer)?;
            if !payload_matches_transaction_type(raw.tx_type, &raw.payload) {
                return Err(serde::de::Error::custom(
                    "binary transaction type does not match its payload",
                ));
            }
            return Ok(Self {
                id: raw.id,
                chain_id: raw.chain_id,
                tx_type: raw.tx_type,
                inputs: raw.inputs,
                outputs: raw.outputs,
                payload: raw.payload,
                timestamp_ms: raw.timestamp_ms,
                expiry_height: raw.expiry_height,
                gas_limit: raw.gas_limit,
            });
        }

        #[derive(Deserialize)]
        struct RawTransaction {
            id: TransactionId,
            #[serde(alias = "chainId")]
            chain_id: ChainId,
            #[serde(rename = "type")]
            tx_type: TransactionType,
            #[serde(default)]
            inputs: Vec<RawTxInput>,
            #[serde(default)]
            outputs: Vec<RawTxOutput>,
            #[serde(default = "null_value")]
            payload: Value,
            #[serde(alias = "timestamp", alias = "timestampMs")]
            timestamp_ms: u64,
            #[serde(default, alias = "expiryHeight")]
            expiry_height: Option<Height>,
            #[serde(default, alias = "gasLimit")]
            gas_limit: Option<u64>,
        }

        #[derive(Deserialize)]
        struct RawTxInput {
            #[serde(alias = "txId")]
            tx_id: TransactionId,
            #[serde(alias = "outputIndex")]
            output_index: u32,
            address: Address,
            #[serde(default)]
            signature: String,
        }

        #[derive(Deserialize)]
        struct RawTxOutput {
            address: Address,
            #[serde(alias = "amount", alias = "amountSatoshis")]
            amount_satoshis: Amount,
        }

        fn null_value() -> Value {
            Value::Null
        }

        let raw = RawTransaction::deserialize(deserializer)?;
        let payload = transaction_payload_from_wire_value(raw.tx_type, raw.payload)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            id: raw.id,
            chain_id: raw.chain_id,
            tx_type: raw.tx_type,
            inputs: raw
                .inputs
                .into_iter()
                .map(|input| TxInput {
                    tx_id: input.tx_id,
                    output_index: input.output_index,
                    address: input.address,
                    signature: input.signature,
                })
                .collect(),
            outputs: raw
                .outputs
                .into_iter()
                .map(|output| TxOutput {
                    address: output.address,
                    amount_satoshis: output.amount_satoshis,
                })
                .collect(),
            payload,
            timestamp_ms: raw.timestamp_ms,
            expiry_height: raw.expiry_height,
            gas_limit: raw.gas_limit,
        })
    }
}

fn payload_matches_transaction_type(
    tx_type: TransactionType,
    payload: &TransactionPayload,
) -> bool {
    matches!(
        (tx_type, payload),
        (TransactionType::File, TransactionPayload::File(_))
            | (TransactionType::Contract, TransactionPayload::Contract(_))
            | (TransactionType::Transfer, TransactionPayload::Transfer)
            | (TransactionType::Coinbase, TransactionPayload::Coinbase)
    )
}

impl Transaction {
    pub(crate) fn validate_address_namespace(&self, post_quantum: bool) -> Result<()> {
        let foreign = |address: &Address| address.is_pq() != post_quantum;
        let foreign_payload = match &self.payload {
            TransactionPayload::Contract(payload) => match payload {
                ContractPayload::Deploy {
                    upgrade_authority, ..
                } => upgrade_authority.as_ref().is_some_and(foreign),
                ContractPayload::Upgrade {
                    contract_address,
                    new_authority,
                    ..
                } => {
                    foreign(contract_address)
                        || matches!(new_authority, ContractAuthorityUpdate::Set(address) if foreign(address))
                }
                ContractPayload::GrantCapability {
                    delegate,
                    contract_address,
                    ..
                } => foreign(delegate) || foreign(contract_address),
                ContractPayload::Call {
                    contract_address, ..
                }
                | ContractPayload::ScheduleCall {
                    contract_address, ..
                } => foreign(contract_address),
                ContractPayload::RevokeCapability { .. }
                | ContractPayload::TopUpCapability { .. }
                | ContractPayload::CancelScheduledCall { .. } => false,
            },
            TransactionPayload::File(_)
            | TransactionPayload::Transfer
            | TransactionPayload::Coinbase => false,
        };
        if foreign_payload
            || self.inputs.iter().any(|input| foreign(&input.address))
            || self.outputs.iter().any(|output| foreign(&output.address))
        {
            return Err(NodeError::consensus(
                "transaction uses another chain's address namespace",
            ));
        }
        Ok(())
    }

    /// Return the single signer when all inputs use one address.
    pub fn single_signer(&self) -> Option<&Address> {
        let first = self.inputs.first()?.address.clone();
        self.inputs
            .iter()
            .all(|input| input.address == first)
            .then_some(&self.inputs.first()?.address)
    }

    /// Derive a confirmed FILE reference's effective actor from its immutable
    /// grant, rather than the capability's mutable current state.
    pub(crate) fn file_reference_actor(
        &self,
        lookup_grant: impl FnOnce(&TransactionId) -> Result<Option<Transaction>>,
    ) -> Result<Option<Address>> {
        let TransactionPayload::File(file) = &self.payload else {
            return Ok(None);
        };
        let Some(authorization) = &file.authorization else {
            return Ok(self.single_signer().cloned());
        };
        let grant = lookup_grant(&authorization.capability_id)?.ok_or_else(|| {
            NodeError::Storage("canonical FILE capability grant is missing".to_owned())
        })?;
        if grant.chain_id != self.chain_id {
            return Err(NodeError::Storage(
                "canonical FILE capability grant belongs to another chain".to_owned(),
            ));
        }
        let TransactionPayload::Contract(ContractPayload::GrantCapability {
            delegate,
            delegate_as_actor,
            ..
        }) = &grant.payload
        else {
            return Err(NodeError::Storage(
                "canonical FILE capability id does not identify a grant".to_owned(),
            ));
        };
        let owner = grant.single_signer().ok_or_else(|| {
            NodeError::Storage("canonical FILE capability grant has no single owner".to_owned())
        })?;
        Ok(Some(
            if *delegate_as_actor { delegate } else { owner }.clone(),
        ))
    }

    /// Return the capability authorization carried by a delegated transaction.
    pub(crate) fn capability_authorization(&self) -> Option<&CapabilityAuthorization> {
        match &self.payload {
            TransactionPayload::Contract(ContractPayload::Call { authorization, .. }) => {
                authorization.as_ref()
            }
            TransactionPayload::File(file) => file.authorization.as_ref(),
            _ => None,
        }
    }
}

/// Canonical transaction hash payload.
#[derive(Clone, Debug, Serialize)]
pub struct TransactionHashPayload<'a> {
    /// Chain id.
    pub chain_id: &'a ChainId,
    /// Transaction type.
    pub tx_type: TransactionType,
    /// Inputs without signatures.
    pub inputs: Vec<TransactionHashInput<'a>>,
    /// Outputs.
    pub outputs: &'a [TxOutput],
    /// Payload.
    pub payload: &'a TransactionPayload,
    /// Timestamp.
    pub timestamp_ms: u64,
    /// Expiry height.
    pub expiry_height: Option<Height>,
    /// Gas limit.
    pub gas_limit: Option<u64>,
}

/// Input shape used for transaction id hashes.
#[derive(Clone, Debug, Serialize)]
pub struct TransactionHashInput<'a> {
    /// Referenced transaction id.
    pub tx_id: &'a TransactionId,
    /// Referenced output index.
    pub output_index: u32,
    /// Claimed owner address.
    pub address: &'a Address,
}

impl<'a> From<&'a Transaction> for TransactionHashPayload<'a> {
    fn from(tx: &'a Transaction) -> Self {
        Self {
            chain_id: &tx.chain_id,
            tx_type: tx.tx_type,
            inputs: tx
                .inputs
                .iter()
                .map(|input| TransactionHashInput {
                    tx_id: &input.tx_id,
                    output_index: input.output_index,
                    address: &input.address,
                })
                .collect(),
            outputs: &tx.outputs,
            payload: &tx.payload,
            timestamp_ms: tx.timestamp_ms,
            expiry_height: tx.expiry_height,
            gas_limit: tx.gas_limit,
        }
    }
}

/// Decode either TypeScript-flat payload JSON or the native Rust tagged shape.
pub fn transaction_payload_from_wire_value(
    tx_type: TransactionType,
    value: Value,
) -> Result<TransactionPayload> {
    let value = unwrap_tagged_payload(tx_type, value);
    match tx_type {
        TransactionType::File => decode_file_payload(value),
        TransactionType::Contract => decode_contract_payload(value),
        TransactionType::Transfer => Ok(TransactionPayload::Transfer),
        TransactionType::Coinbase => Ok(TransactionPayload::Coinbase),
    }
}

fn unwrap_tagged_payload(tx_type: TransactionType, value: Value) -> Value {
    let Value::Object(mut object) = value else {
        return value;
    };
    if !object
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|raw_type| raw_type.eq_ignore_ascii_case(tx_type_name(tx_type)))
    {
        return Value::Object(object);
    }
    object.remove("data").unwrap_or(Value::Null)
}

fn decode_file_payload(value: Value) -> Result<TransactionPayload> {
    let Value::Object(mut object) = value else {
        return Err(NodeError::invalid(
            "payload",
            "FILE payload must be an object",
        ));
    };
    if let Some(field) = object.keys().find(|field| {
        !matches!(
            field.as_str(),
            "cid" | "size" | "storage" | "filename" | "mimeType" | "mime_type" | "authorization"
        )
    }) {
        return Err(NodeError::invalid(
            "payload",
            format!("unsupported FILE payload field {field}"),
        ));
    }
    if object.contains_key("mimeType") && object.contains_key("mime_type") {
        return Err(NodeError::invalid(
            "payload.mimeType",
            "cannot be provided in two representations",
        ));
    }
    let cid = object
        .get("cid")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| NodeError::invalid("payload.cid", "is required"))?
        .to_owned();
    crate::unixfs::validate_cid(&cid)?;
    let size = object
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| NodeError::invalid("payload.size", "must be an unsigned integer"))?;
    let storage = object
        .get("storage")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| NodeError::invalid("payload.storage", "is required"))?
        .to_owned();
    let authorization = match object.remove("authorization") {
        None | Some(Value::Null) => None,
        Some(value @ Value::Object(_)) => Some(serde_json::from_value(value)?),
        Some(_) => {
            return Err(NodeError::invalid(
                "payload.authorization",
                "must be an object",
            ));
        }
    };
    let optional_string = |camel: &str, snake: &str| -> Result<Option<String>> {
        let Some(value) = object.get(camel).or_else(|| object.get(snake)) else {
            return Ok(None);
        };
        value
            .as_str()
            .filter(|text| !text.is_empty())
            .map(|text| Some(text.to_owned()))
            .ok_or_else(|| {
                NodeError::invalid(
                    "payload metadata",
                    format!("{camel} must be a non-empty string"),
                )
            })
    };
    Ok(TransactionPayload::File(FilePayload {
        cid,
        size,
        storage,
        filename: optional_string("filename", "filename")?,
        mime_type: optional_string("mimeType", "mime_type")?,
        authorization,
    }))
}

fn decode_contract_payload(value: Value) -> Result<TransactionPayload> {
    if value.get("kind").is_some() {
        return serde_json::from_value(value)
            .map(TransactionPayload::Contract)
            .map_err(NodeError::from);
    }
    let Value::Object(mut object) = value else {
        return Err(NodeError::invalid(
            "payload",
            "CONTRACT payload must be an object",
        ));
    };
    let Some(Value::String(action)) = object.remove("action") else {
        return Err(NodeError::invalid(
            "payload.action",
            "contract action is required",
        ));
    };
    let payload = match action.as_str() {
        "deploy" => ContractPayload::Deploy {
            code: object
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            salt: object
                .get("salt")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            upgrade_authority: object
                .get("upgradeAuthority")
                .or_else(|| object.get("upgrade_authority"))
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(Address::parse)
                .transpose()?,
        },
        "upgrade" => ContractPayload::Upgrade {
            contract_address: Address::parse(
                object
                    .get("contractAddress")
                    .or_else(|| object.get("contract_address"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )?,
            new_code: object
                .get("newCode")
                .or_else(|| object.get("new_code"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            new_authority: match object.get("newAuthority") {
                None => ContractAuthorityUpdate::Unchanged,
                Some(Value::Null) => ContractAuthorityUpdate::Renounce,
                Some(Value::String(address)) => {
                    ContractAuthorityUpdate::Set(Address::parse(address)?)
                }
                Some(_) => {
                    return Err(NodeError::consensus(
                        "new contract authority must be an address or null",
                    ));
                }
            },
        },
        "call" => ContractPayload::Call {
            contract_address: Address::parse(
                object
                    .get("contractAddress")
                    .or_else(|| object.get("contract_address"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )?,
            method: object
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            data: object.remove("data").unwrap_or(Value::Null),
            value_satoshis: object
                .get("value")
                .or_else(|| object.get("valueSatoshis"))
                .or_else(|| object.get("value_satoshis"))
                .map(amount_from_json)
                .transpose()?
                .unwrap_or(Amount::ZERO),
            token_spend: object.remove("tokenSpend"),
            authorization: object
                .remove("authorization")
                .map(serde_json::from_value)
                .transpose()?,
        },
        "grant_capability" => ContractPayload::GrantCapability {
            delegate: Address::parse(
                object
                    .get("delegate")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )?,
            contract_address: Address::parse(
                object
                    .get("contractAddress")
                    .or_else(|| object.get("contract_address"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )?,
            methods: object
                .get("methods")
                .and_then(Value::as_array)
                .map(|methods| {
                    methods
                        .iter()
                        .map(|method| {
                            method.as_str().map(str::to_owned).ok_or_else(|| {
                                NodeError::invalid("payload.methods", "methods must be strings")
                            })
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default(),
            expires_at_height: object
                .get("expiresAtHeight")
                .or_else(|| object.get("expires_at_height"))
                .and_then(as_u64)
                .ok_or_else(|| {
                    NodeError::invalid("payload.expiresAtHeight", "expiry is required")
                })?,
            max_gas_per_call: object
                .get("maxGasPerCall")
                .or_else(|| object.get("max_gas_per_call"))
                .and_then(as_u64)
                .ok_or_else(|| {
                    NodeError::invalid("payload.maxGasPerCall", "gas ceiling is required")
                })?,
            max_calls_per_block: object
                .get("maxCallsPerBlock")
                .or_else(|| object.get("max_calls_per_block"))
                .and_then(as_u64)
                .and_then(|value| u32::try_from(value).ok())
                .ok_or_else(|| {
                    NodeError::invalid("payload.maxCallsPerBlock", "call limit is required")
                })?,
            delegate_as_actor: object
                .get("delegateAsActor")
                .or_else(|| object.get("delegate_as_actor"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            fee_budget_satoshis: object
                .get("feeBudget")
                .or_else(|| object.get("fee_budget_satoshis"))
                .map(amount_from_json)
                .transpose()?
                .unwrap_or(Amount::ZERO),
            storage_budget_bytes: object
                .get("storageBudgetBytes")
                .or_else(|| object.get("storage_budget_bytes"))
                .and_then(as_u64)
                .unwrap_or(0),
        },
        "revoke_capability" => ContractPayload::RevokeCapability {
            capability_id: TransactionId::parse(
                object
                    .get("capabilityId")
                    .or_else(|| object.get("capability_id"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )?,
        },
        "top_up_capability" => ContractPayload::TopUpCapability {
            capability_id: TransactionId::parse(
                object
                    .get("capabilityId")
                    .or_else(|| object.get("capability_id"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )?,
            amount_satoshis: object
                .get("amount")
                .or_else(|| object.get("amountSatoshis"))
                .or_else(|| object.get("amount_satoshis"))
                .map(amount_from_json)
                .transpose()?
                .unwrap_or(Amount::ZERO),
        },
        "schedule_call" => ContractPayload::ScheduleCall {
            contract_address: Address::parse(
                object
                    .get("contractAddress")
                    .or_else(|| object.get("contract_address"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )?,
            method: object
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            data: object.remove("data").unwrap_or(Value::Null),
            execute_at_height: object
                .get("executeAtHeight")
                .or_else(|| object.get("execute_at_height"))
                .and_then(as_u64)
                .ok_or_else(|| {
                    NodeError::invalid(
                        "payload.executeAtHeight",
                        "scheduled call height is required",
                    )
                })?,
        },
        "cancel_scheduled_call" => ContractPayload::CancelScheduledCall {
            schedule_id: TransactionId::parse(
                object
                    .get("scheduleId")
                    .or_else(|| object.get("schedule_id"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )?,
        },
        _ => {
            return Err(NodeError::invalid(
                "payload.action",
                "unknown contract action",
            ));
        }
    };
    Ok(TransactionPayload::Contract(payload))
}

fn amount_from_json(value: &Value) -> Result<Amount> {
    match value {
        Value::String(raw) => raw.parse(),
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| NodeError::invalid("amount", "expected unsigned integer"))
            .and_then(|value| value.to_string().parse()),
        _ => Err(NodeError::invalid("amount", "expected unsigned integer")),
    }
}

fn as_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(raw) => raw.parse::<u64>().ok(),
        _ => None,
    }
}

fn tx_type_name(tx_type: TransactionType) -> &'static str {
    match tx_type {
        TransactionType::File => "FILE",
        TransactionType::Contract => "CONTRACT",
        TransactionType::Transfer => "TRANSFER",
        TransactionType::Coinbase => "COINBASE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

    #[test]
    fn file_wire_payload_requires_exact_canonical_scalar_types() {
        let valid = json!({
            "cid": CID,
            "size": 10,
            "storage": "helia",
            "filename": "note.txt",
            "mimeType": "text/plain"
        });
        let TransactionPayload::File(decoded) =
            transaction_payload_from_wire_value(TransactionType::File, valid).unwrap()
        else {
            panic!("expected FILE payload")
        };
        assert_eq!(decoded.size, 10);
        assert_eq!(decoded.filename.as_deref(), Some("note.txt"));

        for invalid in [
            json!({ "cid": CID, "size": "10", "storage": "helia" }),
            json!({ "cid": CID, "size": 1.5, "storage": "helia" }),
            json!({ "cid": CID, "size": 10 }),
            json!({ "cid": CID, "size": 10, "storage": "helia", "filename": "" }),
            json!({ "cid": CID, "size": 10, "storage": "helia", "content": "hidden" }),
            json!({ "cid": "baaaa", "size": 10, "storage": "helia" }),
        ] {
            assert!(transaction_payload_from_wire_value(TransactionType::File, invalid).is_err());
        }
    }

    #[test]
    fn file_wire_payload_preserves_delegated_authorization() {
        let payload = json!({
            "cid": CID,
            "size": 0,
            "storage": "helia",
            "authorization": {
                "capabilityId": "a".repeat(64),
                "sequence": 7,
                "signature": "b".repeat(130)
            }
        });
        for wire in [payload.clone(), json!({ "type": "file", "data": payload })] {
            let TransactionPayload::File(decoded) =
                transaction_payload_from_wire_value(TransactionType::File, wire).unwrap()
            else {
                panic!("expected FILE payload")
            };
            let authorization = decoded.authorization.expect("authorization");
            assert_eq!(authorization.sequence, 7);
            assert_eq!(authorization.capability_id.to_string(), "a".repeat(64));
            assert_eq!(authorization.signature, "b".repeat(130));
        }
        for authorization in [None, Some(Value::Null)] {
            let mut wire = json!({ "cid": CID, "size": 0, "storage": "helia" });
            if let Some(authorization) = authorization {
                wire["authorization"] = authorization;
            }
            let TransactionPayload::File(decoded) =
                transaction_payload_from_wire_value(TransactionType::File, wire).unwrap()
            else {
                panic!("expected FILE payload")
            };
            assert_eq!(decoded.authorization, None);
        }
        assert!(
            transaction_payload_from_wire_value(
                TransactionType::File,
                json!({ "cid": CID, "size": 0, "storage": "helia", "authorization": [] }),
            )
            .is_err()
        );
    }

    #[test]
    fn contract_flat_and_native_payloads_preserve_signed_transactions() {
        let address = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let mut transaction = Transaction {
            id: TransactionId::parse("a".repeat(64)).unwrap(),
            chain_id: ChainId::parse("payload-round-trip").unwrap(),
            tx_type: TransactionType::Contract,
            inputs: vec![TxInput {
                tx_id: TransactionId::parse("b".repeat(64)).unwrap(),
                output_index: 2,
                address: address.clone(),
                signature: "c".repeat(130),
            }],
            outputs: vec![],
            payload: TransactionPayload::Contract(ContractPayload::Call {
                contract_address: address,
                method: "record".to_owned(),
                data: json!({ "records": [{ "values": [1, null, { "message": "x".repeat(4096) }] }] }),
                value_satoshis: Amount::from_satoshis(7),
                token_spend: Some(json!([{ "token": "household", "amount": "12" }])),
                authorization: Some(CapabilityAuthorization {
                    capability_id: TransactionId::parse("d".repeat(64)).unwrap(),
                    sequence: 3,
                    signature: "e".repeat(130),
                }),
            }),
            timestamp_ms: 1234,
            expiry_height: Some(99),
            gas_limit: Some(100_000),
        };
        transaction.id =
            TransactionId::parse(crate::canonical::calculate_transaction_id(&transaction).unwrap())
                .unwrap();
        let native = serde_json::to_value(&transaction).unwrap();
        let mut flat = native.clone();
        flat["payload"] =
            crate::canonical::transaction_payload_to_ts_json(&transaction.payload).unwrap();
        let mut tagged = native.clone();
        tagged["payload"]["type"] = json!("contract");
        let signed_bytes = crate::canonical::encode_signed_transaction(&transaction).unwrap();

        for wire in [native, flat, tagged] {
            let decoded: Transaction = serde_json::from_value(wire).unwrap();
            assert_eq!(decoded, transaction);
            assert_eq!(
                crate::canonical::calculate_transaction_id(&decoded).unwrap(),
                transaction.id.to_string()
            );
            assert_eq!(
                crate::canonical::encode_signed_transaction(&decoded).unwrap(),
                signed_bytes
            );
        }
    }

    #[test]
    fn contract_wire_alias_precedence_and_null_behavior_are_preserved() {
        let address = "0x1111111111111111111111111111111111111111";
        let fallback = "0x2222222222222222222222222222222222222222";
        let wire = json!({
            "action": "call",
            "contractAddress": address,
            "contract_address": fallback,
            "method": "record",
            "value": "7",
            "valueSatoshis": "8",
            "value_satoshis": "9",
            "tokenSpend": null,
            "token_spend": { "ignored": true }
        });
        let expected = TransactionPayload::Contract(ContractPayload::Call {
            contract_address: Address::parse(address).unwrap(),
            method: "record".to_owned(),
            data: Value::Null,
            value_satoshis: Amount::from_satoshis(7),
            token_spend: Some(Value::Null),
            authorization: None,
        });
        assert_eq!(
            transaction_payload_from_wire_value(TransactionType::Contract, wire.clone()).unwrap(),
            expected
        );
        let mut explicit_null = wire.clone();
        explicit_null["data"] = Value::Null;
        assert_eq!(
            transaction_payload_from_wire_value(TransactionType::Contract, explicit_null).unwrap(),
            expected
        );
        let mut snake = wire.clone();
        let object = snake.as_object_mut().unwrap();
        object.remove("contractAddress");
        object.remove("value");
        object.remove("valueSatoshis");
        object.remove("tokenSpend");
        let TransactionPayload::Contract(ContractPayload::Call {
            contract_address,
            value_satoshis,
            token_spend,
            ..
        }) = transaction_payload_from_wire_value(TransactionType::Contract, snake).unwrap()
        else {
            panic!("expected contract call")
        };
        assert_eq!(contract_address.as_str(), fallback);
        assert_eq!(value_satoshis, Amount::from_satoshis(9));
        assert_eq!(token_spend, None);

        for field in ["authorization", "contractAddress", "value", "kind"] {
            let mut invalid = wire.clone();
            invalid[field] = Value::Null;
            assert!(
                transaction_payload_from_wire_value(TransactionType::Contract, invalid).is_err(),
                "null {field} must retain its existing rejection"
            );
        }
    }

    #[test]
    fn scheduled_call_wire_payload_preserves_arguments_and_height_aliases() {
        let expected = TransactionPayload::Contract(ContractPayload::ScheduleCall {
            contract_address: Address::parse("0x1111111111111111111111111111111111111111").unwrap(),
            method: "record".to_owned(),
            data: json!({ "record": [null, { "message": "x".repeat(4096) }] }),
            execute_at_height: 42,
        });
        let mut flat = crate::canonical::transaction_payload_to_ts_json(&expected).unwrap();
        flat["execute_at_height"] = json!(43);
        let native = serde_json::to_value(&expected).unwrap();
        for wire in [flat.clone(), native] {
            assert_eq!(
                transaction_payload_from_wire_value(TransactionType::Contract, wire).unwrap(),
                expected
            );
        }
        flat.as_object_mut().unwrap().remove("executeAtHeight");
        let TransactionPayload::Contract(ContractPayload::ScheduleCall {
            execute_at_height, ..
        }) = transaction_payload_from_wire_value(TransactionType::Contract, flat).unwrap()
        else {
            panic!("expected scheduled call")
        };
        assert_eq!(execute_at_height, 43);
    }

    #[test]
    fn binary_transactions_preserve_typed_payloads_without_json_shape_conversion() {
        let address = Address::parse("0x1111111111111111111111111111111111111111").unwrap();
        let payloads = [
            TransactionPayload::Contract(ContractPayload::Upgrade {
                contract_address: address.clone(),
                new_code: ": main 2 ;".to_owned(),
                new_authority: ContractAuthorityUpdate::Renounce,
            }),
            TransactionPayload::Contract(ContractPayload::Upgrade {
                contract_address: address,
                new_code: ": main 3 ;".to_owned(),
                new_authority: ContractAuthorityUpdate::Unchanged,
            }),
        ];

        for (index, payload) in payloads.into_iter().enumerate() {
            let tx_type = match &payload {
                TransactionPayload::Contract(_) => TransactionType::Contract,
                _ => unreachable!(),
            };
            let transaction = Transaction {
                id: TransactionId::parse(format!("{:064x}", index + 1)).unwrap(),
                chain_id: ChainId::parse("binary-round-trip").unwrap(),
                tx_type,
                inputs: Vec::new(),
                outputs: Vec::new(),
                payload,
                timestamp_ms: index as u64,
                expiry_height: None,
                gas_limit: Some(1),
            };
            let mut encoded = Vec::new();
            ciborium::ser::into_writer(&transaction, &mut encoded).unwrap();
            let decoded: Transaction = ciborium::de::from_reader(&encoded[..]).unwrap();
            assert_eq!(decoded, transaction);
        }
    }
}
