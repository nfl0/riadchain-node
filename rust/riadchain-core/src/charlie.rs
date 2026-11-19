use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use base64::Engine;
use num_bigint::{BigInt, Sign};
use num_traits::{One, Signed, ToPrimitive, Zero};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};
use tiny_keccak::{Hasher, Keccak};

use crate::contract_value::{Budget, ContractValue};
use crate::crypto::recover_address;
use crate::typed_data::{self, cbor_header_len, MAX_TYPED_DATA_BYTES};

const BIGINT_MARKER: &str = "__riadchainCanonicalBigInt";

/// Immutable Charlie semantics selected by the node's active protocol rules.
/// The node selects consensus rules from its agreed activation schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CharlieRules {
    V1,
    V2,
    V3,
    /// Exercises extension boundaries without declaring another production rule set.
    #[cfg(test)]
    TestFuture,
}

impl CharlieRules {
    /// Select developer-tool rules. Consensus execution uses node-captured rules.
    pub fn from_protocol_version(version: u32) -> Result<Self, String> {
        match version {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            _ => Err(format!("Unsupported Charlie protocol version: {version}")),
        }
    }

    /// Protocol word prices shared by node execution and developer sandboxes.
    /// V1 and V2 retain the same spelling-based prices. New native words use
    /// resolved-operation surcharges below so existing shadows keep their cost.
    pub fn gas_costs(self) -> BTreeMap<String, u64> {
        [
            ("storage@", 100_u64),
            ("load-storage", 100),
            ("store-storage", 1_000),
            ("delete-storage", 750),
            ("emit-event", 500),
            ("transfer!", 2_000),
            ("contract-call!", 500),
            ("contract-call-value!", 750),
            ("contract-deploy!", 1_000),
            ("schedule-call!", 1_000),
            ("cancel-schedule!", 500),
            ("get-balance", 50),
            ("verify-sig", 50),
            ("keccak256", 75),
            ("ecrecover", 500),
        ]
        .into_iter()
        .map(|(word, cost)| (word.to_owned(), cost))
        .collect()
    }

    fn allows_host_word(self, word: &str) -> bool {
        match self {
            Self::V1 => V1_HOST_WORDS.contains(&word),
            Self::V2 => V1_HOST_WORDS.contains(&word) || V2_HOST_WORDS.contains(&word),
            Self::V3 => {
                V1_HOST_WORDS.contains(&word)
                    || V2_HOST_WORDS.contains(&word)
                    || V3_HOST_WORDS.contains(&word)
            }
            #[cfg(test)]
            Self::TestFuture => is_host_word(word),
        }
    }

    fn allows_builtin_word(self, word: &str) -> bool {
        match self {
            Self::V1 => V1_BUILTIN_WORDS.contains(&word),
            Self::V2 => V1_BUILTIN_WORDS.contains(&word) || V2_BUILTIN_WORDS.contains(&word),
            Self::V3 => {
                V1_BUILTIN_WORDS.contains(&word)
                    || V2_BUILTIN_WORDS.contains(&word)
                    || V3_BUILTIN_WORDS.contains(&word)
            }
            #[cfg(test)]
            Self::TestFuture => is_builtin_word(word),
        }
    }

    fn parse_word(self, word: String) -> Result<Instr, String> {
        // Future grammar changes belong to this explicit parser context. The
        // initial rules retain literal parsing and word spelling exactly.
        match self {
            Self::V1 | Self::V2 | Self::V3 => {}
            #[cfg(test)]
            Self::TestFuture => {}
        }
        parse_literal(&word).map_or_else(|| Ok(Instr::Word(word)), |value| Ok(Instr::Push(value)))
    }

    fn native_word_gas_surcharge(self, _word: &str) -> u64 {
        // V1's name-based tick, including caller-supplied costs for user words,
        // is unchanged. Price newly introduced primitives only after resolution
        // so an existing local or definition with that spelling keeps its gas.
        match self {
            Self::V1 => 0,
            Self::V2 => match _word {
                "storage-scan@" => 100,
                "value-delete" => 5,
                _ => 0,
            },
            Self::V3 => match _word {
                "typed-hash" | "bytes-sha256" | "bytes-keccak256" => 75,
                "utf8-to-hex" | "hex-to-utf8" | "base64-to-hex" | "hex-to-base64" => 10,
                "chain-id@" | "genesis-hash@" => 5,
                _ => Self::V2.native_word_gas_surcharge(_word),
            },
            #[cfg(test)]
            Self::TestFuture => match _word {
                "nu-test-host@" => 17,
                "nu-test-builtin" => 5,
                _ => Self::V3.native_word_gas_surcharge(_word),
            },
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CharlieCompileRequest {
    pub code: String,
    #[serde(default)]
    pub require_main: bool,
    /// Developer tooling only; node execution captures rules from chain height.
    #[serde(default = "default_charlie_protocol_version")]
    pub protocol_version: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CharlieExecuteRequest {
    pub code: String,
    #[serde(default)]
    pub entry: Option<String>,
    #[serde(default)]
    pub stack: Vec<JsonValue>,
    #[serde(default)]
    pub gas_limit: Option<String>,
    #[serde(default)]
    pub limits: Option<CharlieLimits>,
    #[serde(default)]
    pub gas_costs: BTreeMap<String, String>,
    /// Developer tooling only; node execution captures rules from chain height.
    #[serde(default = "default_charlie_protocol_version")]
    pub protocol_version: u32,
}

pub(crate) fn default_charlie_protocol_version() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CharlieLimits {
    #[serde(default = "default_stack_depth")]
    pub max_stack_depth: usize,
    #[serde(default = "default_return_stack_depth")]
    pub max_return_stack_depth: usize,
    #[serde(default = "default_memory_cells")]
    pub max_memory_cells: usize,
    #[serde(default = "default_instructions")]
    pub max_instructions: u64,
    #[serde(default = "default_string_chars")]
    pub max_string_chars: usize,
    #[serde(default = "default_array_length")]
    pub max_array_length: usize,
    #[serde(default = "default_bigint_bits")]
    pub max_big_int_bits: usize,
    #[serde(default = "default_pow_exponent")]
    pub max_pow_exponent: u64,
}

impl Default for CharlieLimits {
    fn default() -> Self {
        Self {
            max_stack_depth: default_stack_depth(),
            max_return_stack_depth: default_return_stack_depth(),
            max_memory_cells: default_memory_cells(),
            max_instructions: default_instructions(),
            max_string_chars: default_string_chars(),
            max_array_length: default_array_length(),
            max_big_int_bits: default_bigint_bits(),
            max_pow_exponent: default_pow_exponent(),
        }
    }
}

fn default_stack_depth() -> usize {
    1024
}
fn default_return_stack_depth() -> usize {
    1024
}
fn default_memory_cells() -> usize {
    1_048_576
}
fn default_instructions() -> u64 {
    1_000_000
}
fn default_string_chars() -> usize {
    1_000_000
}
fn default_array_length() -> usize {
    100_000
}
fn default_bigint_bits() -> usize {
    4096
}
fn default_pow_exponent() -> u64 {
    4096
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CharlieCompileResult {
    pub definitions: Vec<String>,
    pub referenced_host_words: Vec<String>,
    pub instruction_count: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CharlieExecuteResult {
    pub stack: Vec<JsonValue>,
    pub gas_used: String,
    pub gas_remaining: String,
    pub instruction_count: u64,
}

/// One deterministically compiled Charlie source program.
///
/// Instructions contain only immutable scalar literals. Running a program
/// creates its own values, stacks and containers, so compiled programs can be
/// shared between independent executions and threads.
#[derive(Clone, Debug)]
pub struct CompiledProgram {
    program: Program,
    metadata: CharlieProgramMetadata,
    rules: CharlieRules,
}

/// Static information derived while compiling a Charlie program.
/// Host references describe spellings conservatively, including shadowed words;
/// they must not decide activation or authorization. Those checks use resolution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CharlieProgramMetadata {
    pub definitions: Vec<String>,
    pub referenced_host_words: Vec<String>,
    pub instruction_count: usize,
}

/// The single typed value crossing Charlie's native Rust host boundary.
///
/// Containers retain Charlie's cycle-checked builder semantics internally;
/// callers interact through typed accessors and explicit JSON adapters only at
/// protocol or persistence boundaries.
#[derive(Clone, Debug)]
pub struct CharlieValue(Value);

impl CharlieValue {
    pub fn null() -> Self {
        Self(Value::Null)
    }

    pub fn bool(value: bool) -> Self {
        Self(Value::Bool(value))
    }

    pub fn int(value: impl Into<BigInt>) -> Result<Self, String> {
        let value = value.into();
        Budget::default().integer(0, value.bits())?;
        Ok(Self(Value::Int(value)))
    }

    pub fn int_decimal(value: impl AsRef<str>) -> Result<Self, String> {
        let value = ContractValue::int_decimal(value.as_ref())?;
        Ok(Self(value_from_contract_value(&value)))
    }

    pub fn string(value: impl Into<String>) -> Result<Self, String> {
        let value = value.into();
        Budget::default().string(0, &value)?;
        Ok(Self(Value::String(value)))
    }

    pub fn from_json(value: &JsonValue) -> Result<Self, String> {
        value_from_json(value).map(Self)
    }

    pub fn to_json(&self) -> Result<JsonValue, String> {
        value_to_json(&self.0)
    }

    /// Thaw an immutable stored value into fresh mutable Charlie containers.
    pub fn from_contract_value(value: &ContractValue) -> Result<Self, String> {
        value.validate()?;
        Ok(Self(value_from_contract_value(value)))
    }

    /// Freeze a cycle-free runtime value without a JSON intermediate.
    pub fn to_contract_value(&self) -> Result<ContractValue, String> {
        value_to_contract_value(&self.0)
    }

    pub fn as_str(&self) -> Option<&str> {
        match &self.0 {
            Value::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<&BigInt> {
        match &self.0 {
            Value::Int(value) => Some(value),
            _ => None,
        }
    }

    pub fn int_decimal_string(&self) -> Option<String> {
        self.as_int().map(ToString::to_string)
    }
}

/// A typed capability requested by one running Charlie machine.
#[derive(Clone, Debug)]
pub enum CharlieHostRequest {
    #[cfg(test)]
    TestFuture,
    VerifySignature {
        claimed_address: String,
        signature: String,
        message: String,
    },
    NativeBalance {
        address: String,
    },
    StorageGet {
        account: Option<String>,
        slot: String,
    },
    StorageScan {
        prefix: String,
        after: Option<String>,
        limit: usize,
    },
    StorageSet {
        slot: String,
        value: CharlieValue,
    },
    StorageDelete {
        slot: String,
    },
    Throw {
        message: String,
    },
    MessageSender,
    TransactionOrigin,
    TopLevelCaller,
    MessageValue,
    MessageData,
    MessageField {
        key: String,
    },
    ContractAddress,
    TransactionId,
    ChainId,
    GenesisHash,
    BlockIndex,
    TimestampMillis,
    EmitEvent {
        name: String,
        data: CharlieValue,
    },
    NativeTransfer {
        to: String,
        amount: CharlieValue,
    },
    ContractCall {
        address: String,
        method: String,
        data: CharlieValue,
        value: Option<CharlieValue>,
    },
    ContractDeploy {
        init_data: CharlieValue,
        code: String,
        salt: String,
    },
    ScheduleCall {
        address: String,
        method: String,
        data: CharlieValue,
        delay_blocks: CharlieValue,
        gas_limit: CharlieValue,
    },
    CancelSchedule {
        schedule_id: String,
    },
}

/// Result of handling one typed Charlie capability.
#[derive(Clone, Debug)]
pub struct CharlieHostOutcome {
    pub value: Option<CharlieValue>,
    pub gas_used: u64,
}

impl CharlieHostOutcome {
    pub fn value(value: CharlieValue, gas_used: u64) -> Self {
        Self {
            value: Some(value),
            gas_used,
        }
    }

    pub fn empty(gas_used: u64) -> Self {
        Self {
            value: None,
            gas_used,
        }
    }
}

/// Narrow synchronous capability boundary used by native consensus execution.
pub trait CharlieHost {
    fn uses_post_quantum_addresses(&self) -> bool {
        false
    }

    fn call(
        &mut self,
        request: CharlieHostRequest,
        gas_remaining: u64,
    ) -> Result<CharlieHostOutcome, String>;
}

/// Native execution configuration. Unlike bridge DTOs, gas is an actual `u64`
/// and values remain typed throughout the in-process call.
#[derive(Clone, Debug)]
pub struct CharlieRunConfig {
    pub rules: CharlieRules,
    pub entry: Option<String>,
    pub stack: Vec<CharlieValue>,
    pub gas_limit: u64,
    pub limits: CharlieLimits,
    pub gas_costs: BTreeMap<String, u64>,
}

/// Completed native Charlie execution.
#[derive(Clone, Debug)]
pub struct CharlieRunResult {
    pub stack: Vec<CharlieValue>,
    pub gas_used: u64,
    pub gas_remaining: u64,
    pub instruction_count: u64,
}

/// Controlled failure from one native Charlie execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CharlieRunError {
    pub error: String,
    pub gas_used: u64,
    pub gas_remaining: u64,
    pub instruction_count: u64,
}

impl<F> CharlieHost for F
where
    F: FnMut(CharlieHostRequest, u64) -> Result<CharlieHostOutcome, String>,
{
    fn call(
        &mut self,
        request: CharlieHostRequest,
        gas_remaining: u64,
    ) -> Result<CharlieHostOutcome, String> {
        self(request, gas_remaining)
    }
}

#[derive(Clone, Debug)]
enum Value {
    Null,
    Bool(bool),
    Int(BigInt),
    String(String),
    List(Rc<RefCell<Vec<Value>>>),
    Record(Rc<RefCell<BTreeMap<String, Value>>>),
}

/// A source literal, separate from execution values and their mutable containers.
/// Integer digits use a boxed slice so the retained allocation is explicit.
#[derive(Clone, Debug)]
enum Literal {
    Null,
    Bool(bool),
    Int { sign: Sign, digits: Box<[u32]> },
    String(String),
}

impl Literal {
    fn integer(value: BigInt) -> Self {
        let (sign, digits) = value.to_u32_digits();
        Self::Int {
            sign,
            digits: digits.into_boxed_slice(),
        }
    }

    fn runtime_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(value) => Value::Bool(*value),
            Self::Int { sign, digits } => Value::Int(BigInt::from_slice(*sign, digits)),
            Self::String(value) => Value::String(value.clone()),
        }
    }

    fn matches_value(&self, value: &Value) -> bool {
        match (self, value) {
            (Self::Null, Value::Null) => true,
            (Self::Bool(expected), Value::Bool(actual)) => expected == actual,
            (Self::Int { sign, digits }, Value::Int(actual)) => {
                *sign == actual.sign() && actual.iter_u32_digits().eq(digits.iter().copied())
            }
            (Self::String(expected), Value::String(actual)) => expected == actual,
            _ => false,
        }
    }

    fn backing_bytes(&self) -> usize {
        match self {
            Self::Int { digits, .. } => std::mem::size_of_val(digits.as_ref()),
            Self::String(value) => value.capacity(),
            Self::Null | Self::Bool(_) => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum ContainerId {
    List(usize),
    Record(usize),
}

#[derive(Default)]
struct MemoryScan {
    cells: usize,
    visiting: HashSet<ContainerId>,
    visited: HashSet<ContainerId>,
}

impl MemoryScan {
    fn add(&mut self, cells: usize, maximum: usize) -> Result<(), String> {
        self.cells = self
            .cells
            .checked_add(cells)
            .ok_or_else(|| "Charlie memory cell count overflow".to_string())?;
        if self.cells > maximum {
            return Err("Memory cell limit exceeded".to_string());
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
enum Instr {
    Push(Literal),
    Word(String),
    If(Vec<Instr>, Vec<Instr>),
    BeginUntil(Vec<Instr>),
    BeginAgain(Vec<Instr>),
    BeginWhile(Vec<Instr>, Vec<Instr>),
    Case(Vec<(Literal, Vec<Instr>)>, Vec<Instr>),
    BindLocals(Vec<String>),
    SetLocal(String),
    Exit,
}

#[derive(Clone, Debug)]
struct Definition {
    params: Vec<String>,
    body: Vec<Instr>,
}

#[derive(Clone, Debug)]
struct Program {
    // Sorted once after parsing; no dictionary-node allocations remain cached.
    definitions: Box<[(String, Definition)]>,
    top_level: Vec<Instr>,
}

impl Program {
    fn definition(&self, name: &str) -> Option<&Definition> {
        self.definitions
            .binary_search_by(|(candidate, _)| candidate.as_str().cmp(name))
            .ok()
            .map(|index| &self.definitions[index].1)
    }
}

#[derive(Debug, PartialEq)]
enum Token {
    Word(String),
    String(String),
}

const V1_HOST_WORDS: &[&str] = &[
    "verify-sig",
    "get-balance",
    "load-storage",
    "storage@",
    "store-storage",
    "delete-storage",
    "contract-throw",
    "msg-sender@",
    "tx-origin@",
    "top-level-caller@",
    "msg-value@",
    "msg-data@",
    "msg@",
    "contract-address@",
    "tx-id@",
    "block-index@",
    "timestamp-ms@",
    "emit-event",
    "transfer!",
    "contract-call!",
    "contract-call-value!",
    "contract-deploy!",
    "schedule-call!",
    "cancel-schedule!",
];

const V2_HOST_WORDS: &[&str] = &["storage-scan@"];
const V3_HOST_WORDS: &[&str] = &["chain-id@", "genesis-hash@"];

const V1_BUILTIN_WORDS: &[&str] = &[
    "true",
    "false",
    "null",
    "and",
    "or",
    "not",
    "=",
    "not=",
    "<",
    ">",
    "<=",
    ">=",
    "typeof",
    "zero?",
    "pos?",
    "neg?",
    "integer-fits?",
    "null?",
    "+",
    "-",
    "*",
    "/",
    "mod",
    "sqrt",
    "pow",
    "1+",
    "1-",
    "min",
    "max",
    "bit-and",
    "bit-or",
    "bit-xor",
    "<<",
    ">>",
    ">>>",
    "string-starts-with?",
    "string-concat",
    "string-contains?",
    "canonical-name?",
    "keccak256",
    "ecrecover",
    "base64-decode",
    "hex-decode",
    "address-valid?",
    "canonical-address?",
    "account-address?",
    "contract-address?",
    "file-cid?",
    "service-target?",
    "drop",
    "dup",
    "?dup",
    "swap",
    "nip",
    "tuck",
    "over",
    "rot",
    "-rot",
    "2dup",
    "2drop",
    "2swap",
    "2over",
    "3dup",
    "4dup",
    "pick",
    ">r",
    "r>",
    "r@",
    "@r",
    "rdrop",
    "rdup",
    "rswap",
    "2>r",
    "2r>",
    "value-record",
    "value-list",
    "value@",
    "value-index@",
    "value!",
    "value-push",
    "value-length",
    "value-keys",
    "value-includes?",
    "value-record?",
    "value-list?",
    "require",
];

const V2_BUILTIN_WORDS: &[&str] = &["value-delete"];
const V3_BUILTIN_WORDS: &[&str] = &[
    "typed-hash",
    "bytes-sha256",
    "bytes-keccak256",
    "utf8-to-hex",
    "hex-to-utf8",
    "base64-to-hex",
    "hex-to-base64",
];

fn is_host_word(word: &str) -> bool {
    if V1_HOST_WORDS.contains(&word)
        || V2_HOST_WORDS.contains(&word)
        || V3_HOST_WORDS.contains(&word)
    {
        return true;
    }
    #[cfg(test)]
    if word == "nu-test-host@" {
        return true;
    }
    false
}

#[cfg(test)]
fn is_builtin_word(word: &str) -> bool {
    if V1_BUILTIN_WORDS.contains(&word)
        || V2_BUILTIN_WORDS.contains(&word)
        || V3_BUILTIN_WORDS.contains(&word)
    {
        return true;
    }
    #[cfg(test)]
    if word == "nu-test-builtin" {
        return true;
    }
    false
}

pub fn compile_contract(request: &CharlieCompileRequest) -> Result<CharlieCompileResult, String> {
    let rules = CharlieRules::from_protocol_version(request.protocol_version)?;
    let compiled = compile_program(&request.code, request.require_main, rules)?;
    Ok(CharlieCompileResult {
        definitions: compiled.metadata.definitions.clone(),
        referenced_host_words: compiled.metadata.referenced_host_words.clone(),
        instruction_count: compiled.metadata.instruction_count,
    })
}

/// Compile and validate Charlie source once for native execution.
pub fn compile_program(
    code: &str,
    require_main: bool,
    rules: CharlieRules,
) -> Result<CompiledProgram, String> {
    let program = compile(code, rules)?;
    if require_main && program.definition("main").is_none() {
        return Err("Contract artifact is missing main entrypoint".to_string());
    }
    if require_main && !program.top_level.is_empty() {
        return Err("Contract source must contain only word definitions".to_string());
    }
    validate_words(&program, rules)?;
    let mut hosts = BTreeSet::new();
    let mut instruction_count = 0;
    for (_, definition) in &program.definitions {
        collect_metadata(&definition.body, rules, &mut hosts, &mut instruction_count);
    }
    collect_metadata(
        &program.top_level,
        rules,
        &mut hosts,
        &mut instruction_count,
    );
    let metadata = CharlieProgramMetadata {
        definitions: program
            .definitions
            .iter()
            .map(|(name, _)| name.clone())
            .collect(),
        referenced_host_words: hosts.into_iter().collect(),
        instruction_count,
    };
    Ok(CompiledProgram {
        program,
        metadata,
        rules,
    })
}

impl CompiledProgram {
    pub fn rules(&self) -> CharlieRules {
        self.rules
    }

    pub fn metadata(&self) -> &CharlieProgramMetadata {
        &self.metadata
    }

    /// Bytes occupied by this value and all its owned backing allocations.
    ///
    /// Counts vector and string capacities, boxed definition/integer slices and
    /// metadata, including unused reserved capacity. Allocator bookkeeping and
    /// any caller-owned `Arc` or cache entry are excluded. Saturation returns
    /// `usize::MAX`, allowing a byte-budgeted cache to reject an overflow.
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(std::mem::size_of_val(self.program.definitions.as_ref()))
            .saturating_add(self.program.definitions.iter().fold(
                0usize,
                |bytes, (name, definition)| {
                    bytes
                        .saturating_add(name.capacity())
                        .saturating_add(strings_backing_bytes(&definition.params))
                        .saturating_add(block_backing_bytes(&definition.body))
                },
            ))
            .saturating_add(block_backing_bytes(&self.program.top_level))
            .saturating_add(strings_backing_bytes(&self.metadata.definitions))
            .saturating_add(strings_backing_bytes(&self.metadata.referenced_host_words))
    }
}

fn strings_backing_bytes(strings: &Vec<String>) -> usize {
    strings
        .capacity()
        .saturating_mul(std::mem::size_of::<String>())
        .saturating_add(strings.iter().fold(0usize, |bytes, string| {
            bytes.saturating_add(string.capacity())
        }))
}

fn block_backing_bytes(block: &Vec<Instr>) -> usize {
    block.iter().fold(
        block
            .capacity()
            .saturating_mul(std::mem::size_of::<Instr>()),
        |bytes, instruction| {
            let backing = match instruction {
                Instr::Push(value) => value.backing_bytes(),
                Instr::Word(word) | Instr::SetLocal(word) => word.capacity(),
                Instr::If(left, right) | Instr::BeginWhile(left, right) => {
                    block_backing_bytes(left).saturating_add(block_backing_bytes(right))
                }
                Instr::BeginUntil(body) | Instr::BeginAgain(body) => block_backing_bytes(body),
                Instr::Case(clauses, default) => clauses
                    .iter()
                    .fold(
                        clauses
                            .capacity()
                            .saturating_mul(std::mem::size_of::<(Literal, Vec<Instr>)>()),
                        |bytes, (literal, body)| {
                            bytes
                                .saturating_add(literal.backing_bytes())
                                .saturating_add(block_backing_bytes(body))
                        },
                    )
                    .saturating_add(block_backing_bytes(default)),
                Instr::BindLocals(names) => strings_backing_bytes(names),
                Instr::Exit => 0,
            };
            bytes.saturating_add(backing)
        },
    )
}

/// Execute a shared immutable program through one fresh machine and host.
pub fn execute_compiled(
    compiled: &CompiledProgram,
    config: CharlieRunConfig,
    host: &mut dyn CharlieHost,
) -> Result<CharlieRunResult, CharlieRunError> {
    if compiled.rules != config.rules {
        return Err(CharlieRunError {
            error: "Charlie compilation rules differ from execution rules".to_owned(),
            gas_used: 0,
            gas_remaining: config.gas_limit,
            instruction_count: 0,
        });
    }
    let mut initial_scan = MemoryScan::default();
    for value in &config.stack {
        scan_value(&value.0, &config.limits, &mut initial_scan, 0).map_err(|error| {
            CharlieRunError {
                error,
                gas_used: 0,
                gas_remaining: config.gas_limit,
                instruction_count: 0,
            }
        })?;
    }
    let mut vm = Vm {
        rules: config.rules,
        post_quantum_addresses: host.uses_post_quantum_addresses(),
        program: &compiled.program,
        stack: config.stack.into_iter().map(|value| value.0).collect(),
        return_stack: Vec::new(),
        frames: Vec::new(),
        gas_remaining: BigInt::from(config.gas_limit),
        gas_used: BigInt::zero(),
        gas_costs: config
            .gas_costs
            .into_iter()
            .map(|(word, cost)| (word, BigInt::from(cost)))
            .collect(),
        instruction_count: 0,
        limits: config.limits,
        native_host: Some(host),
    };
    let execution = vm.check_stack_values().and_then(|()| {
        if let Some(entry) = config.entry {
            vm.call(&entry)
        } else {
            vm.exec_block(&compiled.program.top_level)
        }
    });
    if let Err(error) = execution {
        return Err(CharlieRunError {
            error,
            gas_used: vm.gas_used.to_u64().unwrap_or(u64::MAX),
            gas_remaining: vm.gas_remaining.to_u64().unwrap_or(0),
            instruction_count: vm.instruction_count,
        });
    }
    Ok(CharlieRunResult {
        stack: vm.stack.into_iter().map(CharlieValue).collect(),
        gas_used: vm.gas_used.to_u64().unwrap_or(u64::MAX),
        gas_remaining: vm.gas_remaining.to_u64().unwrap_or(0),
        instruction_count: vm.instruction_count,
    })
}

pub fn execute_pure(request: &CharlieExecuteRequest) -> Result<CharlieExecuteResult, String> {
    let rules = CharlieRules::from_protocol_version(request.protocol_version)?;
    let program = compile(&request.code, rules)?;
    validate_words(&program, rules)?;
    let limits = request.limits.clone().unwrap_or_default();
    validate_json_values(&request.stack, &limits)?;
    let gas_limit = request
        .gas_limit
        .as_deref()
        .unwrap_or("1000000")
        .parse::<BigInt>()
        .map_err(|_| "Invalid Charlie gas limit".to_string())?;
    if gas_limit.is_negative() {
        return Err("Invalid Charlie gas limit".to_string());
    }
    let gas_costs = request
        .gas_costs
        .iter()
        .map(|(word, cost)| {
            cost.parse::<BigInt>()
                .map(|cost| (word.clone(), cost))
                .map_err(|_| format!("Invalid gas cost for {word}"))
        })
        .collect::<Result<HashMap<_, _>, _>>()?;
    let mut vm = Vm {
        rules,
        post_quantum_addresses: false,
        program: &program,
        stack: request
            .stack
            .iter()
            .map(value_from_json)
            .collect::<Result<Vec<_>, _>>()?,
        return_stack: Vec::new(),
        frames: Vec::new(),
        gas_remaining: gas_limit,
        gas_used: BigInt::zero(),
        gas_costs,
        instruction_count: 0,
        limits,
        native_host: None,
    };
    vm.check_stack_values()?;
    if let Some(entry) = &request.entry {
        vm.call(entry)?;
    } else {
        vm.exec_block(&program.top_level)?;
    }
    Ok(CharlieExecuteResult {
        stack: vm
            .stack
            .iter()
            .map(value_to_json)
            .collect::<Result<Vec<_>, _>>()?,
        gas_used: vm.gas_used.to_string(),
        gas_remaining: vm.gas_remaining.to_string(),
        instruction_count: vm.instruction_count,
    })
}

fn tokenize(code: &str) -> Result<Vec<Token>, String> {
    let mut chars = code.char_indices().peekable();
    let mut tokens = Vec::new();
    while let Some((start, ch)) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        if ch == '\\' {
            chars.by_ref().find(|(_, ch)| *ch == '\n');
            continue;
        }
        if ch == '(' {
            if !chars.by_ref().any(|(_, ch)| ch == ')') {
                return Err("Unterminated Charlie comment".to_string());
            }
            continue;
        }
        if ch == '"' {
            let mut value = String::new();
            let mut closed = false;
            while let Some((_, ch)) = chars.next() {
                match ch {
                    '"' => {
                        closed = true;
                        break;
                    }
                    '\\' => {
                        value.push(match chars.next().map(|(_, ch)| ch).unwrap_or('\\') {
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            '"' => '"',
                            '\\' => '\\',
                            other => other,
                        });
                    }
                    ch => value.push(ch),
                }
            }
            if !closed {
                return Err("Unterminated Charlie string".to_string());
            }
            tokens.push(Token::String(value));
            continue;
        }
        while chars.peek().is_some_and(|(_, ch)| !ch.is_whitespace()) {
            chars.next();
        }
        let end = chars.peek().map_or(code.len(), |(index, _)| *index);
        tokens.push(Token::Word(code[start..end].to_owned()));
    }
    Ok(tokens)
}

fn compile(code: &str, rules: CharlieRules) -> Result<Program, String> {
    let tokens = tokenize(code)?;
    let mut parser = Parser {
        rules,
        tokens: tokens.into_iter(),
        nesting: 0,
    };
    let mut definitions = BTreeMap::new();
    let mut top_level = Vec::new();
    while !parser.done() {
        if parser.peek_word(":") {
            parser.next();
            let name = parser.expect_word("definition name")?;
            let params = parser.parse_locals_if_present()?;
            let body = parser.parse_block(&[";"])?;
            parser.expect_exact(";")?;
            // Charlie's dictionary permits redefinition; the latest word wins.
            definitions.insert(name, Definition { params, body });
        } else {
            top_level.push(parser.parse_instruction()?);
        }
    }
    Ok(Program {
        definitions: definitions.into_iter().collect(),
        top_level,
    })
}

struct Parser {
    rules: CharlieRules,
    tokens: std::vec::IntoIter<Token>,
    nesting: usize,
}

impl Parser {
    const MAX_CONTROL_NESTING: usize = 128;

    fn done(&self) -> bool {
        self.tokens.as_slice().is_empty()
    }

    fn next(&mut self) -> Option<Token> {
        self.tokens.next()
    }

    fn peek_word(&self, expected: &str) -> bool {
        matches!(self.tokens.as_slice().first(), Some(Token::Word(word)) if word == expected)
    }

    fn expect_word(&mut self, label: &str) -> Result<String, String> {
        match self.next() {
            Some(Token::Word(word)) => Ok(word),
            _ => Err(format!("Expected Charlie {label}")),
        }
    }

    fn expect_exact(&mut self, expected: &str) -> Result<(), String> {
        let actual = self.expect_word(expected)?;
        if actual == expected {
            Ok(())
        } else {
            Err(format!("Expected Charlie {expected}, found {actual}"))
        }
    }

    fn parse_locals_if_present(&mut self) -> Result<Vec<String>, String> {
        if !self.peek_word("{") {
            return Ok(Vec::new());
        }
        self.next();
        let mut params = Vec::new();
        let mut outputs = false;
        loop {
            let word = self.expect_word("local declaration")?;
            match word.as_str() {
                "}" => break,
                "--" => outputs = true,
                _ if !outputs => params.push(word),
                _ => {}
            }
        }
        Ok(params)
    }

    fn parse_block(&mut self, stops: &[&str]) -> Result<Vec<Instr>, String> {
        let mut block = Vec::new();
        while !self.done() {
            if stops.iter().any(|stop| self.peek_word(stop)) {
                return Ok(block);
            }
            block.push(self.parse_instruction()?);
        }
        Err(format!(
            "Unterminated Charlie block; expected {}",
            stops.join(" or ")
        ))
    }

    fn parse_nested_block(&mut self, stops: &[&str]) -> Result<Vec<Instr>, String> {
        if self.nesting >= Self::MAX_CONTROL_NESTING {
            return Err(format!(
                "Charlie control nesting exceeds limit {}",
                Self::MAX_CONTROL_NESTING
            ));
        }
        self.nesting += 1;
        let result = self.parse_block(stops);
        self.nesting -= 1;
        result
    }

    fn parse_instruction(&mut self) -> Result<Instr, String> {
        match self.next() {
            Some(Token::String(value)) => Ok(Instr::Push(Literal::String(value))),
            Some(Token::Word(word)) => match word.as_str() {
                "if" => {
                    let then_block = self.parse_nested_block(&["else", "then"])?;
                    let else_block = if self.peek_word("else") {
                        self.next();
                        self.parse_nested_block(&["then"])?
                    } else {
                        Vec::new()
                    };
                    self.expect_exact("then")?;
                    Ok(Instr::If(then_block, else_block))
                }
                "begin" => {
                    let condition_or_body =
                        self.parse_nested_block(&["until", "again", "while"])?;
                    if self.peek_word("until") {
                        self.next();
                        Ok(Instr::BeginUntil(condition_or_body))
                    } else if self.peek_word("again") {
                        self.next();
                        Ok(Instr::BeginAgain(condition_or_body))
                    } else {
                        self.next();
                        let body = self.parse_nested_block(&["repeat"])?;
                        self.expect_exact("repeat")?;
                        Ok(Instr::BeginWhile(condition_or_body, body))
                    }
                }
                "case/" => self.parse_case(),
                "{" => {
                    let mut locals = Vec::new();
                    let mut outputs = false;
                    loop {
                        let local = self.expect_word("local declaration")?;
                        match local.as_str() {
                            "}" => break,
                            "--" => outputs = true,
                            _ if !outputs => locals.push(local),
                            _ => {}
                        }
                    }
                    Ok(Instr::BindLocals(locals))
                }
                "set>" => Ok(Instr::SetLocal(self.expect_word("local name")?)),
                "exit" => Ok(Instr::Exit),
                "}" | "--" | ";" | "else" | "then" | "until" | "again" | "while" | "repeat"
                | "of" | "endof" | "default" | "/case" => {
                    Err(format!("Unexpected Charlie control word: {word}"))
                }
                _ => self.rules.parse_word(word),
            },
            None => Err("Unexpected end of Charlie source".to_string()),
        }
    }

    fn parse_case(&mut self) -> Result<Instr, String> {
        let mut clauses = Vec::new();
        let mut default = Vec::new();
        while !self.done() && !self.peek_word("/case") {
            if self.peek_word("default") {
                self.next();
                default = self.parse_nested_block(&["/case"])?;
                break;
            }
            let is_literal_clause = matches!(
                (self.tokens.as_slice().first(), self.tokens.as_slice().get(1)),
                (Some(Token::String(_)), Some(Token::Word(word))) if word == "of"
            ) || matches!(
                (self.tokens.as_slice().first(), self.tokens.as_slice().get(1)),
                (Some(Token::Word(value)), Some(Token::Word(word)))
                    if word == "of" && parse_literal(value).is_some()
            );
            if !is_literal_clause {
                default = self.parse_nested_block(&["/case"])?;
                break;
            }
            let match_value = match self.next() {
                Some(Token::String(value)) => Literal::String(value),
                Some(Token::Word(word)) => parse_literal(&word).expect("literal checked above"),
                None => return Err("Unterminated Charlie case".to_string()),
            };
            self.expect_exact("of")?;
            let body = self.parse_nested_block(&["endof"])?;
            self.expect_exact("endof")?;
            clauses.push((match_value, body));
        }
        self.expect_exact("/case")?;
        Ok(Instr::Case(clauses, default))
    }
}

fn parse_literal(word: &str) -> Option<Literal> {
    match word {
        "true" => Some(Literal::Bool(true)),
        "false" => Some(Literal::Bool(false)),
        "null" => Some(Literal::Null),
        _ if word.starts_with("-0x") => {
            BigInt::parse_bytes(&word.as_bytes()[3..], 16).map(|value| Literal::integer(-value))
        }
        _ if word.starts_with("0x") => {
            BigInt::parse_bytes(&word.as_bytes()[2..], 16).map(Literal::integer)
        }
        _ => word.parse::<BigInt>().ok().map(Literal::integer),
    }
}

fn validate_words(program: &Program, rules: CharlieRules) -> Result<(), String> {
    let definitions: BTreeSet<&str> = program
        .definitions
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    for (name, definition) in &program.definitions {
        if block_references_word(&definition.body, name) {
            return Err(format!(
                "{name}: self-recursive contract words are not supported"
            ));
        }
        let mut locals = definition.params.clone();
        collect_locals(&definition.body, &mut locals);
        validate_block_words(&definition.body, &definitions, rules, &locals)
            .map_err(|error| format!("{name}: {error}"))?;
    }
    validate_block_words(&program.top_level, &definitions, rules, &[])
}

fn block_references_word(block: &[Instr], name: &str) -> bool {
    block.iter().any(|instruction| match instruction {
        Instr::Word(word) => word == name,
        Instr::If(left, right) => {
            block_references_word(left, name) || block_references_word(right, name)
        }
        Instr::BeginUntil(body) | Instr::BeginAgain(body) => block_references_word(body, name),
        Instr::BeginWhile(condition, body) => {
            block_references_word(condition, name) || block_references_word(body, name)
        }
        Instr::Case(clauses, default) => {
            clauses
                .iter()
                .any(|(_, body)| block_references_word(body, name))
                || block_references_word(default, name)
        }
        _ => false,
    })
}

fn collect_locals(block: &[Instr], locals: &mut Vec<String>) {
    for instruction in block {
        match instruction {
            Instr::BindLocals(names) => {
                for name in names {
                    if !locals.contains(name) {
                        locals.push(name.clone());
                    }
                }
            }
            Instr::If(left, right) => {
                collect_locals(left, locals);
                collect_locals(right, locals);
            }
            Instr::BeginUntil(body) | Instr::BeginAgain(body) => collect_locals(body, locals),
            Instr::BeginWhile(condition, body) => {
                collect_locals(condition, locals);
                collect_locals(body, locals);
            }
            Instr::Case(clauses, default) => {
                for (_, body) in clauses {
                    collect_locals(body, locals);
                }
                collect_locals(default, locals);
            }
            _ => {}
        }
    }
}

fn validate_block_words(
    block: &[Instr],
    definitions: &BTreeSet<&str>,
    rules: CharlieRules,
    locals: &[String],
) -> Result<(), String> {
    for instruction in block {
        match instruction {
            Instr::Word(word)
                if !definitions.contains(word.as_str())
                    && !rules.allows_builtin_word(word)
                    && !rules.allows_host_word(word)
                    && !locals.iter().any(|local| local == word) =>
            {
                return Err(format!("Unknown word: {word}"));
            }
            Instr::SetLocal(local) if !locals.iter().any(|entry| entry == local) => {
                // Locals can be introduced by an earlier in-body `{ ... }`.
                // Precise lexical validation is performed while compiling the
                // definition in TypeScript; Rust validates the target at run time.
                let _ = local;
            }
            Instr::If(left, right) => {
                validate_block_words(left, definitions, rules, locals)?;
                validate_block_words(right, definitions, rules, locals)?;
            }
            Instr::BeginUntil(body) | Instr::BeginAgain(body) => {
                validate_block_words(body, definitions, rules, locals)?;
            }
            Instr::BeginWhile(condition, body) => {
                validate_block_words(condition, definitions, rules, locals)?;
                validate_block_words(body, definitions, rules, locals)?;
            }
            Instr::Case(clauses, default) => {
                for (_, body) in clauses {
                    validate_block_words(body, definitions, rules, locals)?;
                }
                validate_block_words(default, definitions, rules, locals)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_metadata(
    block: &[Instr],
    rules: CharlieRules,
    hosts: &mut BTreeSet<String>,
    count: &mut usize,
) {
    for instruction in block {
        *count += 1;
        match instruction {
            Instr::Word(word) if rules.allows_host_word(word) => {
                hosts.insert(word.clone());
            }
            Instr::If(left, right) => {
                collect_metadata(left, rules, hosts, count);
                collect_metadata(right, rules, hosts, count);
            }
            Instr::BeginUntil(body) | Instr::BeginAgain(body) => {
                collect_metadata(body, rules, hosts, count);
            }
            Instr::BeginWhile(condition, body) => {
                collect_metadata(condition, rules, hosts, count);
                collect_metadata(body, rules, hosts, count);
            }
            Instr::Case(clauses, default) => {
                for (_, body) in clauses {
                    collect_metadata(body, rules, hosts, count);
                }
                collect_metadata(default, rules, hosts, count);
            }
            _ => {}
        }
    }
}

struct Frame {
    locals: HashMap<String, Value>,
    exited: bool,
}

struct Vm<'a> {
    rules: CharlieRules,
    post_quantum_addresses: bool,
    program: &'a Program,
    stack: Vec<Value>,
    return_stack: Vec<Value>,
    frames: Vec<Frame>,
    gas_remaining: BigInt,
    gas_used: BigInt,
    gas_costs: HashMap<String, BigInt>,
    instruction_count: u64,
    limits: CharlieLimits,
    native_host: Option<&'a mut dyn CharlieHost>,
}

impl Vm<'_> {
    fn memory_cells(&self) -> Result<usize, String> {
        let mut scan = MemoryScan::default();
        for value in &self.stack {
            scan_value(value, &self.limits, &mut scan, 0)?;
        }
        for value in &self.return_stack {
            scan_value(value, &self.limits, &mut scan, 0)?;
        }
        for frame in &self.frames {
            scan.add(1, self.limits.max_memory_cells)?;
            for (name, value) in &frame.locals {
                scan.add(
                    1_usize.saturating_add(bytes_to_cells(name.len())),
                    self.limits.max_memory_cells,
                )?;
                scan_value(value, &self.limits, &mut scan, 0)?;
            }
        }
        Ok(scan.cells)
    }

    fn ensure_memory_limit(&self) -> Result<(), String> {
        self.memory_cells()?;
        Ok(())
    }

    fn ensure_memory_headroom(&self, additional: usize) -> Result<(), String> {
        if self
            .memory_cells()?
            .checked_add(additional)
            .is_none_or(|cells| cells > self.limits.max_memory_cells)
        {
            return Err("Memory cell limit exceeded".to_string());
        }
        Ok(())
    }

    fn current_frame_exited(&self) -> bool {
        self.frames.last().is_some_and(|frame| frame.exited)
    }

    fn exec_block(&mut self, block: &[Instr]) -> Result<(), String> {
        for instruction in block {
            if self.current_frame_exited() {
                break;
            }
            self.tick(instruction_name(instruction))?;
            match instruction {
                Instr::Push(value) => self.push(value.runtime_value())?,
                Instr::Word(word) => self.exec_word(word)?,
                Instr::SetLocal(name) => {
                    let value = self.pop()?;
                    let frame = self
                        .frames
                        .last_mut()
                        .ok_or_else(|| "set> used outside a definition".to_string())?;
                    if !frame.locals.contains_key(name) {
                        return Err(format!("Unknown local: {name}"));
                    }
                    frame.locals.insert(name.clone(), value);
                }
                Instr::BindLocals(names) => {
                    let mut values = Vec::with_capacity(names.len());
                    for _ in names {
                        values.push(self.pop()?);
                    }
                    let frame = self
                        .frames
                        .last_mut()
                        .ok_or_else(|| "local declaration used outside a definition".to_string())?;
                    for (name, value) in names.iter().rev().zip(values) {
                        frame.locals.insert(name.clone(), value);
                    }
                }
                Instr::If(then_block, else_block) => {
                    if truthy(&self.pop()?) {
                        self.exec_block(then_block)?;
                    } else {
                        self.exec_block(else_block)?;
                    }
                }
                Instr::BeginUntil(body) => loop {
                    self.tick("until")?;
                    self.exec_block(body)?;
                    if self.current_frame_exited() || truthy(&self.pop()?) {
                        break;
                    }
                },
                Instr::BeginAgain(body) => loop {
                    self.tick("again")?;
                    self.exec_block(body)?;
                    if self.current_frame_exited() {
                        break;
                    }
                },
                Instr::BeginWhile(condition, body) => loop {
                    self.tick("while")?;
                    self.exec_block(condition)?;
                    if self.current_frame_exited() || !truthy(&self.pop()?) {
                        break;
                    }
                    self.exec_block(body)?;
                    if self.current_frame_exited() {
                        break;
                    }
                },
                Instr::Case(clauses, default) => {
                    let selector = self.peek(0)?.clone();
                    let mut matched = false;
                    for (expected, body) in clauses {
                        if expected.matches_value(&selector) {
                            self.pop()?;
                            self.exec_block(body)?;
                            matched = true;
                            break;
                        }
                    }
                    if !matched {
                        self.exec_block(default)?;
                    }
                }
                Instr::Exit => {
                    if let Some(frame) = self.frames.last_mut() {
                        frame.exited = true;
                    } else {
                        return Ok(());
                    }
                }
            }
            self.ensure_memory_limit()?;
        }
        Ok(())
    }

    fn call(&mut self, name: &str) -> Result<(), String> {
        let definition = self
            .program
            .definition(name)
            .ok_or_else(|| format!("Unknown word: {name}"))?;
        if self.frames.len() >= self.limits.max_return_stack_depth {
            return Err("RS overflow".to_string());
        }
        let mut locals = HashMap::new();
        for param in definition.params.iter().rev() {
            locals.insert(param.clone(), self.pop()?);
        }
        self.frames.push(Frame {
            locals,
            exited: false,
        });
        if let Err(error) = self.ensure_memory_limit() {
            self.frames.pop();
            return Err(error);
        }
        let result = self.exec_block(&definition.body);
        self.frames.pop();
        result
    }

    fn exec_word(&mut self, word: &str) -> Result<(), String> {
        if let Some(value) = self
            .frames
            .last()
            .and_then(|frame| frame.locals.get(word))
            .cloned()
        {
            return self.push(value);
        }
        if self.program.definition(word).is_some() {
            return self.call(word);
        }
        if is_host_word(word) {
            if !self.rules.allows_host_word(word) {
                return Err(format!("Unknown word: {word}"));
            }
            self.charge_native_word(word)?;
            if self.native_host.is_some() {
                let request = self.host_request(word)?;
                let gas_remaining = self
                    .gas_remaining
                    .to_u64()
                    .ok_or_else(|| "Charlie gas exceeds u64".to_string())?;
                let outcome = self
                    .native_host
                    .as_deref_mut()
                    .expect("native host was checked")
                    .call(request, gas_remaining)?;
                self.charge_gas(BigInt::from(outcome.gas_used))?;
                return self.apply_native_host_outcome(word, outcome.value);
            }
            return Err(format!(
                "Charlie host word requires a host capability: {word}"
            ));
        }
        if !self.rules.allows_builtin_word(word) {
            return Err(format!("Unknown word: {word}"));
        }
        self.charge_native_word(word)?;
        match word {
            #[cfg(test)]
            "nu-test-builtin" => self.push(Value::Bool(true)),
            "true" => self.push(Value::Bool(true)),
            "false" => self.push(Value::Bool(false)),
            "null" => self.push(Value::Null),
            "drop" => {
                self.pop()?;
                Ok(())
            }
            "dup" => self.push(self.peek(0)?.clone()),
            "?dup" => {
                let value = self.peek(0)?.clone();
                if truthy(&value) {
                    self.push(value)?;
                }
                Ok(())
            }
            "swap" => {
                self.require_stack(2)?;
                let len = self.stack.len();
                self.stack.swap(len - 1, len - 2);
                Ok(())
            }
            "nip" => {
                let top = self.pop()?;
                self.pop()?;
                self.push(top)
            }
            "tuck" => {
                let b = self.pop()?;
                let a = self.pop()?;
                self.push(b.clone())?;
                self.push(a)?;
                self.push(b)
            }
            "over" => self.push(self.peek(1)?.clone()),
            "rot" => self.rotate_left(3),
            "-rot" => self.rotate_right(3),
            "2dup" => {
                let a = self.peek(1)?.clone();
                let b = self.peek(0)?.clone();
                self.push(a)?;
                self.push(b)
            }
            "2drop" => {
                self.pop()?;
                self.pop()?;
                Ok(())
            }
            "2swap" => {
                self.require_stack(4)?;
                let len = self.stack.len();
                self.stack[len - 4..].rotate_left(2);
                Ok(())
            }
            "2over" => {
                self.require_stack(4)?;
                let len = self.stack.len();
                let a = self.stack[len - 4].clone();
                let b = self.stack[len - 3].clone();
                self.push(a)?;
                self.push(b)
            }
            "3dup" => self.duplicate(3),
            "4dup" => self.duplicate(4),
            "pick" => {
                let offset = self.pop_int()?.to_usize().ok_or("Invalid stack index")?;
                self.push(self.peek(offset)?.clone())
            }
            ">r" => {
                let value = self.pop()?;
                self.push_return(value)
            }
            "r>" => {
                let value = self.return_stack.pop().ok_or("RS underflow")?;
                self.push(value)
            }
            "r@" => self.push(self.return_stack.last().cloned().ok_or("RS underflow")?),
            "@r" => {
                let value = self.peek(0)?.clone();
                self.push_return(value)
            }
            "rdrop" => {
                self.return_stack.pop().ok_or("RS underflow")?;
                Ok(())
            }
            "rdup" => {
                let value = self.return_stack.last().cloned().ok_or("RS underflow")?;
                self.push_return(value)
            }
            "rswap" => {
                if self.return_stack.len() < 2 {
                    return Err("RS underflow".to_string());
                }
                let len = self.return_stack.len();
                self.return_stack.swap(len - 1, len - 2);
                Ok(())
            }
            "2>r" => {
                self.ensure_return_capacity(2)?;
                let b = self.pop()?;
                let a = self.pop()?;
                self.push_return(a)?;
                self.push_return(b)
            }
            "2r>" => {
                if self.return_stack.len() < 2 {
                    return Err("RS underflow".to_string());
                }
                let b = self.return_stack.pop().unwrap();
                let a = self.return_stack.pop().unwrap();
                self.push(a)?;
                self.push(b)
            }
            "+" | "-" | "*" | "/" | "mod" | "min" | "max" => self.binary_numeric(word),
            "1+" | "1-" => {
                let value = self.pop_int()?;
                self.push_int(if word == "1+" {
                    value + BigInt::one()
                } else {
                    value - BigInt::one()
                })
            }
            "integer-fits?" => {
                let signed = match self.pop()? {
                    Value::Bool(value) => value,
                    _ => return Err("integer-fits? requires a boolean signed flag".to_string()),
                };
                let width = match self.pop()? {
                    Value::Int(value) => value,
                    _ => return Err("integer-fits? requires an integer width".to_string()),
                }
                .to_u64()
                .filter(|width| (1..=65536).contains(width))
                .ok_or("integer-fits? width must be between 1 and 65536")?;
                let value = match self.pop()? {
                    Value::Int(value) => value,
                    _ => return Err("integer-fits? requires an integer value".to_string()),
                };
                self.charge_size(bigint_bits(&value), 8)?;
                let fits = if signed {
                    if value.is_negative() {
                        (-value - BigInt::one()).bits() < width
                    } else {
                        value.bits() < width
                    }
                } else {
                    !value.is_negative() && value.bits() <= width
                };
                self.push(Value::Bool(fits))
            }
            "sqrt" => {
                let value = self.pop_int()?;
                if value.is_negative() {
                    return Err("sqrt requires a non-negative number".to_string());
                }
                self.charge_size(bigint_bits(&value), 8)?;
                self.push_int(value.sqrt())
            }
            "pow" => {
                let exponent = self.pop_int()?;
                let base = self.pop_int()?;
                if exponent.is_negative() {
                    return Err("pow does not support negative BigInt exponents".to_string());
                }
                let exponent_u64 = exponent.to_u64().ok_or("pow exponent exceeds maximum")?;
                if exponent_u64 > self.limits.max_pow_exponent {
                    return Err("pow exponent exceeds maximum".to_string());
                }
                let result_bits =
                    if exponent_u64 == 0 || base.is_zero() || base.abs() == BigInt::one() {
                        1
                    } else {
                        bigint_bits(&base)
                            .checked_mul(
                                usize::try_from(exponent_u64)
                                    .map_err(|_| "pow exponent exceeds maximum")?,
                            )
                            .ok_or("pow result exceeds maximum bit length")?
                    };
                if result_bits > self.limits.max_big_int_bits {
                    return Err("pow result exceeds maximum bit length".to_string());
                }
                let exponent_usize =
                    usize::try_from(exponent_u64).map_err(|_| "pow exponent exceeds maximum")?;
                let work = bigint_bits(&base).saturating_mul(exponent_usize.saturating_add(1));
                self.charge_size(work, 8)?;
                let exponent_u32 =
                    u32::try_from(exponent_u64).map_err(|_| "pow exponent exceeds maximum")?;
                self.push_int(base.pow(exponent_u32))
            }
            "bit-and" | "bit-or" | "bit-xor" | "<<" | ">>" => {
                let b = self.pop_int()?;
                let a = self.pop_int()?;
                let shift = if matches!(word, "<<" | ">>") {
                    let shift = b.to_usize().ok_or("Invalid shift count")?;
                    if shift > self.limits.max_big_int_bits {
                        return Err("shift count exceeds maximum".to_string());
                    }
                    Some(shift)
                } else {
                    None
                };
                let result = match word {
                    "bit-and" => a & b,
                    "bit-or" => a | b,
                    "bit-xor" => a ^ b,
                    "<<" => {
                        let shift = shift.expect("shift count is available");
                        if !a.is_zero()
                            && bigint_bits(&a)
                                .checked_add(shift)
                                .is_none_or(|bits| bits > self.limits.max_big_int_bits)
                        {
                            return Err("shift result exceeds maximum bit length".to_string());
                        }
                        a << shift
                    }
                    ">>" => a >> shift.expect("shift count is available"),
                    _ => unreachable!(),
                };
                self.push_int(result)
            }
            ">>>" => Err(">>> is not supported for BigInt values".to_string()),
            "=" | "not=" => {
                let b = self.pop()?;
                let a = self.pop()?;
                let equal = value_equal(&a, &b);
                self.push(Value::Bool(if word == "=" { equal } else { !equal }))
            }
            "<" | ">" | "<=" | ">=" => {
                let b = self.pop_int()?;
                let a = self.pop_int()?;
                self.push(Value::Bool(match word {
                    "<" => a < b,
                    ">" => a > b,
                    "<=" => a <= b,
                    ">=" => a >= b,
                    _ => unreachable!(),
                }))
            }
            "and" | "or" => {
                let b = truthy(&self.pop()?);
                let a = truthy(&self.pop()?);
                self.push(Value::Bool(if word == "and" { a && b } else { a || b }))
            }
            "not" => {
                let value = self.pop()?;
                self.push(Value::Bool(!truthy(&value)))
            }
            "zero?" | "pos?" | "neg?" => {
                let value = self.pop_int()?;
                self.push(Value::Bool(match word {
                    "zero?" => value.is_zero(),
                    "pos?" => value.is_positive(),
                    "neg?" => value.is_negative(),
                    _ => unreachable!(),
                }))
            }
            "null?" => {
                let value = self.pop()?;
                self.push(Value::Bool(matches!(value, Value::Null)))
            }
            "require" => {
                let message = value_string(&self.pop()?);
                let condition = self.pop()?;
                if truthy(&condition) {
                    Ok(())
                } else {
                    Err(message)
                }
            }
            "typeof" => {
                let value = self.pop()?;
                self.push(Value::String(value_typeof(&value).to_string()))
            }
            "value-record" => self.push(Value::Record(Rc::new(RefCell::new(BTreeMap::new())))),
            "value-list" => self.push(Value::List(Rc::new(RefCell::new(Vec::new())))),
            "value@" => self.value_read(false),
            "value-index@" => self.value_read(true),
            "value!" => self.value_write(),
            "value-delete" => self.value_delete(),
            "value-push" => self.value_push(),
            "value-length" => self.value_length(),
            "value-keys" => self.value_keys(),
            "value-includes?" => self.value_includes(),
            "value-record?" => {
                let value = self.pop()?;
                self.push(Value::Bool(matches!(value, Value::Record(_))))
            }
            "value-list?" => {
                let value = self.pop()?;
                self.push(Value::Bool(matches!(value, Value::List(_))))
            }
            "string-starts-with?" | "string-contains?" | "string-concat" => {
                let b = value_string(&self.pop()?);
                let a = value_string(&self.pop()?);
                self.charge_size(a.len().saturating_add(b.len()), 32)?;
                match word {
                    "string-starts-with?" => self.push(Value::Bool(a.starts_with(&b))),
                    "string-contains?" => self.push(Value::Bool(a.contains(&b))),
                    "string-concat" => self.push(Value::String(format!("{a}{b}"))),
                    _ => unreachable!(),
                }
            }
            "canonical-name?" => {
                let value = value_string(&self.pop()?);
                self.charge_size(value.len(), 32)?;
                self.push(Value::Bool(is_canonical_name(&value)))
            }
            "typed-hash" => self.typed_hash(),
            "bytes-sha256" | "bytes-keccak256" | "utf8-to-hex" | "hex-to-utf8"
            | "base64-to-hex" | "hex-to-base64" => self.binary_primitive(word),
            "keccak256" => {
                let value = value_string(&self.pop()?);
                self.charge_size(value.len(), 32)?;
                let mut hasher = Keccak::v256();
                hasher.update(value.as_bytes());
                let mut output = [0u8; 32];
                hasher.finalize(&mut output);
                self.push(Value::String(hex(&output)))
            }
            "ecrecover" => {
                let signature = value_string(&self.pop()?);
                let message = value_string(&self.pop()?);
                self.charge_size(message.len(), 32)?;
                let address = recover_address(&message, &signature);
                self.push(address.map_or(Value::Null, Value::String))
            }
            "base64-decode" => {
                let encoded = value_string(&self.pop()?);
                self.charge_size(
                    encoded
                        .len()
                        .saturating_add(encoded.len().saturating_mul(3) / 4),
                    32,
                )?;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|error| error.to_string())?;
                let decoded = String::from_utf8_lossy(&bytes).into_owned();
                self.push(Value::String(decoded))
            }
            "hex-decode" => {
                let encoded = value_string(&self.pop()?);
                self.charge_size(encoded.len().saturating_add(encoded.len() / 2), 32)?;
                let encoded = encoded.strip_prefix("0x").unwrap_or(&encoded);
                if !encoded.len().is_multiple_of(2)
                    || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err("Invalid hex string".to_string());
                }
                let bytes = (0..encoded.len())
                    .step_by(2)
                    .map(|index| u8::from_str_radix(&encoded[index..index + 2], 16).unwrap())
                    .collect::<Vec<_>>();
                self.push(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
            }
            "address-valid?" => {
                let address = value_string(&self.pop()?);
                let valid = if self.post_quantum_addresses {
                    crate::address::decode_pq_address(&address).is_some()
                } else {
                    address.len() == 42
                        && address.starts_with("0x")
                        && address[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
                };
                self.push(Value::Bool(valid))
            }
            "canonical-address?" => {
                let address = value_string(&self.pop()?);
                let valid = if self.post_quantum_addresses {
                    crate::address::decode_pq_address(&address).is_some()
                } else {
                    is_canonical_address(&address)
                };
                self.push(Value::Bool(valid))
            }
            "account-address?" => {
                let address = value_string(&self.pop()?);
                let valid = if self.post_quantum_addresses {
                    matches!(
                        crate::address::decode_pq_address(&address),
                        Some((crate::address::PqAddressKind::Account, _))
                    )
                } else {
                    is_account_address(&address)
                };
                self.push(Value::Bool(valid))
            }
            "contract-address?" => {
                let address = value_string(&self.pop()?);
                let valid = if self.post_quantum_addresses {
                    matches!(
                        crate::address::decode_pq_address(&address),
                        Some((crate::address::PqAddressKind::Contract, _))
                    )
                } else {
                    is_contract_address(&address)
                };
                self.push(Value::Bool(valid))
            }
            "file-cid?" => {
                let cid = value_string(&self.pop()?);
                self.charge_size(cid.len(), 32)?;
                self.push(Value::Bool(canonical_file_cid_valid(&cid)))
            }
            "service-target?" => {
                let target = value_string(&self.pop()?);
                self.charge_size(target.len(), 32)?;
                self.push(Value::Bool(is_service_target(&target)))
            }
            _ => Err(format!("Unknown word: {word}")),
        }
    }

    fn check_string_length(&self, length: usize) -> Result<(), String> {
        if length > self.limits.max_string_chars
            || length > crate::contract_value::MAX_CONTRACT_TEXT_BYTES
        {
            return Err("String length limit exceeded".into());
        }
        Ok(())
    }

    fn binary_primitive(&mut self, word: &str) -> Result<(), String> {
        let Value::String(input) = self.pop()? else {
            return Err(format!("{word} expects a string argument"));
        };
        let output_length = match word {
            "bytes-sha256" | "bytes-keccak256" => Some(64),
            "utf8-to-hex" => input.len().checked_mul(2),
            "hex-to-utf8" => Some(input.len() / 2),
            "base64-to-hex" => {
                // A constant-time upper bound before validating/decoding. Valid
                // padded input has an exact decoded length from its last bytes.
                let padding =
                    usize::from(input.ends_with('=')) + usize::from(input.ends_with("=="));
                input
                    .len()
                    .div_ceil(4)
                    .checked_mul(3)
                    .and_then(|length| length.checked_sub(padding))
                    .and_then(|length| length.checked_mul(2))
            }
            "hex-to-base64" => (input.len() / 2).div_ceil(3).checked_mul(4),
            _ => unreachable!(),
        }
        .ok_or_else(|| "Byte encoding length overflow".to_string())?;
        self.charge_size(input.len().saturating_add(output_length), 32)?;
        self.check_string_length(input.len())?;
        self.check_string_length(output_length)?;
        self.ensure_memory_headroom(
            1 + bytes_to_cells(input.len().saturating_add(output_length.saturating_mul(2))),
        )?;
        let output = match word {
            "utf8-to-hex" => hex::encode(input.as_bytes()),
            "base64-to-hex" => hex::encode(typed_data::decode_base64(&input)?),
            _ => {
                let bytes = typed_data::decode_hex(&input)?;
                match word {
                    "bytes-sha256" => typed_data::bytes_sha256(&bytes),
                    "bytes-keccak256" => typed_data::bytes_keccak256(&bytes),
                    "hex-to-utf8" => String::from_utf8(bytes)
                        .map_err(|_| "Hex bytes are not valid UTF-8".to_string())?,
                    "hex-to-base64" => base64::engine::general_purpose::STANDARD.encode(bytes),
                    _ => unreachable!(),
                }
            }
        };
        self.push(Value::String(output))
    }

    fn typed_hash(&mut self) -> Result<(), String> {
        self.require_stack(2)?;
        let value = self.pop()?;
        let Value::String(domain) = self.pop()? else {
            return Err("typed-hash expects a string domain".into());
        };
        // CBOR record/tag overhead, two text keys and the tagged domain value.
        // Preflight counts only; ContractValue remains the sole byte encoder.
        let mut encoded = 18 + cbor_header_len(domain.len()) + domain.len();
        self.charge_size(encoded.saturating_add(64), 32)?;
        typed_data::validate_domain(&domain)?;
        self.check_string_length(domain.len())?;
        self.check_string_length(64)?;
        self.measure_typed_value(&value, 1, &mut encoded, &mut HashSet::new())?;
        self.ensure_memory_headroom(
            1 + bytes_to_cells(encoded.saturating_mul(3).saturating_add(64)),
        )?;
        let frozen = value_to_contract_value(&value)?;
        let bytes = typed_data::canonical_typed_data_bytes(&domain, &frozen)?;
        debug_assert_eq!(bytes.len(), encoded);
        self.push(Value::String(typed_data::hash_typed_data_bytes(&bytes)))
    }

    fn typed_add_bytes(&mut self, encoded: &mut usize, additional: usize) -> Result<(), String> {
        let next = encoded
            .checked_add(additional)
            .ok_or_else(|| "Typed hash canonical length overflow".to_string())?;
        // Include the result in the proportional charge, retaining work charged
        // on invalid/over-limit values. Charge before traversing/copying bytes.
        let old_gas = encoded.saturating_add(64).div_ceil(32);
        let next_gas = next.saturating_add(64).div_ceil(32);
        self.charge_gas(BigInt::from(next_gas - old_gas))?;
        if next > MAX_TYPED_DATA_BYTES {
            return Err("Typed hash canonical value exceeds 64 KiB".into());
        }
        *encoded = next;
        Ok(())
    }

    fn measure_typed_value(
        &mut self,
        value: &Value,
        depth: usize,
        encoded: &mut usize,
        visiting: &mut HashSet<ContainerId>,
    ) -> Result<(), String> {
        // Shared containers are deliberately counted at each occurrence: the
        // canonical tree expands aliases. One gas per visited value bounds this
        // traversal even when most leaves encode to only two bytes.
        self.charge_gas(BigInt::one())?;
        if depth > crate::contract_value::MAX_CONTRACT_VALUE_DEPTH {
            return Err("Contract value depth limit exceeded".into());
        }
        match value {
            Value::Null => self.typed_add_bytes(encoded, 2),
            Value::Bool(_) => self.typed_add_bytes(encoded, 3),
            Value::Int(value) => {
                let length = value.bits().div_ceil(8) as usize;
                self.typed_add_bytes(encoded, 3 + cbor_header_len(length) + length)
            }
            Value::String(value) => {
                self.typed_add_bytes(encoded, 2 + cbor_header_len(value.len()) + value.len())?;
                self.check_string_length(value.len())
            }
            Value::List(values) => {
                let borrowed = values
                    .try_borrow()
                    .map_err(|_| "Cyclic Charlie value is not allowed")?;
                self.typed_add_bytes(encoded, 2 + cbor_header_len(borrowed.len()))?;
                let id = ContainerId::List(Rc::as_ptr(values) as usize);
                if !visiting.insert(id) {
                    return Err("Cyclic Charlie value is not allowed".into());
                }
                for child in borrowed.iter() {
                    self.measure_typed_value(child, depth + 1, encoded, visiting)?;
                }
                visiting.remove(&id);
                Ok(())
            }
            Value::Record(values) => {
                let borrowed = values
                    .try_borrow()
                    .map_err(|_| "Cyclic Charlie value is not allowed")?;
                self.typed_add_bytes(encoded, 2 + cbor_header_len(borrowed.len()))?;
                let id = ContainerId::Record(Rc::as_ptr(values) as usize);
                if !visiting.insert(id) {
                    return Err("Cyclic Charlie value is not allowed".into());
                }
                for (key, child) in borrowed.iter() {
                    self.typed_add_bytes(encoded, cbor_header_len(key.len()) + key.len())?;
                    self.check_string_length(key.len())?;
                    self.measure_typed_value(child, depth + 1, encoded, visiting)?;
                }
                visiting.remove(&id);
                Ok(())
            }
        }
    }

    fn charge_native_word(&mut self, word: &str) -> Result<(), String> {
        let surcharge = self.rules.native_word_gas_surcharge(word);
        if surcharge != 0 {
            self.charge_gas(BigInt::from(surcharge))?;
        }
        Ok(())
    }

    fn host_request(&self, word: &str) -> Result<CharlieHostRequest, String> {
        // Check every argument is present before inspecting its type, as the
        // previous collection path did. The original stack stays live until
        // the host succeeds and its gas charge has been accepted.
        self.require_stack(host_stack_effect(word)?.0)?;
        let string = |offset| match self.peek(offset)? {
            Value::String(value) => Ok(value.clone()),
            _ => Err(format!("{word} expects a string argument")),
        };
        let value = |offset| self.peek(offset).cloned().map(CharlieValue);
        match word {
            #[cfg(test)]
            "nu-test-host@" => Ok(CharlieHostRequest::TestFuture),
            "verify-sig" => Ok(CharlieHostRequest::VerifySignature {
                claimed_address: string(2)?,
                signature: string(1)?,
                message: string(0)?,
            }),
            "get-balance" => Ok(CharlieHostRequest::NativeBalance {
                address: string(0)?,
            }),
            "load-storage" => Ok(CharlieHostRequest::StorageGet {
                account: Some(string(1)?),
                slot: string(0)?,
            }),
            "storage@" => Ok(CharlieHostRequest::StorageGet {
                account: None,
                slot: string(0)?,
            }),
            "storage-scan@" => {
                let prefix = string(2)?;
                let after = match self.peek(1)? {
                    Value::Null => None,
                    Value::String(value) => Some(value.clone()),
                    _ => return Err("storage-scan@ expects a null or string cursor".to_string()),
                };
                let limit = match self.peek(0)? {
                    Value::Int(value) => value.to_usize().filter(|limit| (1..=256).contains(limit)),
                    _ => None,
                }
                .ok_or_else(|| {
                    "storage-scan@ expects an integer limit from 1 to 256".to_string()
                })?;
                Ok(CharlieHostRequest::StorageScan {
                    prefix,
                    after,
                    limit,
                })
            }
            "store-storage" => Ok(CharlieHostRequest::StorageSet {
                value: value(1)?,
                slot: string(0)?,
            }),
            "delete-storage" => Ok(CharlieHostRequest::StorageDelete { slot: string(0)? }),
            "contract-throw" => Ok(CharlieHostRequest::Throw {
                message: string(0)?,
            }),
            "msg-sender@" => Ok(CharlieHostRequest::MessageSender),
            "tx-origin@" => Ok(CharlieHostRequest::TransactionOrigin),
            "top-level-caller@" => Ok(CharlieHostRequest::TopLevelCaller),
            "msg-value@" => Ok(CharlieHostRequest::MessageValue),
            "msg-data@" => Ok(CharlieHostRequest::MessageData),
            "msg@" => Ok(CharlieHostRequest::MessageField { key: string(0)? }),
            "contract-address@" => Ok(CharlieHostRequest::ContractAddress),
            "tx-id@" => Ok(CharlieHostRequest::TransactionId),
            "chain-id@" => Ok(CharlieHostRequest::ChainId),
            "genesis-hash@" => Ok(CharlieHostRequest::GenesisHash),
            "block-index@" => Ok(CharlieHostRequest::BlockIndex),
            "timestamp-ms@" => Ok(CharlieHostRequest::TimestampMillis),
            "emit-event" => Ok(CharlieHostRequest::EmitEvent {
                name: string(0)?,
                data: value(1)?,
            }),
            "transfer!" => Ok(CharlieHostRequest::NativeTransfer {
                to: string(0)?,
                amount: value(1)?,
            }),
            "contract-call!" => Ok(CharlieHostRequest::ContractCall {
                address: string(0)?,
                method: string(1)?,
                data: value(2)?,
                value: None,
            }),
            "contract-call-value!" => Ok(CharlieHostRequest::ContractCall {
                address: string(1)?,
                method: string(2)?,
                data: value(3)?,
                value: Some(value(0)?),
            }),
            "contract-deploy!" => Ok(CharlieHostRequest::ContractDeploy {
                init_data: value(2)?,
                code: string(1)?,
                salt: string(0)?,
            }),
            "schedule-call!" => Ok(CharlieHostRequest::ScheduleCall {
                address: string(2)?,
                method: string(3)?,
                data: value(4)?,
                delay_blocks: value(1)?,
                gas_limit: value(0)?,
            }),
            "cancel-schedule!" => Ok(CharlieHostRequest::CancelSchedule {
                schedule_id: string(0)?,
            }),
            _ => Err(format!("Unsupported Charlie host word: {word}")),
        }
    }

    fn apply_native_host_outcome(
        &mut self,
        word: &str,
        result: Option<CharlieValue>,
    ) -> Result<(), String> {
        let (pop_count, pushes_result) = host_stack_effect(word)?;
        for _ in 0..pop_count {
            self.pop()?;
        }
        match (pushes_result, result) {
            (true, Some(value)) => self.push(value.0),
            (true, None) => Err(format!("Charlie host returned no value for {word}")),
            (false, None) => Ok(()),
            (false, Some(_)) => Err(format!(
                "Charlie host returned an unexpected value for {word}"
            )),
        }
    }

    fn tick(&mut self, word: &str) -> Result<(), String> {
        self.instruction_count += 1;
        if self.instruction_count > self.limits.max_instructions {
            return Err("Instruction limit exceeded".to_string());
        }
        let cost = self
            .gas_costs
            .get(word)
            .cloned()
            .unwrap_or_else(BigInt::one);
        self.charge_gas(cost)
    }

    fn charge_gas(&mut self, cost: BigInt) -> Result<(), String> {
        if cost > self.gas_remaining {
            self.gas_used += self.gas_remaining.clone();
            self.gas_remaining = BigInt::zero();
            return Err("Out of gas".to_string());
        }
        self.gas_remaining -= cost.clone();
        self.gas_used += cost;
        Ok(())
    }

    fn charge_size(&mut self, units: usize, chunk_size: usize) -> Result<(), String> {
        if units == 0 {
            return Ok(());
        }
        self.charge_gas(BigInt::from(units.div_ceil(chunk_size)))
    }

    fn ensure_return_capacity(&self, additional: usize) -> Result<(), String> {
        if self
            .return_stack
            .len()
            .checked_add(additional)
            .is_none_or(|length| length > self.limits.max_return_stack_depth)
        {
            return Err("RS overflow".to_string());
        }
        Ok(())
    }

    fn push_return(&mut self, value: Value) -> Result<(), String> {
        self.ensure_return_capacity(1)?;
        self.check_value(&value)?;
        self.return_stack.push(value);
        if let Err(error) = self.ensure_memory_limit() {
            self.return_stack.pop();
            return Err(error);
        }
        Ok(())
    }

    fn push(&mut self, value: Value) -> Result<(), String> {
        if self.stack.len() >= self.limits.max_stack_depth {
            return Err("DS overflow".to_string());
        }
        self.check_value(&value)?;
        self.stack.push(value);
        if let Err(error) = self.ensure_memory_limit() {
            self.stack.pop();
            return Err(error);
        }
        Ok(())
    }

    fn pop(&mut self) -> Result<Value, String> {
        self.stack.pop().ok_or_else(|| "DS underflow".to_string())
    }

    fn peek(&self, offset: usize) -> Result<&Value, String> {
        self.stack
            .len()
            .checked_sub(offset)
            .and_then(|remaining| remaining.checked_sub(1))
            .and_then(|index| self.stack.get(index))
            .ok_or_else(|| "DS underflow".to_string())
    }

    fn require_stack(&self, count: usize) -> Result<(), String> {
        if self.stack.len() < count {
            Err("DS underflow".to_string())
        } else {
            Ok(())
        }
    }

    fn pop_int(&mut self) -> Result<BigInt, String> {
        match self.pop()? {
            Value::Int(value) => Ok(value),
            Value::String(value) => value
                .parse()
                .map_err(|_| "Invalid numeric operand: non-numeric string".to_string()),
            Value::Null => Err("Invalid numeric operand: null".to_string()),
            other => Err(format!("Invalid numeric operand: {}", value_typeof(&other))),
        }
    }

    fn push_int(&mut self, value: BigInt) -> Result<(), String> {
        self.push(Value::Int(value))
    }

    fn check_stack_values(&self) -> Result<(), String> {
        if self.stack.len() > self.limits.max_stack_depth {
            return Err("DS overflow".to_string());
        }
        for value in &self.stack {
            self.check_value(value)?;
        }
        self.ensure_memory_limit()
    }

    fn check_value(&self, value: &Value) -> Result<(), String> {
        scan_value(value, &self.limits, &mut MemoryScan::default(), 0)
    }

    fn duplicate(&mut self, count: usize) -> Result<(), String> {
        self.require_stack(count)?;
        let values = self.stack[self.stack.len() - count..].to_vec();
        for value in values {
            self.push(value)?;
        }
        Ok(())
    }

    fn rotate_left(&mut self, count: usize) -> Result<(), String> {
        self.require_stack(count)?;
        let len = self.stack.len();
        self.stack[len - count..].rotate_left(1);
        Ok(())
    }

    fn rotate_right(&mut self, count: usize) -> Result<(), String> {
        self.require_stack(count)?;
        let len = self.stack.len();
        self.stack[len - count..].rotate_right(1);
        Ok(())
    }

    fn binary_numeric(&mut self, word: &str) -> Result<(), String> {
        let b = self.pop_int()?;
        let a = self.pop_int()?;
        let result = match word {
            "+" => a + b,
            "-" => a - b,
            "*" => a * b,
            "/" => {
                if b.is_zero() {
                    return Err("Division by zero".to_string());
                }
                a / b
            }
            "mod" => {
                if b.is_zero() {
                    return Err("Division by zero".to_string());
                }
                a % b
            }
            "min" => a.min(b),
            "max" => a.max(b),
            _ => unreachable!(),
        };
        self.push_int(result)
    }

    fn value_read(&mut self, index_only: bool) -> Result<(), String> {
        let key = self.pop()?;
        let container = self.pop()?;
        let value = match container {
            Value::Record(record) if !index_only => {
                let key = value_string(&key);
                let value = record.borrow().get(&key).cloned().unwrap_or(Value::Null);
                value
            }
            Value::List(list) => {
                let index = value_index(&key)?;
                let value = list.borrow().get(index).cloned().unwrap_or(Value::Null);
                value
            }
            Value::Null => Value::Null,
            _ if index_only => return Err("value-index@ expects a list".to_string()),
            _ => Value::Null,
        };
        self.push(value)
    }

    fn value_write(&mut self) -> Result<(), String> {
        let key = self.pop()?;
        let container = self.pop()?;
        let value = self.pop()?;
        match container {
            Value::Record(record) => {
                let target = ContainerId::Record(Rc::as_ptr(&record) as usize);
                if value_references_container(&value, target)? {
                    return Err("Cyclic Charlie value is not allowed".to_string());
                }
                let key = value_string(&key);
                if !record.borrow().contains_key(&key) {
                    self.ensure_memory_headroom(2_usize.saturating_add(bytes_to_cells(key.len())))?;
                }
                record.borrow_mut().insert(key, value);
                Ok(())
            }
            Value::List(list) => {
                let index = value_index(&key)?;
                let target = ContainerId::List(Rc::as_ptr(&list) as usize);
                if value_references_container(&value, target)? {
                    return Err("Cyclic Charlie value is not allowed".to_string());
                }
                if index >= self.limits.max_array_length {
                    return Err("Contract value list exceeds maximum length".to_string());
                }
                let current_len = list.borrow().len();
                if index >= current_len {
                    self.ensure_memory_headroom(index + 1 - current_len)?;
                }
                let mut list = list.borrow_mut();
                if index >= current_len {
                    list.resize(index + 1, Value::Null);
                }
                list[index] = value;
                Ok(())
            }
            _ => Err("value! requires a record or list".to_string()),
        }
    }

    fn value_push(&mut self) -> Result<(), String> {
        let container = self.pop()?;
        let value = self.pop()?;
        match container {
            Value::List(list) => {
                if list.borrow().len() >= self.limits.max_array_length {
                    return Err("Contract value list exceeds maximum length".to_string());
                }
                let target = ContainerId::List(Rc::as_ptr(&list) as usize);
                if value_references_container(&value, target)? {
                    return Err("Cyclic Charlie value is not allowed".to_string());
                }
                self.ensure_memory_headroom(1)?;
                list.borrow_mut().push(value);
                self.push(Value::List(list))
            }
            _ => Err("value-push requires a list".to_string()),
        }
    }

    fn value_delete(&mut self) -> Result<(), String> {
        let key = self.pop()?;
        let container = self.pop()?;
        match container {
            Value::Record(record) => {
                let key = value_string(&key);
                // Charge lookup/removal work before mutating any shared alias.
                // Removing a field frees storage; assigning null keeps it.
                self.charge_size(key.len(), 32)?;
                record.borrow_mut().remove(&key);
                self.push(Value::Record(record))
            }
            _ => Err("value-delete requires a record".to_string()),
        }
    }

    fn value_length(&mut self) -> Result<(), String> {
        let value = self.pop()?;
        let length = match value {
            Value::String(value) => value.len(),
            Value::List(value) => value.borrow().len(),
            Value::Record(value) => value.borrow().len(),
            Value::Null => 0,
            _ => 0,
        };
        self.push_int(BigInt::from(length))
    }

    fn value_keys(&mut self) -> Result<(), String> {
        let value = self.pop()?;
        let key_cells = match &value {
            Value::Record(value) => value.borrow().keys().try_fold(1_usize, |total, key| {
                total
                    .checked_add(1_usize.saturating_add(bytes_to_cells(key.len())))
                    .ok_or("Charlie memory cell count overflow".to_string())
            })?,
            Value::List(value) => (0..value.borrow().len()).try_fold(1_usize, |total, index| {
                total
                    .checked_add(1_usize.saturating_add(bytes_to_cells(index.to_string().len())))
                    .ok_or("Charlie memory cell count overflow".to_string())
            })?,
            _ => 1,
        };
        self.ensure_memory_headroom(key_cells)?;
        let keys = match value {
            Value::Record(value) => value.borrow().keys().cloned().map(Value::String).collect(),
            Value::List(value) => (0..value.borrow().len())
                .map(|index| Value::String(index.to_string()))
                .collect(),
            _ => Vec::new(),
        };
        self.charge_size(keys.len(), 32)?;
        self.push(Value::List(Rc::new(RefCell::new(keys))))
    }

    fn value_includes(&mut self) -> Result<(), String> {
        let needle = self.pop()?;
        let haystack = self.pop()?;
        let included = match haystack {
            Value::String(value) => {
                let needle = value_string(&needle);
                self.charge_size(value.len().saturating_add(needle.len()), 32)?;
                value.contains(&needle)
            }
            Value::List(value) => {
                self.charge_size(value.borrow().len(), 32)?;
                let mut equality = ValueEquality::default();
                let needle = equality.class(&needle);
                value
                    .borrow()
                    .iter()
                    .any(|entry| equality.class(entry) == needle)
            }
            _ => return Err("value-includes? requires a list or string".to_string()),
        };
        self.push(Value::Bool(included))
    }
}

fn instruction_name(instruction: &Instr) -> &str {
    match instruction {
        Instr::Push(_) => "lit",
        Instr::Word(word) => word,
        Instr::If(_, _) => "if",
        Instr::BeginUntil(_) => "until",
        Instr::BeginAgain(_) => "again",
        Instr::BeginWhile(_, _) => "while",
        Instr::Case(_, _) => "case/",
        Instr::BindLocals(_) => "{",
        Instr::SetLocal(_) => "set>",
        Instr::Exit => "exit",
    }
}

fn host_stack_effect(word: &str) -> Result<(usize, bool), String> {
    Ok(match word {
        #[cfg(test)]
        "nu-test-host@" => (0, true),
        "verify-sig" => (3, true),
        "get-balance" => (1, true),
        "load-storage" => (2, true),
        "storage@" => (1, true),
        "storage-scan@" => (3, true),
        "store-storage" => (2, false),
        "delete-storage" | "contract-throw" => (1, false),
        "msg-sender@" | "tx-origin@" | "top-level-caller@" | "msg-value@" | "msg-data@"
        | "contract-address@" | "tx-id@" | "block-index@" | "timestamp-ms@" | "chain-id@"
        | "genesis-hash@" => (0, true),
        "msg@" => (1, true),
        "emit-event" | "transfer!" => (2, false),
        "contract-call!" => (3, true),
        "contract-call-value!" => (4, true),
        "contract-deploy!" => (3, true),
        "schedule-call!" => (5, true),
        "cancel-schedule!" => (1, true),
        _ => return Err(format!("Unsupported Charlie host word: {word}")),
    })
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Int(value) => !value.is_zero(),
        Value::String(value) => !value.is_empty(),
        Value::List(_) | Value::Record(_) => true,
    }
}

// Runtime containers may share acyclic subgraphs. Expanding both values as trees
// repeats the same comparison exponentially. Assign exact structural classes
// instead: each container is visited once, and class keys retain only primitive
// values or child class IDs. Auxiliary memory is proportional to the input graph,
// unlike a cache of every possible pair of compared containers. No class survives
// this operation because later Charlie words may mutate a shared container.
#[derive(Eq, Hash, PartialEq)]
enum EqualityShape {
    Null,
    Bool(bool),
    Int(BigInt),
    String(String),
    List(Vec<usize>),
    Record(Vec<(String, usize)>),
}

#[derive(Default)]
struct ValueEquality {
    containers: HashMap<ContainerId, usize>,
    classes: HashMap<EqualityShape, usize>,
}

impl ValueEquality {
    fn class(&mut self, value: &Value) -> usize {
        let container = match value {
            Value::List(value) => Some(ContainerId::List(Rc::as_ptr(value) as usize)),
            Value::Record(value) => Some(ContainerId::Record(Rc::as_ptr(value) as usize)),
            _ => None,
        };
        if let Some(id) = container.and_then(|id| self.containers.get(&id)) {
            return *id;
        }
        let shape = match value {
            Value::Null => EqualityShape::Null,
            Value::Bool(value) => EqualityShape::Bool(*value),
            Value::Int(value) => EqualityShape::Int(value.clone()),
            Value::String(value) => EqualityShape::String(value.clone()),
            Value::List(value) => EqualityShape::List(
                value
                    .borrow()
                    .iter()
                    .map(|value| self.class(value))
                    .collect(),
            ),
            Value::Record(value) => EqualityShape::Record(
                value
                    .borrow()
                    .iter()
                    .map(|(key, value)| (key.clone(), self.class(value)))
                    .collect(),
            ),
        };
        let next = self.classes.len();
        let class = *self.classes.entry(shape).or_insert(next);
        if let Some(container) = container {
            self.containers.insert(container, class);
        }
        class
    }
}

fn value_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(left), Value::Bool(right)) => left == right,
        (Value::Int(left), Value::Int(right)) => left == right,
        (Value::String(left), Value::String(right)) => left == right,
        (Value::List(left), Value::List(right)) => {
            if Rc::ptr_eq(left, right) {
                return true;
            }
            if left.borrow().len() != right.borrow().len() {
                return false;
            }
            let mut equality = ValueEquality::default();
            equality.class(&Value::List(Rc::clone(left)))
                == equality.class(&Value::List(Rc::clone(right)))
        }
        (Value::Record(left), Value::Record(right)) => {
            if Rc::ptr_eq(left, right) {
                return true;
            }
            if left.borrow().len() != right.borrow().len() {
                return false;
            }
            let mut equality = ValueEquality::default();
            equality.class(&Value::Record(Rc::clone(left)))
                == equality.class(&Value::Record(Rc::clone(right)))
        }
        _ => false,
    }
}

fn value_typeof(value: &Value) -> &'static str {
    match value {
        Value::Null => "object",
        Value::Bool(_) => "boolean",
        Value::Int(_) => "bigint",
        Value::String(_) => "string",
        Value::List(_) | Value::Record(_) => "object",
    }
}

fn value_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Int(value) => value.to_string(),
        Value::String(value) => value.clone(),
        Value::List(_) => "[object Array]".to_string(),
        Value::Record(_) => "[object Object]".to_string(),
    }
}

fn value_index(value: &Value) -> Result<usize, String> {
    match value {
        Value::Int(value) if !value.is_negative() => value
            .to_usize()
            .ok_or_else(|| "value-index@ expects a non-negative safe integer index".to_string()),
        _ => Err("value-index@ expects a numeric index".to_string()),
    }
}

fn bigint_bits(value: &BigInt) -> usize {
    value.bits() as usize
}

const MEMORY_CELL_BYTES: usize = 8;
const MAX_VALUE_NESTING: usize = 256;

fn bytes_to_cells(bytes: usize) -> usize {
    bytes.div_ceil(MEMORY_CELL_BYTES)
}

fn scan_value(
    value: &Value,
    limits: &CharlieLimits,
    scan: &mut MemoryScan,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_VALUE_NESTING {
        return Err("Charlie value nesting exceeds maximum".to_string());
    }
    scan.add(1, limits.max_memory_cells)?;
    match value {
        Value::Null | Value::Bool(_) => Ok(()),
        Value::Int(value) => {
            let bits = bigint_bits(value);
            if bits > limits.max_big_int_bits {
                return Err("BigInt exceeds maximum bit length".to_string());
            }
            scan.add(bits.div_ceil(64), limits.max_memory_cells)
        }
        Value::String(value) => {
            if value.len() > limits.max_string_chars {
                return Err("string exceeds maximum length".to_string());
            }
            scan.add(bytes_to_cells(value.len()), limits.max_memory_cells)
        }
        Value::List(values) => {
            let id = ContainerId::List(Rc::as_ptr(values) as usize);
            if scan.visiting.contains(&id) {
                return Err("Cyclic Charlie value is not allowed".to_string());
            }
            if scan.visited.contains(&id) {
                return Ok(());
            }
            scan.visiting.insert(id);
            scan.add(1, limits.max_memory_cells)?;
            let values = values
                .try_borrow()
                .map_err(|_| "Cyclic Charlie value is not allowed".to_string())?;
            if values.len() > limits.max_array_length {
                return Err("JS array exceeds maximum length".to_string());
            }
            for value in values.iter() {
                scan_value(value, limits, scan, depth + 1)?;
            }
            drop(values);
            scan.visiting.remove(&id);
            scan.visited.insert(id);
            Ok(())
        }
        Value::Record(values) => {
            let id = ContainerId::Record(Rc::as_ptr(values) as usize);
            if scan.visiting.contains(&id) {
                return Err("Cyclic Charlie value is not allowed".to_string());
            }
            if scan.visited.contains(&id) {
                return Ok(());
            }
            scan.visiting.insert(id);
            scan.add(1, limits.max_memory_cells)?;
            let values = values
                .try_borrow()
                .map_err(|_| "Cyclic Charlie value is not allowed".to_string())?;
            for (key, value) in values.iter() {
                if key.len() > limits.max_string_chars {
                    return Err("string exceeds maximum length".to_string());
                }
                scan.add(
                    1_usize.saturating_add(bytes_to_cells(key.len())),
                    limits.max_memory_cells,
                )?;
                scan_value(value, limits, scan, depth + 1)?;
            }
            drop(values);
            scan.visiting.remove(&id);
            scan.visited.insert(id);
            Ok(())
        }
    }
}

fn value_references_container(value: &Value, target: ContainerId) -> Result<bool, String> {
    references_container(value, target, &mut HashSet::new(), &mut HashSet::new(), 0)
}

fn references_container(
    value: &Value,
    target: ContainerId,
    visiting: &mut HashSet<ContainerId>,
    visited: &mut HashSet<ContainerId>,
    depth: usize,
) -> Result<bool, String> {
    if depth > MAX_VALUE_NESTING {
        return Err("Charlie value nesting exceeds maximum".to_string());
    }
    let (id, values): (ContainerId, Vec<Value>) = match value {
        Value::List(values) => {
            let id = ContainerId::List(Rc::as_ptr(values) as usize);
            if id == target {
                return Ok(true);
            }
            let entries = values
                .try_borrow()
                .map_err(|_| "Cyclic Charlie value is not allowed".to_string())?
                .iter()
                .cloned()
                .collect();
            (id, entries)
        }
        Value::Record(values) => {
            let id = ContainerId::Record(Rc::as_ptr(values) as usize);
            if id == target {
                return Ok(true);
            }
            let entries = values
                .try_borrow()
                .map_err(|_| "Cyclic Charlie value is not allowed".to_string())?
                .values()
                .cloned()
                .collect();
            (id, entries)
        }
        _ => return Ok(false),
    };
    if visited.contains(&id) {
        return Ok(false);
    }
    if !visiting.insert(id) {
        return Err("Cyclic Charlie value is not allowed".to_string());
    }
    for value in &values {
        if references_container(value, target, visiting, visited, depth + 1)? {
            return Ok(true);
        }
    }
    visiting.remove(&id);
    visited.insert(id);
    Ok(false)
}

fn validate_json_values(values: &[JsonValue], limits: &CharlieLimits) -> Result<(), String> {
    let mut cells = 0_usize;
    for value in values {
        validate_json_value(value, limits, &mut cells, 0)?;
    }
    Ok(())
}

fn validate_json_value(
    value: &JsonValue,
    limits: &CharlieLimits,
    cells: &mut usize,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_VALUE_NESTING {
        return Err("Charlie value nesting exceeds maximum".to_string());
    }
    add_json_cells(cells, 1, limits.max_memory_cells)?;
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => Ok(()),
        JsonValue::String(value) => {
            if value.len() > limits.max_string_chars {
                return Err("string exceeds maximum length".to_string());
            }
            add_json_cells(cells, bytes_to_cells(value.len()), limits.max_memory_cells)
        }
        JsonValue::Array(values) => {
            if values.len() > limits.max_array_length {
                return Err("JS array exceeds maximum length".to_string());
            }
            add_json_cells(cells, 1, limits.max_memory_cells)?;
            for value in values {
                validate_json_value(value, limits, cells, depth + 1)?;
            }
            Ok(())
        }
        JsonValue::Object(values) if marker_bigint(values).is_some() => {
            let raw = marker_bigint(values).expect("bigint marker was checked");
            let digits = raw.strip_prefix('-').unwrap_or(raw);
            let maximum_digits = limits
                .max_big_int_bits
                .saturating_mul(30_103)
                .div_ceil(100_000)
                .saturating_add(1);
            if digits.is_empty() || digits.len() > maximum_digits {
                return Err("BigInt exceeds maximum bit length".to_string());
            }
            let parsed = raw
                .parse::<BigInt>()
                .map_err(|_| "Invalid Charlie bigint marker".to_string())?;
            let bits = bigint_bits(&parsed);
            if bits > limits.max_big_int_bits {
                return Err("BigInt exceeds maximum bit length".to_string());
            }
            add_json_cells(cells, bits.div_ceil(64), limits.max_memory_cells)
        }
        JsonValue::Object(values) => {
            add_json_cells(cells, 1, limits.max_memory_cells)?;
            for (key, value) in values {
                if key.len() > limits.max_string_chars {
                    return Err("string exceeds maximum length".to_string());
                }
                add_json_cells(
                    cells,
                    1_usize.saturating_add(bytes_to_cells(key.len())),
                    limits.max_memory_cells,
                )?;
                validate_json_value(value, limits, cells, depth + 1)?;
            }
            Ok(())
        }
    }
}

fn add_json_cells(cells: &mut usize, added: usize, maximum: usize) -> Result<(), String> {
    *cells = cells
        .checked_add(added)
        .ok_or_else(|| "Charlie memory cell count overflow".to_string())?;
    if *cells > maximum {
        return Err("Memory cell limit exceeded".to_string());
    }
    Ok(())
}

fn value_from_json(value: &JsonValue) -> Result<Value, String> {
    let value = ContractValue::from_json(value)?;
    Ok(value_from_contract_value(&value))
}

fn value_from_contract_value(value: &ContractValue) -> Value {
    match value {
        ContractValue::Null => Value::Null,
        ContractValue::Bool(value) => Value::Bool(*value),
        ContractValue::Int(value) => Value::Int(value.as_ref().clone()),
        ContractValue::String(value) => Value::String(value.to_string()),
        ContractValue::List(values) => Value::List(Rc::new(RefCell::new(
            values.iter().map(value_from_contract_value).collect(),
        ))),
        ContractValue::Record(values) => Value::Record(Rc::new(RefCell::new(
            values
                .iter()
                .map(|(key, value)| (key.clone(), value_from_contract_value(value)))
                .collect(),
        ))),
    }
}

fn value_to_contract_value(value: &Value) -> Result<ContractValue, String> {
    value_to_contract_value_inner(value, &mut HashSet::new(), 0, &mut Budget::default())
}

fn value_to_contract_value_inner(
    value: &Value,
    visiting: &mut HashSet<ContainerId>,
    depth: usize,
    budget: &mut Budget,
) -> Result<ContractValue, String> {
    match value {
        Value::Null => {
            budget.scalar(depth)?;
            Ok(ContractValue::Null)
        }
        Value::Bool(value) => {
            budget.scalar(depth)?;
            Ok(ContractValue::Bool(*value))
        }
        Value::Int(value) => {
            budget.integer(depth, value.bits())?;
            Ok(ContractValue::Int(std::sync::Arc::new(value.clone())))
        }
        Value::String(value) => {
            budget.string(depth, value)?;
            Ok(ContractValue::String(std::sync::Arc::from(value.as_str())))
        }
        Value::List(values) => {
            let borrowed = values
                .try_borrow()
                .map_err(|_| "Cyclic Charlie value is not allowed")?;
            budget.container(depth, borrowed.len())?;
            let id = ContainerId::List(Rc::as_ptr(values) as usize);
            if !visiting.insert(id) {
                return Err("Cyclic Charlie value is not allowed".into());
            }
            let result = (|| {
                let mut frozen = Vec::new();
                for value in borrowed.iter() {
                    frozen.push(value_to_contract_value_inner(
                        value,
                        visiting,
                        depth + 1,
                        budget,
                    )?);
                }
                Ok(ContractValue::List(frozen.into()))
            })();
            visiting.remove(&id);
            result
        }
        Value::Record(values) => {
            let borrowed = values
                .try_borrow()
                .map_err(|_| "Cyclic Charlie value is not allowed")?;
            budget.container(depth, borrowed.len())?;
            let id = ContainerId::Record(Rc::as_ptr(values) as usize);
            if !visiting.insert(id) {
                return Err("Cyclic Charlie value is not allowed".into());
            }
            let result = (|| {
                let mut frozen = BTreeMap::new();
                for (key, value) in borrowed.iter() {
                    budget.key(key)?;
                    let value = value_to_contract_value_inner(value, visiting, depth + 1, budget)?;
                    frozen.insert(key.clone(), value);
                }
                Ok(ContractValue::Record(std::sync::Arc::new(frozen)))
            })();
            visiting.remove(&id);
            result
        }
    }
}

fn marker_bigint(values: &Map<String, JsonValue>) -> Option<&str> {
    if values.len() != 1 {
        return None;
    }
    values.get(BIGINT_MARKER)?.as_str()
}

fn value_to_json(value: &Value) -> Result<JsonValue, String> {
    value_to_contract_value(value)?.to_json()
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn is_canonical_name(value: &str) -> bool {
    if value.is_empty() || value.len() > 96 {
        return false;
    }
    let mut previous_was_separator = true;
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'0'..=b'9' => previous_was_separator = false,
            b'-' | b'.' if !previous_was_separator => previous_was_separator = true,
            _ => return false,
        }
    }
    !previous_was_separator
}

fn is_account_address(value: &str) -> bool {
    is_canonical_address(value)
        && !value.starts_with("0xc0")
        && !value.starts_with("0xc1")
        && !matches!(
            value,
            "0x0000000000000000000000000000000000001000"
                | "0x0000000000000000000000000000000000001001"
                | "0x0000000000000000000000000000000000001002"
        )
}

fn is_contract_address(value: &str) -> bool {
    is_canonical_address(value)
        && (value.starts_with("0xc0")
            || value.starts_with("0xc1")
            || matches!(
                value,
                "0x0000000000000000000000000000000000001000"
                    | "0x0000000000000000000000000000000000001001"
                    | "0x0000000000000000000000000000000000001002"
            ))
}

fn is_canonical_address(value: &str) -> bool {
    value.len() == 42
        && value.starts_with("0x")
        && value[2..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether a string matches the one canonical CID profile accepted by Riadchain FILE roots.
pub fn canonical_file_cid_valid(value: &str) -> bool {
    if value.len() != 59 || !value.starts_with('b') {
        return false;
    }
    let mut decoded = Vec::with_capacity(36);
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    for byte in value.bytes().skip(1) {
        let digit = match byte {
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return false,
        };
        buffer = (buffer << 5) | u32::from(digit);
        bits += 5;
        if bits >= 8 {
            let shift = bits - 8;
            decoded.push(((buffer >> shift) & 0xff) as u8);
            bits -= 8;
            buffer &= (1_u32 << bits) - 1;
        }
    }
    buffer == 0
        && decoded.len() == 36
        && decoded[0] == 1
        && matches!(decoded[1], 0x55 | 0x70)
        && decoded[2] == 0x12
        && decoded[3] == 32
}

fn is_service_target(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn execute(code: &str, entry: Option<&str>) -> Result<CharlieExecuteResult, String> {
        execute_pure(&CharlieExecuteRequest {
            code: code.to_string(),
            entry: entry.map(str::to_string),
            stack: Vec::new(),
            gas_limit: None,
            limits: None,
            gas_costs: BTreeMap::new(),
            protocol_version: 1,
        })
    }

    fn execute_with_limits(
        code: &str,
        entry: Option<&str>,
        stack: Vec<JsonValue>,
        limits: CharlieLimits,
    ) -> Result<CharlieExecuteResult, String> {
        execute_pure(&CharlieExecuteRequest {
            code: code.to_string(),
            entry: entry.map(str::to_string),
            stack,
            gas_limit: Some("1000000".to_string()),
            limits: Some(limits),
            gas_costs: BTreeMap::new(),
            protocol_version: 1,
        })
    }

    fn compiled_config() -> CharlieRunConfig {
        CharlieRunConfig {
            rules: CharlieRules::V1,
            entry: Some("main".to_owned()),
            stack: Vec::new(),
            gas_limit: 1_000,
            limits: CharlieLimits::default(),
            gas_costs: BTreeMap::new(),
        }
    }

    fn equality_test_dag(depth: usize, leaf: Value) -> Value {
        (0..depth).fold(leaf, |child, level| {
            if level % 2 == 0 {
                Value::List(Rc::new(RefCell::new(vec![child.clone(), child])))
            } else {
                Value::Record(Rc::new(RefCell::new(BTreeMap::from([
                    ("left".into(), child.clone()),
                    ("right".into(), child),
                ]))))
            }
        })
    }

    #[test]
    fn value_comparison_preserves_protocol_results_and_gas() {
        for rules in [CharlieRules::V1, CharlieRules::V2, CharlieRules::V3] {
            for (word, expected, gas, different) in [
                ("=", true, 1, false),
                ("=", false, 1, true),
                ("not=", false, 1, false),
                ("not=", true, 1, true),
                ("value-includes?", true, 2, false),
                ("value-includes?", false, 2, true),
            ] {
                let left = equality_test_dag(128, Value::Int(BigInt::from(7)));
                let right =
                    equality_test_dag(128, Value::Int(BigInt::from(if different { 8 } else { 7 })));
                let haystack = if word == "value-includes?" {
                    Value::List(Rc::new(RefCell::new(vec![left])))
                } else {
                    left
                };
                let program = compile_program(&format!(": main {word} ;"), true, rules).unwrap();
                let mut config = compiled_config();
                config.rules = rules;
                config.stack = vec![CharlieValue(haystack), CharlieValue(right)];
                let mut host = |request, _| panic!("unexpected host request: {request:?}");
                let result = execute_compiled(&program, config, &mut host).unwrap();
                assert_eq!(
                    result.stack[0].to_json().unwrap(),
                    JsonValue::Bool(expected)
                );
                assert_eq!(result.gas_used, gas);
                assert_eq!(result.instruction_count, 1);
            }
        }
    }

    #[test]
    fn value_equality_classes_scale_with_shared_graphs_and_ignore_alias_layout() {
        let depth = 128;
        let left = equality_test_dag(depth, Value::Int(BigInt::from(7)));
        let right = equality_test_dag(depth, Value::Int(BigInt::from(7)));
        let different = equality_test_dag(depth, Value::Int(BigInt::from(8)));
        let mut equality = ValueEquality::default();
        let class = equality.class(&left);
        assert_eq!(class, equality.class(&right));
        assert_eq!(equality.containers.len(), 2 * depth);
        assert_eq!(equality.classes.len(), depth + 1);
        assert_ne!(class, equality.class(&different));
        assert_eq!(equality.containers.len(), 3 * depth);
        assert_eq!(equality.classes.len(), 2 * (depth + 1));

        let shared = Rc::new(RefCell::new(vec![Value::Bool(true)]));
        let aliases = Value::List(Rc::new(RefCell::new(vec![
            Value::List(Rc::clone(&shared)),
            Value::List(Rc::clone(&shared)),
        ])));
        let separate = Value::List(Rc::new(RefCell::new(vec![
            Value::List(Rc::new(RefCell::new(vec![Value::Bool(true)]))),
            Value::List(Rc::new(RefCell::new(vec![Value::Bool(true)]))),
        ])));
        assert!(value_equal(&aliases, &separate));
        shared.borrow_mut()[0] = Value::Bool(false);
        assert!(!value_equal(&aliases, &separate));
        assert!(value_equal(&aliases, &aliases));
    }

    #[test]
    fn contract_built_shared_values_compare_without_expanding_aliases() {
        let code = format!(
            ": nest {{ child }} value-list {{ next }} child next value-push drop child next value-push ; : main null {} {{ first }} null {} first = ;",
            "nest ".repeat(100),
            "nest ".repeat(100),
        );
        assert_eq!(
            execute(&code, Some("main")).unwrap().stack,
            vec![JsonValue::Bool(true)]
        );
    }

    #[test]
    fn source_parsing_preserves_unicode_whitespace_comments_and_escapes() {
        let code = concat!(
            "(ignored \"quote\" and \\ escape) : écho\u{2003}{\u{00a0}entrée -- réponse } ",
            r#"entrée case/ "é🌿" of "oui\n\t\"\\\q" endof default "non" /case ;"#,
            " \\ ignored \"unterminated string\r\n",
            r#": main "é🌿" écho "autre" écho ;"#,
            " \\ comment through the end of source",
        );
        let compiled = compile_program(code, true, CharlieRules::V1).unwrap();
        assert_eq!(compiled.metadata.definitions, ["main", "écho"]);
        assert_eq!(compiled.metadata.instruction_count, 8);
        let expected = vec![
            JsonValue::String("oui\n\t\"\\q".to_owned()),
            JsonValue::String("autre".to_owned()),
            JsonValue::String("non".to_owned()),
        ];
        let pure = execute(code, Some("main")).unwrap();
        assert_eq!(pure.stack, expected);
        let mut host = |request, _gas_remaining| panic!("unexpected host request: {request:?}");
        let native = execute_compiled(&compiled, compiled_config(), &mut host).unwrap();
        assert_eq!(
            native
                .stack
                .iter()
                .map(CharlieValue::to_json)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            expected,
        );
        assert_eq!(native.gas_used.to_string(), pure.gas_used);
        assert_eq!(native.instruction_count, pure.instruction_count);
    }

    #[test]
    fn source_parsing_preserves_terminal_comment_and_string_errors() {
        for (code, expected) in [
            ("(é🌿", "Unterminated Charlie comment"),
            ("\"é🌿", "Unterminated Charlie string"),
            ("\"é🌿\\", "Unterminated Charlie string"),
            ("\"é🌿\\\"", "Unterminated Charlie string"),
            (": main \"é🌿\"", "Unterminated Charlie block; expected ;"),
            (
                ": main \"é🌿\" case/ \"é🌿\" of 1 endof",
                "Expected Charlie /case",
            ),
        ] {
            assert_eq!(
                compile_program(code, true, CharlieRules::V1).unwrap_err(),
                expected,
                "source: {code}",
            );
        }
    }

    fn protocol3_run(
        word: &str,
        stack: Vec<CharlieValue>,
        limits: CharlieLimits,
        gas_limit: u64,
    ) -> Result<CharlieRunResult, CharlieRunError> {
        let compiled =
            compile_program(&format!(": main {word} ;"), true, CharlieRules::V3).unwrap();
        let mut config = compiled_config();
        config.rules = CharlieRules::V3;
        config.stack = stack;
        config.limits = limits;
        config.gas_limit = gas_limit;
        let mut host = |request, _| panic!("unexpected host call: {request:?}");
        execute_compiled(&compiled, config, &mut host)
    }

    #[test]
    fn protocol3_primitives_require_activation_and_preserve_shadow_gas() {
        for word in V3_BUILTIN_WORDS.iter().chain(V3_HOST_WORDS) {
            for rules in [CharlieRules::V1, CharlieRules::V2] {
                assert_eq!(
                    compile_program(&format!(": main {word} ;"), true, rules).unwrap_err(),
                    format!("main: Unknown word: {word}")
                );
            }
            assert!(compile_program(&format!(": main {word} ;"), true, CharlieRules::V3).is_ok());
            for rules in [CharlieRules::V1, CharlieRules::V2, CharlieRules::V3] {
                let code = format!(": {word} 17 ; : main {word} ;");
                let compiled = compile_program(&code, true, rules).unwrap();
                let mut config = compiled_config();
                config.rules = rules;
                let mut host = |request, _| panic!("shadow reached host: {request:?}");
                let result = execute_compiled(&compiled, config, &mut host).unwrap();
                assert_eq!(result.gas_used, 2);
                assert_eq!(result.stack[0].int_decimal_string().as_deref(), Some("17"));
            }
        }
    }

    #[test]
    fn protocol3_binary_primitives_are_lossless_strict_and_charge_work() {
        for (word, input, expected) in [
            ("utf8-to-hex", "é🌿\0", "c3a9f09f8cbf00"),
            ("hex-to-utf8", "c3a9f09f8cbf00", "é🌿\0"),
            ("base64-to-hex", "AP+A", "00ff80"),
            ("hex-to-base64", "00ff80", "AP+A"),
            (
                "bytes-sha256",
                "",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "bytes-keccak256",
                "",
                "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            ),
        ] {
            let result = protocol3_run(
                word,
                vec![CharlieValue::string(input).unwrap()],
                CharlieLimits::default(),
                1000,
            )
            .unwrap();
            assert_eq!(result.stack[0].as_str(), Some(expected), "{word}");
            let base = if word.starts_with("bytes-") { 75 } else { 10 };
            assert_eq!(
                result.gas_used,
                1 + base + (input.len() + expected.len()).div_ceil(32) as u64
            );
        }
        for (word, input) in [
            ("hex-to-utf8", "ff"),
            ("hex-to-base64", "0x00"),
            ("bytes-sha256", "AB"),
            ("base64-to-hex", "Zh=="),
            ("base64-to-hex", "Zg"),
        ] {
            let error = protocol3_run(
                word,
                vec![CharlieValue::string(input).unwrap()],
                CharlieLimits::default(),
                1000,
            )
            .unwrap_err();
            assert!(error.gas_used > 11, "{word}: {}", error.gas_used);
        }
        for word in V3_BUILTIN_WORDS
            .iter()
            .filter(|word| **word != "typed-hash")
        {
            let error = protocol3_run(
                word,
                vec![CharlieValue::int(7).unwrap()],
                CharlieLimits::default(),
                1000,
            )
            .unwrap_err();
            assert!(error.error.contains("string"));
            assert!(error.gas_used >= 11);
        }
    }

    #[test]
    fn protocol3_encoding_bounds_and_out_of_gas_precede_allocation() {
        let limits = CharlieLimits {
            max_string_chars: 4,
            ..CharlieLimits::default()
        };
        let error = protocol3_run(
            "utf8-to-hex",
            vec![CharlieValue::string("abc").unwrap()],
            limits,
            1000,
        )
        .unwrap_err();
        assert!(error.error.contains("String length"));
        assert_eq!(error.gas_used, 12);
        let error = protocol3_run(
            "utf8-to-hex",
            vec![CharlieValue::string("a".repeat(1000)).unwrap()],
            CharlieLimits::default(),
            20,
        )
        .unwrap_err();
        assert_eq!(error.error, "Out of gas");
        assert_eq!(error.gas_used, 20);
        let limits = CharlieLimits {
            max_string_chars: 63,
            ..CharlieLimits::default()
        };
        assert!(protocol3_run(
            "bytes-sha256",
            vec![CharlieValue::string("").unwrap()],
            limits,
            1000
        )
        .unwrap_err()
        .error
        .contains("String length"));
    }

    #[test]
    fn protocol3_typed_hash_preserves_types_unicode_and_exact_bound() {
        let json = serde_json::json!({"🌿": [null, true, {"__riadchainCanonicalBigInt": "-1208925819614629174706176"}], "a": "é"});
        let value = CharlieValue::from_json(&json).unwrap();
        let domain = CharlieValue::string("example/v1").unwrap();
        let result = protocol3_run(
            "typed-hash",
            vec![domain, value],
            CharlieLimits::default(),
            10000,
        )
        .unwrap();
        let expected =
            typed_data::typed_data_hash("example/v1", &ContractValue::from_json(&json).unwrap())
                .unwrap();
        assert_eq!(result.stack[0].as_str(), Some(expected.as_str()));
        let overhead =
            typed_data::canonical_typed_data_bytes("x", &ContractValue::string("").unwrap())
                .unwrap()
                .len();
        // At this length the text header takes three bytes rather than one.
        let text = "a".repeat(MAX_TYPED_DATA_BYTES - overhead - 2);
        let result = protocol3_run(
            "typed-hash",
            vec![
                CharlieValue::string("x").unwrap(),
                CharlieValue::string(&text).unwrap(),
            ],
            CharlieLimits::default(),
            10000,
        )
        .unwrap();
        assert_eq!(result.stack[0].as_str().unwrap().len(), 64);
        let error = protocol3_run(
            "typed-hash",
            vec![
                CharlieValue::string("x").unwrap(),
                CharlieValue::string(format!("{text}a")).unwrap(),
            ],
            CharlieLimits::default(),
            10000,
        )
        .unwrap_err();
        assert!(error.error.contains("64 KiB"));
        assert!(error.gas_used > 2000);
        let error = protocol3_run(
            "typed-hash",
            vec![
                CharlieValue::string("has space").unwrap(),
                CharlieValue::null(),
            ],
            CharlieLimits::default(),
            1000,
        )
        .unwrap_err();
        assert!(error.error.contains("domain"));
        assert!(error.gas_used > 75);
    }

    #[test]
    fn protocol3_typed_hash_charges_expanded_alias_traversal_before_freeze() {
        let shared = Rc::new(RefCell::new(vec![Value::String("a".repeat(1024))]));
        let value = CharlieValue(Value::List(Rc::new(RefCell::new(vec![
            Value::List(shared);
            100
        ]))));
        let error = protocol3_run(
            "typed-hash",
            vec![CharlieValue::string("x").unwrap(), value],
            CharlieLimits::default(),
            10000,
        )
        .unwrap_err();
        assert!(error.error.contains("64 KiB"));
        assert!(error.gas_used > 2000);
    }

    #[test]
    fn protocol3_identity_words_are_typed_context_capabilities() {
        let compiled =
            compile_program(": main chain-id@ genesis-hash@ ;", true, CharlieRules::V3).unwrap();
        let mut config = compiled_config();
        config.rules = CharlieRules::V3;
        let mut host = |request, _| {
            Ok(CharlieHostOutcome::value(
                CharlieValue::string(match request {
                    CharlieHostRequest::ChainId => "synthetic-chain",
                    CharlieHostRequest::GenesisHash => "synthetic-genesis",
                    other => panic!("{other:?}"),
                })
                .unwrap(),
                0,
            ))
        };
        let result = execute_compiled(&compiled, config, &mut host).unwrap();
        assert_eq!(result.gas_used, 12);
        assert_eq!(result.stack[0].as_str(), Some("synthetic-chain"));
        assert_eq!(result.stack[1].as_str(), Some("synthetic-genesis"));
    }

    fn protocol2_config() -> CharlieRunConfig {
        CharlieRunConfig {
            rules: CharlieRules::V2,
            ..compiled_config()
        }
    }

    #[test]
    fn protocol2_native_words_require_their_rules_at_compile_and_run_time() {
        for word in ["storage-scan@", "value-delete"] {
            let code = format!(": main {word} ;");
            assert_eq!(
                compile_program(&code, true, CharlieRules::V1).unwrap_err(),
                format!("main: Unknown word: {word}")
            );
            let mut compiled = compile_program(&code, true, CharlieRules::V2).unwrap();
            assert_eq!(compiled.rules(), CharlieRules::V2);
            assert!(compile_program(&code, true, CharlieRules::TestFuture).is_ok());
            let mut host = |request, _| panic!("disabled word reached host: {request:?}");
            let mismatch = execute_compiled(&compiled, compiled_config(), &mut host).unwrap_err();
            assert_eq!(mismatch.gas_used, 0);
            compiled.rules = CharlieRules::V1;
            let disabled = execute_compiled(&compiled, compiled_config(), &mut host).unwrap_err();
            assert_eq!(disabled.error, format!("Unknown word: {word}"));
            assert_eq!(disabled.gas_used, 1);
        }
    }

    #[test]
    fn protocol2_native_names_preserve_existing_shadows_and_gas() {
        for (code, expected_gas, expected_instructions) in [
            (
                ": storage-scan@ 17 ; : value-delete 19 ; : main storage-scan@ value-delete + ;",
                27,
                5,
            ),
            (
                ": read { storage-scan@ value-delete } storage-scan@ value-delete + ; : main 17 19 read ;",
                28,
                6,
            ),
        ] {
            for rules in [CharlieRules::V1, CharlieRules::V2] {
                let compiled = compile_program(code, true, rules).unwrap();
                let mut config = compiled_config();
                config.rules = rules;
                config.gas_costs = BTreeMap::from([
                    ("storage-scan@".to_owned(), 11),
                    ("value-delete".to_owned(), 13),
                ]);
                let mut host = |request, _| panic!("shadowed word reached host: {request:?}");
                let result = execute_compiled(&compiled, config, &mut host).unwrap();
                assert_eq!(result.stack[0].int_decimal_string().as_deref(), Some("36"));
                assert_eq!(result.gas_used, expected_gas);
                assert_eq!(result.instruction_count, expected_instructions);
            }
        }
    }

    #[test]
    fn protocol2_storage_scan_decodes_typed_arguments_and_charges_before_the_host() {
        let compiled = compile_program(": main storage-scan@ ;", true, CharlieRules::V2).unwrap();
        for (after, limit) in [(None, 1), (Some("item:a"), 256)] {
            let mut config = protocol2_config();
            config.stack = vec![
                CharlieValue::string("item:").unwrap(),
                after.map_or_else(CharlieValue::null, |cursor| {
                    CharlieValue::string(cursor).unwrap()
                }),
                CharlieValue::int(limit).unwrap(),
            ];
            let page = serde_json::json!({"entries": [{"key": "item:b", "value": null}], "next": "item:b"});
            let mut calls = 0;
            let mut host = |request, remaining| {
                let CharlieHostRequest::StorageScan {
                    prefix,
                    after: cursor,
                    limit: count,
                } = request
                else {
                    panic!("unexpected request: {request:?}");
                };
                assert_eq!(prefix, "item:");
                assert_eq!(cursor.as_deref(), after);
                assert_eq!(count, limit);
                assert_eq!(remaining, 899);
                calls += 1;
                Ok(CharlieHostOutcome::value(
                    CharlieValue::from_json(&page).unwrap(),
                    3,
                ))
            };
            let result = execute_compiled(&compiled, config, &mut host).unwrap();
            assert_eq!(calls, 1);
            assert_eq!(result.stack.len(), 1);
            assert_eq!(result.stack[0].to_json().unwrap(), page);
            assert_eq!(result.gas_used, 104);
        }
        let mut config = protocol2_config();
        config.gas_limit = 100;
        let mut host = |request, _| panic!("unfunded scan reached host: {request:?}");
        let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
        assert_eq!(error.error, "Out of gas");
        assert_eq!(error.gas_used, 100);
    }

    #[test]
    fn protocol2_storage_scan_rejects_malformed_arguments_before_the_host() {
        let compiled = compile_program(": main storage-scan@ ;", true, CharlieRules::V2).unwrap();
        for stack in [
            vec![],
            vec![CharlieValue::string("item:").unwrap(), CharlieValue::null()],
            vec![
                CharlieValue::null(),
                CharlieValue::null(),
                CharlieValue::int(1).unwrap(),
            ],
            vec![
                CharlieValue::string("item:").unwrap(),
                CharlieValue::int(0).unwrap(),
                CharlieValue::int(1).unwrap(),
            ],
            vec![
                CharlieValue::string("item:").unwrap(),
                CharlieValue::null(),
                CharlieValue::string("1").unwrap(),
            ],
            vec![
                CharlieValue::string("item:").unwrap(),
                CharlieValue::null(),
                CharlieValue::bool(true),
            ],
            vec![
                CharlieValue::string("item:").unwrap(),
                CharlieValue::null(),
                CharlieValue::int(0).unwrap(),
            ],
            vec![
                CharlieValue::string("item:").unwrap(),
                CharlieValue::null(),
                CharlieValue::int(-1).unwrap(),
            ],
            vec![
                CharlieValue::string("item:").unwrap(),
                CharlieValue::null(),
                CharlieValue::int(257).unwrap(),
            ],
            vec![
                CharlieValue::string("item:").unwrap(),
                CharlieValue::null(),
                CharlieValue::int(BigInt::one() << 128).unwrap(),
            ],
        ] {
            let mut config = protocol2_config();
            config.stack = stack;
            let mut host = |request, _| panic!("malformed scan reached host: {request:?}");
            let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
            assert!(
                error.error == "DS underflow" || error.error.starts_with("storage-scan@ expects"),
                "{}",
                error.error
            );
            assert_eq!(error.gas_used, 101);
        }
    }

    #[test]
    fn protocol2_value_delete_mutates_aliases_preserves_null_and_ignores_missing_fields() {
        let compiled = compile_program(": main value-delete ;", true, CharlieRules::V2).unwrap();
        for key in [
            CharlieValue::string("remove").unwrap(),
            CharlieValue::int(7).unwrap(),
            CharlieValue::null(),
        ] {
            let original = serde_json::json!({"remove": 1, "7": 2, "null": 3, "keep": null});
            let record = CharlieValue::from_json(&original).unwrap();
            let mut expected = record.to_json().unwrap();
            let removed_key = value_string(&key.0);
            expected.as_object_mut().unwrap().remove(&removed_key);
            let mut config = protocol2_config();
            config.stack = vec![record.clone(), record.clone(), key];
            let mut host = |request, _| panic!("record deletion reached host: {request:?}");
            let result = execute_compiled(&compiled, config, &mut host).unwrap();
            assert_eq!(result.stack.len(), 2);
            for alias in &result.stack {
                assert_eq!(alias.to_json().unwrap(), expected);
            }
            assert_eq!(record.to_json().unwrap(), expected);
            assert!(expected.as_object().unwrap().contains_key("keep"));
            assert_eq!(result.gas_used, 7);

            let mut config = protocol2_config();
            config.stack = vec![record.clone(), CharlieValue::string(removed_key).unwrap()];
            let result = execute_compiled(&compiled, config, &mut host).unwrap();
            assert_eq!(result.stack[0].to_json().unwrap(), expected);
            assert_eq!(result.gas_used, 7);
        }
    }

    #[test]
    fn protocol2_value_delete_rejects_non_records_and_prepays_large_key_work() {
        let compiled = compile_program(": main value-delete ;", true, CharlieRules::V2).unwrap();
        for container in [
            CharlieValue::null(),
            CharlieValue::int(7).unwrap(),
            CharlieValue::string("record").unwrap(),
            CharlieValue::from_json(&serde_json::json!([])).unwrap(),
        ] {
            let mut config = protocol2_config();
            config.stack = vec![container, CharlieValue::string("key").unwrap()];
            let mut host = |request, _| panic!("record deletion reached host: {request:?}");
            let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
            assert_eq!(error.error, "value-delete requires a record");
            assert_eq!(error.gas_used, 6);
        }
        let key = "x".repeat(65);
        let record = CharlieValue::from_json(&serde_json::json!({key.clone(): null})).unwrap();
        let mut config = protocol2_config();
        config.gas_limit = 8;
        config.stack = vec![record.clone(), CharlieValue::string(&key).unwrap()];
        let mut host = |request, _| panic!("record deletion reached host: {request:?}");
        let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
        assert_eq!(error.error, "Out of gas");
        assert_eq!(error.gas_used, 8);
        assert_eq!(
            record.to_json().unwrap(),
            serde_json::json!({key.clone(): null})
        );

        let mut config = protocol2_config();
        config.limits.max_string_chars = 64;
        config.stack = vec![record.clone(), CharlieValue::string(&key).unwrap()];
        let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
        assert_eq!(error.error, "string exceeds maximum length");
        assert_eq!(error.gas_used, 0);
        assert_eq!(
            record.to_json().unwrap(),
            serde_json::json!({key.clone(): null})
        );

        let mut config = protocol2_config();
        config.stack = vec![record.clone(), CharlieValue::string(&key).unwrap()];
        let result = execute_compiled(&compiled, config, &mut host).unwrap();
        assert_eq!(result.gas_used, 9);
        assert_eq!(record.to_json().unwrap(), serde_json::json!({}));
    }

    #[test]
    fn protocol2_developer_tool_requests_default_to_v1_and_reject_unknown_versions() {
        let request: CharlieCompileRequest = serde_json::from_value(serde_json::json!({
            "code": ": main value-delete ;", "requireMain": true
        }))
        .unwrap();
        assert_eq!(request.protocol_version, 1);
        assert!(compile_contract(&request)
            .unwrap_err()
            .contains("Unknown word: value-delete"));
        let request = CharlieCompileRequest {
            protocol_version: 2,
            ..request
        };
        assert!(compile_contract(&request).is_ok());
        let request = CharlieCompileRequest {
            protocol_version: 4,
            ..request
        };
        assert_eq!(
            compile_contract(&request).unwrap_err(),
            "Unsupported Charlie protocol version: 4"
        );

        let request: CharlieExecuteRequest = serde_json::from_value(serde_json::json!({
            "code": "value-delete", "stack": [{"gone": null, "kept": null}, "gone"], "protocolVersion": 2
        })).unwrap();
        let result = execute_pure(&request).unwrap();
        assert_eq!(result.stack, vec![serde_json::json!({"kept": null})]);
        assert_eq!(result.gas_used, "7");
        let request = CharlieExecuteRequest {
            protocol_version: 4,
            ..request
        };
        assert_eq!(
            execute_pure(&request).unwrap_err(),
            "Unsupported Charlie protocol version: 4"
        );
    }

    #[test]
    fn nu_test_rules_reject_compilation_execution_mismatch_before_running() {
        for (compile_rules, run_rules) in [
            (CharlieRules::V1, CharlieRules::TestFuture),
            (CharlieRules::TestFuture, CharlieRules::V1),
        ] {
            let compiled = compile_program(": main msg-value@ ;", true, compile_rules).unwrap();
            assert_eq!(compiled.rules(), compile_rules);
            let mut config = compiled_config();
            config.rules = run_rules;
            let mut host = |request, _| panic!("mismatch reached host: {request:?}");
            let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
            assert_eq!(
                error,
                CharlieRunError {
                    error: "Charlie compilation rules differ from execution rules".to_owned(),
                    gas_used: 0,
                    gas_remaining: 1_000,
                    instruction_count: 0,
                }
            );
        }
    }

    #[test]
    fn nu_test_native_words_follow_the_selected_activation_context() {
        const ACTIVATION: u64 = 42;
        for height in [ACTIVATION - 1, ACTIVATION, ACTIVATION + 1] {
            // The node selects rules from height; Charlie consumes that resolved
            // context and does not know or invent an activation schedule.
            let rules = if height < ACTIVATION {
                CharlieRules::V1
            } else {
                CharlieRules::TestFuture
            };
            for word in ["nu-test-host@", "nu-test-builtin"] {
                let code = format!(": main {word} ;");
                let compiled = compile_program(&code, true, rules);
                if height < ACTIVATION {
                    assert_eq!(compiled.unwrap_err(), format!("main: Unknown word: {word}"));
                    continue;
                }
                let compiled = compiled.unwrap();
                let mut config = compiled_config();
                config.rules = rules;
                let mut requests = 0;
                let mut host = |request, gas_remaining| {
                    assert!(matches!(request, CharlieHostRequest::TestFuture));
                    assert_eq!(gas_remaining, 982);
                    requests += 1;
                    Ok(CharlieHostOutcome::value(CharlieValue::bool(true), 3))
                };
                let result = execute_compiled(&compiled, config, &mut host).unwrap();
                assert_eq!(result.stack[0].to_json().unwrap(), JsonValue::Bool(true));
                assert_eq!(result.instruction_count, 1);
                if word == "nu-test-host@" {
                    assert_eq!(requests, 1);
                    assert_eq!(result.gas_used, 21);
                } else {
                    assert_eq!(requests, 0);
                    assert_eq!(result.gas_used, 6);
                }
            }
        }
        // Standalone bridge DTOs default to V1 and cannot select test-only rules.
        assert_eq!(
            execute(": main nu-test-host@ ;", Some("main")).unwrap_err(),
            "main: Unknown word: nu-test-host@"
        );
    }

    #[test]
    fn nu_test_shadowing_preserves_user_and_local_words_and_their_gas() {
        for (code, expected_gas, expected_instructions) in [
            (
                ": nu-test-host@ 17 ; : nu-test-builtin 19 ; : main nu-test-host@ nu-test-builtin + ;",
                27,
                5,
            ),
            (
                ": pick-test { nu-test-host@ nu-test-builtin } nu-test-host@ nu-test-builtin + ; : main 17 19 pick-test ;",
                28,
                6,
            ),
        ] {
            for rules in [CharlieRules::V1, CharlieRules::TestFuture] {
                let compiled = compile_program(code, true, rules).unwrap();
                let mut config = compiled_config();
                config.rules = rules;
                config.gas_costs = BTreeMap::from([
                    ("nu-test-host@".to_owned(), 11),
                    ("nu-test-builtin".to_owned(), 13),
                ]);
                let mut host = |request, _| panic!("shadowed word reached host: {request:?}");
                let result = execute_compiled(&compiled, config, &mut host).unwrap();
                assert_eq!(result.stack[0].int_decimal_string().as_deref(), Some("36"));
                assert_eq!(result.gas_used, expected_gas);
                assert_eq!(result.instruction_count, expected_instructions);
                if rules == CharlieRules::V1 {
                    assert!(compiled.metadata().referenced_host_words.is_empty());
                } else {
                    // Conservative metadata does not prevent user/local
                    // shadowing or authorize a native operation.
                    assert_eq!(compiled.metadata().referenced_host_words, ["nu-test-host@"]);
                }
            }
        }
    }

    #[test]
    fn nu_test_runtime_gates_disabled_native_operations_before_host_effects() {
        for word in ["nu-test-host@", "nu-test-builtin"] {
            let mut compiled =
                compile_program(&format!(": main {word} ;"), true, CharlieRules::TestFuture)
                    .unwrap();
            // Even an incorrectly labelled derived program cannot bypass the
            // operation gate. Normal execution rejects rule mismatch first.
            compiled.rules = CharlieRules::V1;
            let mut host = |request, _| panic!("disabled operation reached host: {request:?}");
            let error = execute_compiled(&compiled, compiled_config(), &mut host).unwrap_err();
            assert_eq!(error.error, format!("Unknown word: {word}"));
            assert_eq!(error.gas_used, 1);
            assert_eq!(error.instruction_count, 1);
        }
    }

    #[test]
    fn nu_test_native_price_is_paid_before_the_host_runs() {
        for (word, gas_limit) in [("nu-test-host@", 17), ("nu-test-builtin", 5)] {
            let compiled =
                compile_program(&format!(": main {word} ;"), true, CharlieRules::TestFuture)
                    .unwrap();
            let mut config = compiled_config();
            config.rules = CharlieRules::TestFuture;
            config.gas_limit = gas_limit;
            let mut host = |request, _| panic!("unfunded operation reached host: {request:?}");
            let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
            assert_eq!(error.error, "Out of gas");
            assert_eq!(error.gas_used, gas_limit);
            assert_eq!(error.gas_remaining, 0);
            assert_eq!(error.instruction_count, 1);
        }
    }

    #[test]
    fn compiled_program_is_shareable_with_fresh_thread_execution_containers() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CompiledProgram>();
        let compiled = std::sync::Arc::new(
            compile_program(
                r#": main value-record dup msg-value@ value-list value-push swap "items" value! ;"#,
                true,
                CharlieRules::V1,
            )
            .unwrap(),
        );
        let retained_bytes = compiled.retained_bytes();
        let workers: Vec<_> = (0..8)
            .map(|value| {
                let compiled = compiled.clone();
                std::thread::spawn(move || {
                    let mut host = |request, _gas_remaining| match request {
                        CharlieHostRequest::MessageValue => Ok(CharlieHostOutcome::value(
                            CharlieValue::int_decimal(value.to_string())?,
                            0,
                        )),
                        request => panic!("unexpected host request: {request:?}"),
                    };
                    let mut previous: Option<CharlieRunResult> = None;
                    for _ in 0..3 {
                        let result = execute_compiled(&compiled, compiled_config(), &mut host)
                            .expect("shared program execution");
                        let json = result.stack[0].to_json().unwrap();
                        assert_eq!(
                            json,
                            serde_json::json!({
                                "items": [{ BIGINT_MARKER: value.to_string() }]
                            })
                        );
                        if let Some(previous) = previous {
                            let Value::Record(old) = &previous.stack[0].0 else {
                                panic!("execution must construct a record");
                            };
                            old.borrow_mut().insert("other-run".to_owned(), Value::Null);
                            assert_eq!(result.stack[0].to_json().unwrap(), json);
                        }
                        assert_eq!(compiled.retained_bytes(), retained_bytes);
                        previous = Some(result);
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
    }

    #[test]
    fn compiled_program_literals_and_failure_do_not_change_later_execution() {
        let compiled = compile_program(
            r#": scalar { x } x case/ -0x10000000000000001 of "negative" endof 0 of "zero" endof 0x10000000000000001 of "positive" endof true of "boolean" endof null of "null" endof "text" of "string" endof default drop "other" /case ;
               : main -18446744073709551617 scalar 0 scalar 18446744073709551617 scalar true scalar null scalar "text" scalar 1 scalar ;"#,
            true,
        CharlieRules::V1)
        .unwrap();
        let mut host = |request, _gas_remaining| panic!("unexpected request: {request:?}");
        let mut low_gas = compiled_config();
        low_gas.gas_limit = 1;
        let error = execute_compiled(&compiled, low_gas, &mut host).unwrap_err();
        assert_eq!(error.error, "Out of gas");
        let expected = [
            "negative", "zero", "positive", "boolean", "null", "string", "other",
        ];
        let first = execute_compiled(&compiled, compiled_config(), &mut host).unwrap();
        let second = execute_compiled(&compiled, compiled_config(), &mut host).unwrap();
        for result in [&first, &second] {
            let stack: Vec<_> = result
                .stack
                .iter()
                .map(|value| value.as_str().unwrap())
                .collect();
            assert_eq!(stack, expected);
        }
        assert_eq!(first.gas_used, second.gas_used);
        assert_eq!(first.instruction_count, second.instruction_count);
    }

    #[test]
    fn compiled_program_retained_bytes_include_reserved_capacity() {
        let mut compiled = compile_program(r#": main "hello" ;"#, true, CharlieRules::V1).unwrap();
        let original = compiled.retained_bytes();
        let body = &mut compiled.program.definitions[0].1.body;
        let before = body.capacity();
        body.reserve_exact(23);
        let added = (body.capacity() - before) * std::mem::size_of::<Instr>();
        assert_eq!(compiled.retained_bytes(), original + added);
        let original = compiled.retained_bytes();
        let before = compiled.metadata.definitions[0].capacity();
        compiled.metadata.definitions[0].reserve_exact(100);
        let added = compiled.metadata.definitions[0].capacity() - before;
        assert_eq!(compiled.retained_bytes(), original + added);
        let original = compiled.retained_bytes();
        let Instr::Push(Literal::String(value)) = &mut compiled.program.definitions[0].1.body[0]
        else {
            panic!("expected string literal");
        };
        let before = value.capacity();
        value.reserve_exact(100);
        let added = value.capacity() - before;
        assert_eq!(compiled.retained_bytes(), original + added);
    }

    #[test]
    fn compiled_sorted_dictionary_preserves_latest_definition_and_gas() {
        let code = ": z 1 ; : a z ; : z 2 ; : main a z + ;";
        let compiled = compile_program(code, true, CharlieRules::V1).unwrap();
        assert_eq!(compiled.metadata().definitions, ["a", "main", "z"]);
        assert_eq!(compiled.metadata().instruction_count, 5);
        let pure = execute(code, Some("main")).unwrap();
        let mut host = |request, _gas_remaining| panic!("unexpected request: {request:?}");
        let result = execute_compiled(&compiled, compiled_config(), &mut host).unwrap();
        assert_eq!(result.stack[0].int_decimal_string().as_deref(), Some("4"));
        assert_eq!(result.gas_used.to_string(), pure.gas_used);
        assert_eq!(result.instruction_count, pure.instruction_count);
    }

    #[test]
    fn compiled_host_requests_preserve_argument_order_and_stack_effects() {
        let compiled = compile_program(
            r#": main
            "claimed" "signature" "message" verify-sig drop
            "account" get-balance drop
            "account" "remote-slot" load-storage drop
            "local-slot" storage@ drop
            41 "write-slot" store-storage
            "delete-slot" delete-storage
            42 "event" emit-event
            43 "recipient" transfer!
            44 "method" "child" contract-call! drop
            45 "value-method" "value-child" 46 contract-call-value! drop
            47 "source" "salt" contract-deploy! drop
            48 "scheduled-method" "scheduled-child" 49 50 schedule-call! drop
            "schedule-id" cancel-schedule! drop
            "field" msg@ drop
            msg-sender@ drop tx-origin@ drop top-level-caller@ drop
            msg-value@ drop msg-data@ drop contract-address@ drop
            tx-id@ drop block-index@ drop timestamp-ms@ drop ;"#,
            true,
            CharlieRules::V1,
        )
        .unwrap();
        let mut count = 0;
        let mut host = |request, _gas_remaining| {
            count += 1;
            let returns_value = match request {
                CharlieHostRequest::VerifySignature {
                    claimed_address,
                    signature,
                    message,
                } => {
                    assert_eq!(
                        (
                            claimed_address.as_str(),
                            signature.as_str(),
                            message.as_str()
                        ),
                        ("claimed", "signature", "message")
                    );
                    true
                }
                CharlieHostRequest::NativeBalance { address } => {
                    assert_eq!(address, "account");
                    true
                }
                CharlieHostRequest::StorageGet { account, slot } => {
                    assert_eq!(
                        (account.as_deref(), slot.as_str()),
                        if account.is_some() {
                            (Some("account"), "remote-slot")
                        } else {
                            (None, "local-slot")
                        }
                    );
                    true
                }
                CharlieHostRequest::StorageSet { slot, value } => {
                    assert_eq!(slot, "write-slot");
                    assert_eq!(value.int_decimal_string().as_deref(), Some("41"));
                    false
                }
                CharlieHostRequest::StorageDelete { slot } => {
                    assert_eq!(slot, "delete-slot");
                    false
                }
                CharlieHostRequest::EmitEvent { name, data } => {
                    assert_eq!(name, "event");
                    assert_eq!(data.int_decimal_string().as_deref(), Some("42"));
                    false
                }
                CharlieHostRequest::NativeTransfer { to, amount } => {
                    assert_eq!(to, "recipient");
                    assert_eq!(amount.int_decimal_string().as_deref(), Some("43"));
                    false
                }
                CharlieHostRequest::ContractCall {
                    address,
                    method,
                    data,
                    value,
                } => {
                    if let Some(value) = value {
                        assert_eq!(
                            (address.as_str(), method.as_str()),
                            ("value-child", "value-method")
                        );
                        assert_eq!(data.int_decimal_string().as_deref(), Some("45"));
                        assert_eq!(value.int_decimal_string().as_deref(), Some("46"));
                    } else {
                        assert_eq!((address.as_str(), method.as_str()), ("child", "method"));
                        assert_eq!(data.int_decimal_string().as_deref(), Some("44"));
                    }
                    true
                }
                CharlieHostRequest::ContractDeploy {
                    init_data,
                    code,
                    salt,
                } => {
                    assert_eq!((code.as_str(), salt.as_str()), ("source", "salt"));
                    assert_eq!(init_data.int_decimal_string().as_deref(), Some("47"));
                    true
                }
                CharlieHostRequest::ScheduleCall {
                    address,
                    method,
                    data,
                    delay_blocks,
                    gas_limit,
                } => {
                    assert_eq!(
                        (address.as_str(), method.as_str()),
                        ("scheduled-child", "scheduled-method")
                    );
                    assert_eq!(data.int_decimal_string().as_deref(), Some("48"));
                    assert_eq!(delay_blocks.int_decimal_string().as_deref(), Some("49"));
                    assert_eq!(gas_limit.int_decimal_string().as_deref(), Some("50"));
                    true
                }
                CharlieHostRequest::CancelSchedule { schedule_id } => {
                    assert_eq!(schedule_id, "schedule-id");
                    true
                }
                CharlieHostRequest::MessageField { key } => {
                    assert_eq!(key, "field");
                    true
                }
                CharlieHostRequest::MessageSender
                | CharlieHostRequest::TransactionOrigin
                | CharlieHostRequest::TopLevelCaller
                | CharlieHostRequest::MessageValue
                | CharlieHostRequest::MessageData
                | CharlieHostRequest::ContractAddress
                | CharlieHostRequest::TransactionId
                | CharlieHostRequest::ChainId
                | CharlieHostRequest::GenesisHash
                | CharlieHostRequest::BlockIndex
                | CharlieHostRequest::TimestampMillis => true,
                request => panic!("unexpected host request: {request:?}"),
            };
            Ok(if returns_value {
                CharlieHostOutcome::value(CharlieValue::bool(false), 0)
            } else {
                CharlieHostOutcome::empty(0)
            })
        };
        let mut config = compiled_config();
        config.stack.push(CharlieValue::string("sentinel").unwrap());
        let execution = execute_compiled(&compiled, config, &mut host).unwrap();
        assert_eq!(count, 23);
        assert_eq!(execution.stack.len(), 1);
        assert_eq!(execution.stack[0].as_str(), Some("sentinel"));
    }

    #[test]
    fn compiled_host_argument_underflow_precedes_type_errors_without_calling_host() {
        let compiled = compile_program(": main contract-call! ;", true, CharlieRules::V1).unwrap();
        let mut host =
            |_request, _gas_remaining| panic!("invalid arguments must not reach the host");
        for (stack, expected) in [
            (vec![CharlieValue::bool(true)], "DS underflow"),
            (
                vec![
                    CharlieValue::null(),
                    CharlieValue::null(),
                    CharlieValue::bool(true),
                ],
                "contract-call! expects a string argument",
            ),
        ] {
            let mut config = compiled_config();
            config.stack = stack;
            let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
            assert_eq!(error.error, expected);
        }
    }

    #[test]
    fn native_host_failure_and_gas_exhaustion_leave_arguments_in_place() {
        let compiled = compile_program(": main 0 ;", true, CharlieRules::V1).unwrap();
        for fail_host in [false, true] {
            let mut host = |request, _gas_remaining| {
                assert!(matches!(request, CharlieHostRequest::StorageSet { .. }));
                if fail_host {
                    Err("expected host failure".to_owned())
                } else {
                    Ok(CharlieHostOutcome::empty(101))
                }
            };
            let mut vm = Vm {
                rules: CharlieRules::V1,
                post_quantum_addresses: false,
                program: &compiled.program,
                stack: vec![Value::Int(BigInt::from(7)), Value::String("slot".into())],
                return_stack: Vec::new(),
                frames: Vec::new(),
                gas_remaining: BigInt::from(100),
                gas_used: BigInt::zero(),
                gas_costs: HashMap::new(),
                instruction_count: 0,
                limits: CharlieLimits::default(),
                native_host: Some(&mut host),
            };
            let before = vm.stack.clone();
            let error = vm.exec_word("store-storage").unwrap_err();
            assert_eq!(
                error,
                if fail_host {
                    "expected host failure"
                } else {
                    "Out of gas"
                }
            );
            assert_eq!(vm.stack.len(), before.len());
            assert!(vm.stack.iter().zip(&before).all(|(a, b)| value_equal(a, b)));
        }
    }

    #[test]
    fn native_host_requests_preserve_container_aliases() {
        let compiled = compile_program(
            ": main dup \"slot\" store-storage ;",
            true,
            CharlieRules::V1,
        )
        .unwrap();
        let record = Rc::new(RefCell::new(BTreeMap::new()));
        let mut host = |request, _gas_remaining| {
            let CharlieHostRequest::StorageSet { value, .. } = request else {
                panic!("expected storage write");
            };
            let Value::Record(received) = value.0 else {
                panic!("expected record");
            };
            assert!(Rc::ptr_eq(&record, &received));
            received
                .borrow_mut()
                .insert("host".into(), Value::Bool(true));
            Ok(CharlieHostOutcome::empty(0))
        };
        let mut config = compiled_config();
        config
            .stack
            .push(CharlieValue(Value::Record(Rc::clone(&record))));
        let execution = execute_compiled(&compiled, config, &mut host).unwrap();
        assert_eq!(execution.stack.len(), 1);
        assert_eq!(
            execution.stack[0].to_json().unwrap(),
            serde_json::json!({"host": true})
        );
    }

    #[test]
    fn compiled_machine_crosses_each_host_boundary_once() {
        let compiled = compile_program(
            r#": main "counter" storage@ 1+ dup "counter" store-storage ;"#,
            true,
            CharlieRules::V1,
        )
        .expect("compile");
        let mut requests = Vec::new();
        let mut stored = None;
        let execution = {
            let mut host = |request, _gas_remaining| {
                requests.push(format!("{request:?}"));
                match request {
                    CharlieHostRequest::StorageGet { slot, .. } => {
                        assert_eq!(slot, "counter");
                        Ok(CharlieHostOutcome::value(
                            CharlieValue::int_decimal("4")?,
                            0,
                        ))
                    }
                    CharlieHostRequest::StorageSet { slot, value } => {
                        assert_eq!(slot, "counter");
                        stored = value.int_decimal_string();
                        Ok(CharlieHostOutcome::empty(0))
                    }
                    request => panic!("unexpected host request: {request:?}"),
                }
            };
            execute_compiled(
                &compiled,
                CharlieRunConfig {
                    rules: CharlieRules::V1,
                    entry: Some("main".to_owned()),
                    stack: Vec::new(),
                    gas_limit: 1_000,
                    limits: CharlieLimits::default(),
                    gas_costs: BTreeMap::new(),
                },
                &mut host,
            )
            .expect("execute")
        };

        assert_eq!(requests.len(), 2);
        assert_eq!(stored.as_deref(), Some("5"));
        assert_eq!(
            execution
                .stack
                .last()
                .unwrap()
                .int_decimal_string()
                .as_deref(),
            Some("5")
        );
        assert!(
            execution.instruction_count < 20,
            "prefix execution was replayed"
        );
    }

    #[test]
    fn compiled_machine_rejects_a_missing_typed_host_result() {
        let compiled =
            compile_program(r#": main "counter" storage@ ;"#, true, CharlieRules::V1).unwrap();
        let mut host = |_request, _gas_remaining| Ok(CharlieHostOutcome::empty(0));
        let error = execute_compiled(
            &compiled,
            CharlieRunConfig {
                rules: CharlieRules::V1,
                entry: Some("main".to_owned()),
                stack: Vec::new(),
                gas_limit: 1_000,
                limits: CharlieLimits::default(),
                gas_costs: BTreeMap::new(),
            },
            &mut host,
        )
        .expect_err("storage read requires a value");
        assert!(error.error.contains("returned no value for storage@"));
    }

    #[test]
    fn container_equality_uses_deterministic_value_semantics() {
        let list = execute(
            "value-list 1 over value-push value-list 1 over value-push =",
            None,
        )
        .expect("list equality");
        assert_eq!(list.stack.last(), Some(&JsonValue::Bool(true)));
        let record = execute(
            r#"value-record dup 1 swap "x" value! value-record dup 1 swap "x" value! ="#,
            None,
        )
        .expect("record equality");
        assert_eq!(record.stack.last(), Some(&JsonValue::Bool(true)));
    }

    #[test]
    fn canonical_names_are_bounded_lowercase_ascii_segments() {
        for name in [
            "alice",
            "kitchen-tablet",
            "home.treasury",
            "garage.controller-2",
        ] {
            let result = execute(&format!("\"{name}\" canonical-name?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(true)], "{name}");
        }
        for name in [
            "",
            "Alice",
            "-alice",
            "alice-",
            "alice..device",
            "alice_device",
            "équipement",
        ] {
            let result = execute(&format!("\"{name}\" canonical-name?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(false)], "{name}");
        }
        let oversized = "a".repeat(97);
        let result = execute(&format!("\"{oversized}\" canonical-name?"), None).unwrap();
        assert_eq!(result.stack, vec![JsonValue::Bool(false)]);
    }

    #[test]
    fn account_address_predicate_rejects_reserved_and_noncanonical_namespaces() {
        for address in [
            "0x1111111111111111111111111111111111111111",
            "0xbfffffffffffffffffffffffffffffffffffffff",
        ] {
            let result = execute(&format!("\"{address}\" account-address?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(true)], "{address}");
        }
        for address in [
            "0xC011111111111111111111111111111111111111",
            "0xc011111111111111111111111111111111111111",
            "0xc111111111111111111111111111111111111111",
            "0x0000000000000000000000000000000000001000",
            "0x0000000000000000000000000000000000001001",
            "0x0000000000000000000000000000000000001002",
            "0x1234",
        ] {
            let result = execute(&format!("\"{address}\" account-address?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(false)], "{address}");
        }
    }

    #[test]
    fn canonical_address_predicate_requires_lowercase_fixed_width_hex() {
        for address in [
            "0x1111111111111111111111111111111111111111",
            "0xc011111111111111111111111111111111111111",
            "0x0000000000000000000000000000000000001000",
        ] {
            let result = execute(&format!("\"{address}\" canonical-address?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(true)], "{address}");
        }
        for address in [
            "0xC011111111111111111111111111111111111111",
            "0x111111111111111111111111111111111111111G",
            "0x1234",
        ] {
            let result = execute(&format!("\"{address}\" canonical-address?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(false)], "{address}");
        }
    }

    #[test]
    fn contract_address_predicate_accepts_only_reserved_contract_namespaces() {
        for address in [
            "0xc011111111111111111111111111111111111111",
            "0xc111111111111111111111111111111111111111",
            "0x0000000000000000000000000000000000001000",
        ] {
            let result = execute(&format!("\"{address}\" contract-address?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(true)], "{address}");
        }
        for address in [
            "0x1111111111111111111111111111111111111111",
            "0xC011111111111111111111111111111111111111",
            "0x1234",
        ] {
            let result = execute(&format!("\"{address}\" contract-address?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(false)], "{address}");
        }
    }

    #[test]
    fn file_cid_predicate_matches_the_canonical_file_profile() {
        for cid in [
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            "bafybeiao7cvcysbrpzqeapfsl57objgfoug63mnx65ei62c3f2ozomrw6y",
        ] {
            let result = execute(&format!("\"{cid}\" file-cid?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(true)], "{cid}");
        }
        for cid in [
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvykv",
            "Bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            "QmYwAPJzv5CZsnAzt8auVZRnGiQUc9bc2vD5R8K5qV6f4k",
            "baaaa",
        ] {
            let result = execute(&format!("\"{cid}\" file-cid?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(false)], "{cid}");
        }
    }

    #[test]
    fn service_target_predicate_is_printable_ascii_and_bounded() {
        for target in [
            "mqtt://broker.lan/riadchain/garage",
            "http://home-assistant.lan:8123/api",
            "connect://backup-node.lan:9480",
        ] {
            let result = execute(&format!("\"{target}\" service-target?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(true)], "{target}");
        }
        for target in ["", "contains space", "line\nbreak"] {
            let result = execute(&format!("\"{target}\" service-target?"), None).unwrap();
            assert_eq!(result.stack, vec![JsonValue::Bool(false)], "{target:?}");
        }
        let oversized = "x".repeat(257);
        let result = execute(&format!("\"{oversized}\" service-target?"), None).unwrap();
        assert_eq!(result.stack, vec![JsonValue::Bool(false)]);
    }

    #[test]
    fn null_has_one_canonical_language_spelling() {
        let result = execute("null null?", None).expect("canonical null spelling");
        assert_eq!(result.stack, vec![JsonValue::Bool(true)]);
        assert!(compile_program(": main nil ;", true, CharlieRules::V1).is_err());
        assert!(compile_program(": main nil? ;", true, CharlieRules::V1).is_err());
    }

    fn bigint_json(value: &str) -> JsonValue {
        let mut marker = Map::new();
        marker.insert(
            BIGINT_MARKER.to_string(),
            JsonValue::String(value.to_string()),
        );
        JsonValue::Object(marker)
    }

    #[test]
    fn direct_integer_values_are_lossless_bounded_and_still_governed_by_the_vm() {
        use crate::contract_value::MAX_CONTRACT_INTEGER_BITS;

        let maximum = CharlieValue::int(u128::MAX).unwrap();
        assert_eq!(
            u128::try_from(maximum.as_int().unwrap()).unwrap(),
            u128::MAX
        );
        assert_eq!(
            maximum.to_json().unwrap(),
            bigint_json(&u128::MAX.to_string())
        );
        assert_eq!(
            CharlieValue::int(-1).unwrap().as_int().unwrap(),
            &BigInt::from(-1)
        );
        assert!(CharlieValue::string("7").unwrap().as_int().is_none());
        assert!(CharlieValue::bool(true).as_int().is_none());
        let bound = BigInt::one() << MAX_CONTRACT_INTEGER_BITS as usize;
        assert!(CharlieValue::int(&bound - BigInt::one()).is_ok());
        assert_eq!(
            CharlieValue::int(bound).unwrap_err(),
            "Contract integer bit limit exceeded"
        );

        let compiled = compile_program(": main msg-value@ ;", true, CharlieRules::V1).unwrap();
        let mut host = |request, _gas_remaining| match request {
            CharlieHostRequest::MessageValue => {
                Ok(CharlieHostOutcome::value(CharlieValue::int(256)?, 0))
            }
            request => panic!("unexpected host request: {request:?}"),
        };
        let mut config = compiled_config();
        config.limits.max_big_int_bits = 8;
        let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
        assert_eq!(error.error, "BigInt exceeds maximum bit length");
        assert_eq!(error.gas_used, 1);
    }

    #[test]
    fn direct_string_values_check_utf8_bytes_and_lower_vm_limits() {
        use crate::contract_value::MAX_CONTRACT_TEXT_BYTES;

        let maximum = CharlieValue::string("é".repeat(MAX_CONTRACT_TEXT_BYTES / 2)).unwrap();
        assert_eq!(maximum.as_str().unwrap().len(), MAX_CONTRACT_TEXT_BYTES);
        assert_eq!(
            CharlieValue::string("x".repeat(MAX_CONTRACT_TEXT_BYTES + 1)).unwrap_err(),
            "Contract value text limit exceeded"
        );
        assert_eq!(
            CharlieValue::string("é".repeat(MAX_CONTRACT_TEXT_BYTES / 2 + 1)).unwrap_err(),
            "Contract value text limit exceeded"
        );

        let compiled =
            compile_program(": main msg-sender@ drop true ;", true, CharlieRules::V1).unwrap();
        let mut host = |request, _gas_remaining| match request {
            CharlieHostRequest::MessageSender => {
                Ok(CharlieHostOutcome::value(CharlieValue::string("long")?, 0))
            }
            request => panic!("unexpected host request: {request:?}"),
        };
        let mut config = compiled_config();
        config.limits.max_string_chars = 3;
        let error = execute_compiled(&compiled, config, &mut host).unwrap_err();
        assert_eq!(error.error, "string exceeds maximum length");
        assert_eq!(error.gas_used, 1);
    }

    #[test]
    fn integer_fits_checks_width_without_constructing_large_bound_literals() {
        for (source, expected) in [
            ("255 8 false integer-fits?", true),
            ("256 8 false integer-fits?", false),
            ("-1 8 false integer-fits?", false),
            ("-128 8 true integer-fits?", true),
            ("-129 8 true integer-fits?", false),
            ("127 8 true integer-fits?", true),
            ("128 8 true integer-fits?", false),
            ("0 1 true integer-fits?", true),
            ("-1 1 true integer-fits?", true),
        ] {
            assert_eq!(
                execute(source, None).unwrap().stack,
                vec![JsonValue::Bool(expected)],
                "{source}"
            );
        }
        let result = execute_with_limits(
            "1 256 false integer-fits? -1 256 true integer-fits?",
            None,
            Vec::new(),
            CharlieLimits {
                max_big_int_bits: 64,
                ..CharlieLimits::default()
            },
        )
        .unwrap();
        assert_eq!(
            result.stack,
            vec![JsonValue::Bool(true), JsonValue::Bool(true)]
        );
        for source in [
            "1 0 false integer-fits?",
            "1 65537 true integer-fits?",
            "1 8 1 integer-fits?",
            "null 8 true integer-fits?",
            r#""255" 8 false integer-fits?"#,
            r#"255 "8" false integer-fits?"#,
            "true 8 false integer-fits?",
        ] {
            assert!(execute(source, None).is_err(), "{source}");
        }
        let small = execute("1 256 false integer-fits?", None).unwrap();
        let large = execute(
            &format!("{} 256 false integer-fits?", BigInt::one() << 255usize),
            None,
        )
        .unwrap();
        assert_eq!(large.stack, vec![JsonValue::Bool(true)]);
        assert_eq!(
            large.gas_used.parse::<u64>().unwrap() - small.gas_used.parse::<u64>().unwrap(),
            31
        );
    }

    #[test]
    fn immutable_contract_values_thaw_fresh_containers_and_freeze_without_json() {
        let stored = ContractValue::record(BTreeMap::from([(
            "items".into(),
            ContractValue::list(vec![ContractValue::int(7).unwrap()]).unwrap(),
        )]))
        .unwrap();
        let first = CharlieValue::from_contract_value(&stored).unwrap();
        let second = CharlieValue::from_contract_value(&stored).unwrap();
        let Value::Record(record) = &first.0 else {
            panic!("expected record")
        };
        let Value::List(list) = record.borrow().get("items").unwrap().clone() else {
            panic!("expected list")
        };
        list.borrow_mut().push(Value::Int(BigInt::from(8)));
        assert_ne!(first.to_contract_value().unwrap(), stored);
        assert_eq!(second.to_contract_value().unwrap(), stored);
        assert_eq!(stored.get("items").unwrap().as_array().unwrap().len(), 1);

        let reserved = ContractValue::record(BTreeMap::from([(
            BIGINT_MARKER.into(),
            ContractValue::string("7").unwrap(),
        )]))
        .unwrap();
        assert_eq!(
            CharlieValue::from_contract_value(&reserved)
                .unwrap()
                .to_contract_value()
                .unwrap(),
            reserved
        );
        assert_eq!(
            CharlieValue::from_contract_value(&reserved)
                .unwrap()
                .to_json()
                .unwrap_err(),
            "Contract record is ambiguous in the signed JSON bridge"
        );

        let cyclic = Rc::new(RefCell::new(Vec::new()));
        cyclic.borrow_mut().push(Value::List(Rc::clone(&cyclic)));
        let cyclic_value = CharlieValue(Value::List(Rc::clone(&cyclic)));
        assert_eq!(
            cyclic_value.to_contract_value().unwrap_err(),
            "Cyclic Charlie value is not allowed"
        );
        assert_eq!(
            cyclic_value.to_json().unwrap_err(),
            "Cyclic Charlie value is not allowed"
        );
        cyclic.borrow_mut().clear();

        // Generic typed values do not override the machine's governed limits.
        let compiled = compile_program(": main ;", true, CharlieRules::V1).unwrap();
        let mut host = |_request, _gas_remaining| panic!("pure call must not request a host");
        let error = execute_compiled(
            &compiled,
            CharlieRunConfig {
                rules: CharlieRules::V1,
                entry: Some("main".into()),
                stack: vec![
                    CharlieValue::from_contract_value(&ContractValue::int(256).unwrap()).unwrap(),
                ],
                gas_limit: 100,
                limits: CharlieLimits {
                    max_big_int_bits: 8,
                    ..CharlieLimits::default()
                },
                gas_costs: BTreeMap::new(),
            },
            &mut host,
        )
        .unwrap_err();
        assert_eq!(error.error, "BigInt exceeds maximum bit length");
    }

    #[test]
    fn runtime_freeze_bounds_shared_dag_expansion_for_typed_and_json_outputs() {
        // Only thirteen small containers and one 32 KiB string are live, but
        // independently copying every alias would expand the string to 128 MiB.
        let mut shared = Value::List(Rc::new(RefCell::new(vec![Value::String(
            "x".repeat(32 * 1024),
        )])));
        for _ in 0..12 {
            shared = Value::List(Rc::new(RefCell::new(vec![shared.clone(), shared])));
        }
        let value = CharlieValue(shared);
        assert_eq!(
            value.to_contract_value().unwrap_err(),
            "Contract value byte limit exceeded"
        );
        assert_eq!(
            value.to_json().unwrap_err(),
            "Contract value byte limit exceeded"
        );
    }

    #[test]
    fn runtime_freeze_preserves_shared_values_and_thaws_independent_containers() {
        let shared = Value::List(Rc::new(RefCell::new(vec![Value::Int(BigInt::from(7))])));
        let value = CharlieValue(Value::List(Rc::new(RefCell::new(vec![
            shared.clone(),
            shared,
        ]))));
        let frozen = value.to_contract_value().unwrap();
        assert_eq!(frozen.as_array().unwrap()[0], frozen.as_array().unwrap()[1]);
        assert_eq!(
            value.to_json().unwrap(),
            JsonValue::Array(vec![
                JsonValue::Array(vec![bigint_json("7")]),
                JsonValue::Array(vec![bigint_json("7")]),
            ])
        );
        let thawed = CharlieValue::from_contract_value(&frozen).unwrap();
        let Value::List(outer) = &thawed.0 else {
            panic!("expected list")
        };
        let borrowed = outer.borrow();
        let (Value::List(first), Value::List(second)) = (&borrowed[0], &borrowed[1]) else {
            panic!("expected nested lists")
        };
        assert!(!Rc::ptr_eq(first, second));
        first.borrow_mut().push(Value::Null);
        assert_eq!(second.borrow().len(), 1);
        assert_eq!(frozen.as_array().unwrap()[0].as_array().unwrap().len(), 1);
    }

    #[test]
    fn runtime_freeze_enforces_common_contract_value_bounds() {
        use crate::contract_value::{
            MAX_CONTRACT_CONTAINER_ITEMS, MAX_CONTRACT_INTEGER_BITS, MAX_CONTRACT_TEXT_BYTES,
            MAX_CONTRACT_VALUE_DEPTH,
        };

        for (value, error) in [
            (
                Value::Int(BigInt::one() << MAX_CONTRACT_INTEGER_BITS as usize),
                "Contract integer bit limit exceeded",
            ),
            (
                Value::String("x".repeat(MAX_CONTRACT_TEXT_BYTES + 1)),
                "Contract value text limit exceeded",
            ),
            (
                Value::List(Rc::new(RefCell::new(vec![
                    Value::Null;
                    MAX_CONTRACT_CONTAINER_ITEMS + 1
                ]))),
                "Contract value container limit exceeded",
            ),
            (
                Value::Record(Rc::new(RefCell::new(BTreeMap::from([(
                    "k".repeat(MAX_CONTRACT_TEXT_BYTES + 1),
                    Value::Null,
                )])))),
                "Contract value text limit exceeded",
            ),
        ] {
            let value = CharlieValue(value);
            assert_eq!(value.to_contract_value().unwrap_err(), error);
            assert_eq!(value.to_json().unwrap_err(), error);
        }
        let mut nested = Value::Null;
        for _ in 0..=MAX_CONTRACT_VALUE_DEPTH {
            nested = Value::List(Rc::new(RefCell::new(vec![nested])));
        }
        let nested = CharlieValue(nested);
        assert_eq!(
            nested.to_contract_value().unwrap_err(),
            "Contract value nesting limit exceeded"
        );
        assert_eq!(
            nested.to_json().unwrap_err(),
            "Contract value nesting limit exceeded"
        );
    }

    #[test]
    fn json_inputs_share_the_checked_contract_integer_parser() {
        for text in ["+1", "01", "-0", " 1", "1 "] {
            let marker = bigint_json(text);
            assert!(CharlieValue::from_json(&marker).is_err(), "{text:?}");
            assert!(
                execute_with_limits("", None, vec![marker], CharlieLimits::default()).is_err(),
                "{text:?}"
            );
        }
        assert!(CharlieValue::int_decimal("+1").is_err());
    }

    #[test]
    fn executes_definitions_locals_and_branches() {
        let result = execute(
            ": max-of { a b -- value } a b > if a else b then ; 7 11 max-of",
            None,
        )
        .unwrap();
        assert_eq!(result.stack, vec![bigint_json("11")]);
    }

    #[test]
    fn pick_uses_zero_based_offsets_after_consuming_the_index() {
        for (code, expected) in [
            ("10 0 pick", vec!["10", "10"]),
            ("10 20 0 pick", vec!["10", "20", "20"]),
            ("10 20 1 pick", vec!["10", "20", "10"]),
            ("10 20 30 2 pick", vec!["10", "20", "30", "10"]),
        ] {
            assert_eq!(
                execute(code, None).map(|execution| execution.stack),
                Ok(expected.into_iter().map(bigint_json).collect()),
                "program: {code}",
            );
        }
    }

    #[test]
    fn pick_rejects_offsets_outside_the_remaining_stack() {
        for code in [
            "0 pick".to_owned(),
            "10 1 pick".to_owned(),
            "10 20 2 pick".to_owned(),
            "10 20 3 pick".to_owned(),
            format!("10 {} pick", usize::MAX),
        ] {
            assert_eq!(
                execute(&code, None).unwrap_err(),
                "DS underflow",
                "program: {code}",
            );
        }
    }

    #[test]
    fn pick_rejects_negative_offsets() {
        assert_eq!(
            execute("10 -1 pick", None).unwrap_err(),
            "Invalid stack index",
        );
    }

    #[test]
    fn compiled_pick_preserves_typed_stack_values() {
        let compiled = compile_program(": main 1 pick ;", true, CharlieRules::V1).unwrap();
        let mut host = |_request, _gas_remaining| panic!("pick must not call the host");
        let result = execute_compiled(
            &compiled,
            CharlieRunConfig {
                rules: CharlieRules::V1,
                entry: Some("main".to_owned()),
                stack: vec![
                    CharlieValue::bool(true),
                    CharlieValue::string("top").unwrap(),
                ],
                gas_limit: 100,
                limits: CharlieLimits::default(),
                gas_costs: BTreeMap::new(),
            },
            &mut host,
        )
        .unwrap();
        assert_eq!(
            result
                .stack
                .iter()
                .map(|value| value.to_json().unwrap())
                .collect::<Vec<_>>(),
            vec![
                JsonValue::Bool(true),
                JsonValue::String("top".to_owned()),
                JsonValue::Bool(true)
            ],
        );
    }

    #[test]
    fn executes_loops_and_local_updates() {
        let result = execute(
            ": sum-to { n -- value } 0 { total } begin n 0 > while total n + set> total n 1- set> n repeat total ; 5 sum-to",
            None,
        )
        .unwrap();
        assert_eq!(result.stack, vec![bigint_json("15")]);
    }

    fn assert_loop_exit(code: &str, expected: &[&str]) {
        let result = execute_pure(&CharlieExecuteRequest {
            code: code.to_owned(),
            entry: Some("main".to_owned()),
            stack: Vec::new(),
            gas_limit: Some("1000".to_owned()),
            limits: None,
            gas_costs: BTreeMap::new(),
            protocol_version: 1,
        });
        assert_eq!(
            result.map(|execution| execution.stack),
            Ok(expected.iter().map(|value| bigint_json(value)).collect()),
            "program: {code}",
        );
    }

    #[test]
    fn exit_from_until_preserves_the_return_value() {
        assert_loop_exit(": main begin 0 exit until 99 ;", &["0"]);
    }

    #[test]
    fn exit_from_again_preserves_the_return_value() {
        assert_loop_exit(": main begin 7 exit again 99 ;", &["7"]);
    }

    #[test]
    fn exit_from_while_condition_preserves_the_return_value() {
        assert_loop_exit(": main begin 0 exit while 98 repeat 99 ;", &["0"]);
    }

    #[test]
    fn exit_from_while_body_preserves_the_return_value() {
        assert_loop_exit(": main begin true while 7 exit repeat 99 ;", &["7"]);
    }

    #[test]
    fn exit_from_nested_loops_exits_the_definition() {
        assert_loop_exit(
            ": main begin true while begin true if 7 exit then again repeat 99 ;",
            &["7"],
        );
    }

    #[test]
    fn exit_from_a_called_word_does_not_exit_the_callers_loop() {
        assert_loop_exit(
            ": early 7 exit 99 ; : main 0 { count } begin count 2 < while early count 1+ set> count repeat 8 ;",
            &["7", "7", "8"],
        );
    }

    #[test]
    fn mutates_shared_contract_values() {
        let result = execute(
            r#": main value-record dup 7 swap "count" value! "count" value@ ;"#,
            Some("main"),
        )
        .unwrap();
        assert_eq!(result.stack, vec![bigint_json("7")]);
    }

    #[test]
    fn record_keys_follow_value_semantics_without_javascript_prototypes() {
        for key in [
            "__proto__",
            "prototype",
            "constructor",
            "toString",
            "valueOf",
            "hasOwnProperty",
            "isPrototypeOf",
            "propertyIsEnumerable",
            "toLocaleString",
        ] {
            let code = format!(
                r#": main value-record {{ untouched }}
                value-record {{ first }} value-record {{ second }}
                7 first "{key}" value! 9 second "{key}" value!
                first "{key}" value@ 7 =
                second "{key}" value@ 9 = and
                untouched "{key}" value@ null? and
                first second untouched ;"#
            );
            let expected = vec![
                JsonValue::Bool(true),
                serde_json::json!({ key: { BIGINT_MARKER: "7" } }),
                serde_json::json!({ key: { BIGINT_MARKER: "9" } }),
                serde_json::json!({}),
            ];
            let pure = execute(&code, Some("main")).unwrap();
            assert_eq!(pure.stack, expected, "{key}");
            let compiled = compile_program(&code, true, CharlieRules::V1).unwrap();
            let mut host = |request, _gas_remaining| panic!("unexpected host request: {request:?}");
            let native = execute_compiled(&compiled, compiled_config(), &mut host).unwrap();
            assert_eq!(
                native
                    .stack
                    .iter()
                    .map(CharlieValue::to_json)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                expected,
                "{key}"
            );
            assert_eq!(native.gas_used.to_string(), pure.gas_used, "{key}");
        }
    }

    #[test]
    fn rejects_excessively_nested_control_flow_without_overflowing_stack() {
        let depth = Parser::MAX_CONTROL_NESTING + 1;
        let code = format!(
            ": main true {} 1 {} ;",
            "if true ".repeat(depth),
            " then".repeat(depth)
        );
        let error = compile_contract(&CharlieCompileRequest {
            code,
            require_main: true,
            protocol_version: 1,
        })
        .unwrap_err();
        assert!(error.contains("control nesting exceeds limit"));
    }

    #[test]
    fn rejects_nested_input_values_outside_resource_limits() {
        let limits = CharlieLimits {
            max_string_chars: 4,
            ..CharlieLimits::default()
        };
        let error = execute_with_limits(
            "",
            None,
            vec![serde_json::json!({ "nested": ["12345"] })],
            limits,
        )
        .unwrap_err();
        assert_eq!(error, "string exceeds maximum length");
    }

    #[test]
    fn aggregate_memory_limit_preflights_sparse_list_growth() {
        let limits = CharlieLimits {
            max_memory_cells: 24,
            max_array_length: 16,
            ..CharlieLimits::default()
        };
        let allocate = "value-list dup null swap 7 value! ";
        let error = execute_with_limits(
            &format!("{allocate}{allocate}{allocate}"),
            None,
            Vec::new(),
            limits,
        )
        .unwrap_err();
        assert_eq!(error, "Memory cell limit exceeded");
    }

    #[test]
    fn rejects_self_referential_contract_values_without_recursing() {
        let error = execute(
            r#": main value-record dup dup "self" value! ;"#,
            Some("main"),
        )
        .unwrap_err();
        assert_eq!(error, "Cyclic Charlie value is not allowed");
    }

    #[test]
    fn rejected_self_referential_appends_leave_lists_unchanged_and_reclaimable() {
        let compiled = compile_program(": main value-push ;", true, CharlieRules::V1).unwrap();
        let mut host = |_request, _gas_remaining| panic!("append must not call the host");
        for _ in 0..128 {
            let list = Rc::new(RefCell::new(Vec::new()));
            let weak_list = Rc::downgrade(&list);
            let error = execute_compiled(
                &compiled,
                CharlieRunConfig {
                    rules: CharlieRules::V1,
                    entry: Some("main".to_owned()),
                    stack: vec![
                        CharlieValue(Value::List(Rc::clone(&list))),
                        CharlieValue(Value::List(Rc::clone(&list))),
                    ],
                    gas_limit: 100,
                    limits: CharlieLimits::default(),
                    gas_costs: BTreeMap::new(),
                },
                &mut host,
            )
            .unwrap_err();

            assert_eq!(error.error, "Cyclic Charlie value is not allowed");
            assert!(list.borrow().is_empty(), "rejected append mutated the list");
            drop(list);
            assert!(
                weak_list.upgrade().is_none(),
                "failed call retained its list"
            );
        }
    }

    #[test]
    fn rejected_indirect_cycle_appends_reclaim_every_container() {
        let compiled = compile_program(": main value-push ;", true, CharlieRules::V1).unwrap();
        let mut host = |_request, _gas_remaining| panic!("append must not call the host");
        for _ in 0..128 {
            let list = Rc::new(RefCell::new(Vec::new()));
            let record = Rc::new(RefCell::new(BTreeMap::from([(
                "parent".to_owned(),
                Value::List(Rc::clone(&list)),
            )])));
            let weak_list = Rc::downgrade(&list);
            let weak_record = Rc::downgrade(&record);
            let error = execute_compiled(
                &compiled,
                CharlieRunConfig {
                    rules: CharlieRules::V1,
                    entry: Some("main".to_owned()),
                    stack: vec![
                        CharlieValue(Value::Record(Rc::clone(&record))),
                        CharlieValue(Value::List(Rc::clone(&list))),
                    ],
                    gas_limit: 100,
                    limits: CharlieLimits::default(),
                    gas_costs: BTreeMap::new(),
                },
                &mut host,
            )
            .unwrap_err();

            assert_eq!(error.error, "Cyclic Charlie value is not allowed");
            assert!(list.borrow().is_empty(), "rejected append mutated the list");
            drop(record);
            drop(list);
            assert!(
                weak_record.upgrade().is_none(),
                "failed call retained its record"
            );
            assert!(
                weak_list.upgrade().is_none(),
                "failed call retained its list"
            );
        }
    }

    #[test]
    fn every_return_stack_push_obeys_the_governed_limit() {
        let limits = CharlieLimits {
            max_return_stack_depth: 1,
            ..CharlieLimits::default()
        };
        let rdup = execute_with_limits("1 >r rdup", None, Vec::new(), limits.clone()).unwrap_err();
        assert_eq!(rdup, "RS overflow");

        let two_to_r = execute_with_limits("1 2 2>r", None, Vec::new(), limits).unwrap_err();
        assert_eq!(two_to_r, "RS overflow");
    }

    #[test]
    fn preflights_shift_and_pow_results_before_bigint_allocation() {
        let limits = CharlieLimits {
            max_big_int_bits: 64,
            max_pow_exponent: 200,
            ..CharlieLimits::default()
        };
        let shift = execute_with_limits(
            "1 18446744073709551615 <<",
            None,
            Vec::new(),
            limits.clone(),
        )
        .unwrap_err();
        assert_eq!(shift, "shift count exceeds maximum");

        let pow = execute_with_limits("2 100 pow", None, Vec::new(), limits.clone()).unwrap_err();
        assert_eq!(pow, "pow result exceeds maximum bit length");

        let boundary = execute_with_limits("1 62 <<", None, Vec::new(), limits).unwrap();
        assert_eq!(boundary.stack, vec![bigint_json("4611686018427387904")]);
    }
}
