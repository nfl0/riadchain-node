//! Bounded process-local cache of immutable Charlie programs.
//!
//! Only compilation is cached. Every execution still gets fresh runtime values,
//! gas accounting, limits and host capabilities.

use crate::protocol_version::ProtocolRules;
use crate::state::ContractCode;
use riadchain_core::charlie::{CompiledProgram, compile_program};
use std::collections::VecDeque;
use std::mem::size_of;
use std::sync::{Arc, Mutex, MutexGuard};

const DEFAULT_MAX_RETAINED_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_ENTRIES: usize = 64;
const ARC_HEADER_BYTES: usize = 2 * size_of::<usize>();
const STATIC_INSTRUCTION_LIMIT_ERROR: &str = "contract static instruction count exceeds VM limit";

/// Shared across the node's executors, including views and simulation clones.
#[derive(Clone, Debug)]
pub(crate) struct ProgramCache {
    inner: Arc<Mutex<Cache>>,
}

#[derive(Debug)]
struct Cache {
    rules: Option<ProtocolRules>,
    // Oldest first. Capacity is allocated once; inserts evict before pushing.
    entries: VecDeque<Entry>,
    max_entries: usize,
    max_retained_bytes: usize,
    fixed_bytes: usize,
    retained_bytes: usize,
}

#[derive(Debug)]
struct Entry {
    code: ContractCode,
    program: Arc<CompiledProgram>,
    // Owned code/program allocations; the inline Entry is in fixed_bytes.
    backing_bytes: usize,
}

impl Default for ProgramCache {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_RETAINED_BYTES, DEFAULT_MAX_ENTRIES)
    }
}

impl ProgramCache {
    fn with_limits(max_retained_bytes: usize, max_entries: usize) -> Self {
        let entries = VecDeque::with_capacity(max_entries);
        let fixed_bytes = size_of::<Mutex<Cache>>()
            .saturating_add(ARC_HEADER_BYTES)
            .saturating_add(entries.capacity().saturating_mul(size_of::<Entry>()));
        assert!(
            fixed_bytes <= max_retained_bytes,
            "program cache budget must cover its fixed allocation"
        );
        Self {
            inner: Arc::new(Mutex::new(Cache {
                rules: None,
                entries,
                max_entries,
                max_retained_bytes,
                fixed_bytes,
                retained_bytes: fixed_bytes,
            })),
        }
    }

    /// Reuse an exact source program under one selected protocol rule set,
    /// checking the caller's current limit on every hit. Rule changes reset
    /// the cache; compile misses outside the shared lock.
    ///
    /// The retention budget counts the shared cache's fixed structure and entry
    /// capacity, source/hash allocations, immutable program backing capacities
    /// and Arc control headers. Allocator bookkeeping, caller-owned handles and
    /// evicted programs still held by running executions are excluded. An
    /// oversized program can execute but is not retained.
    pub(crate) fn get_or_compile(
        &self,
        code: &ContractCode,
        max_instructions: usize,
        rules: ProtocolRules,
    ) -> Result<Arc<CompiledProgram>, String> {
        self.get_or_compile_with(code, max_instructions, rules, || {
            compile_program(code.as_str(), true, rules.charlie_rules())
        })
    }

    fn get_or_compile_with(
        &self,
        code: &ContractCode,
        max_instructions: usize,
        rules: ProtocolRules,
        compile: impl FnOnce() -> Result<CompiledProgram, String>,
    ) -> Result<Arc<CompiledProgram>, String> {
        {
            let mut cache = self.lock();
            cache.select_rules(rules);
            if let Some(program) = cache.get(code, max_instructions)? {
                return Ok(program);
            }
        }

        let program = Arc::new(compile()?);
        check_instruction_limit(&program, max_instructions)?;
        let backing_bytes = code
            .retained_bytes()
            .saturating_sub(size_of::<ContractCode>())
            .saturating_add(program.retained_bytes())
            .saturating_add(ARC_HEADER_BYTES);

        let mut cache = self.lock();
        // An in-flight compile belongs to its caller's selected rules. A newer
        // request may have reset the cache; never publish or look up that newer
        // context's entries. Returning to these same rules is safe to reuse.
        if cache.rules != Some(rules) {
            return Ok(program);
        }
        // Another caller may have compiled the same source while the lock was
        // released. Retain and return only one shared program in that case.
        if let Some(existing) = cache.get(code, max_instructions)? {
            return Ok(existing);
        }
        if cache.max_entries == 0
            || backing_bytes > cache.max_retained_bytes.saturating_sub(cache.fixed_bytes)
        {
            return Ok(program);
        }
        while cache.entries.len() >= cache.max_entries
            || backing_bytes
                > cache
                    .max_retained_bytes
                    .saturating_sub(cache.retained_bytes)
        {
            let Some(evicted) = cache.entries.pop_front() else {
                break;
            };
            cache.retained_bytes -= evicted.backing_bytes;
        }
        cache.retained_bytes += backing_bytes;
        cache.entries.push_back(Entry {
            code: code.clone(),
            program: program.clone(),
            backing_bytes,
        });
        Ok(program)
    }

    fn lock(&self) -> MutexGuard<'_, Cache> {
        match self.inner.lock() {
            Ok(cache) => cache,
            Err(poisoned) => {
                // Compilation is derived data. A prior panic cannot make cache
                // availability or partial accounting a contract execution rule.
                let mut cache = poisoned.into_inner();
                cache.clear();
                self.inner.clear_poison();
                cache
            }
        }
    }
}

impl Cache {
    fn clear(&mut self) {
        self.entries.clear();
        self.retained_bytes = self.fixed_bytes;
        self.rules = None;
    }

    fn select_rules(&mut self, rules: ProtocolRules) {
        if self.rules != Some(rules) {
            self.clear();
            self.rules = Some(rules);
        }
    }

    fn get(
        &mut self,
        code: &ContractCode,
        max_instructions: usize,
    ) -> Result<Option<Arc<CompiledProgram>>, String> {
        let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.code.code_hash() == code.code_hash() && entry.code == *code)
        else {
            return Ok(None);
        };
        check_instruction_limit(&self.entries[index].program, max_instructions)?;
        let entry = self.entries.remove(index).expect("located cache entry");
        let program = entry.program.clone();
        self.entries.push_back(entry);
        Ok(Some(program))
    }
}

fn check_instruction_limit(
    program: &CompiledProgram,
    max_instructions: usize,
) -> Result<(), String> {
    if program.metadata().instruction_count > max_instructions {
        Err(STATIC_INSTRUCTION_LIMIT_ERROR.to_owned())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use riadchain_core::charlie::{CharlieRunConfig, execute_compiled};
    use std::collections::BTreeMap;
    use std::sync::mpsc;

    fn code(value: usize) -> ContractCode {
        ContractCode::new(format!(": main {value} ;"))
    }

    fn assert_bounded(cache: &ProgramCache) {
        let cache = cache.lock();
        assert!(cache.entries.len() <= cache.max_entries);
        assert!(cache.retained_bytes <= cache.max_retained_bytes);
        assert_eq!(
            cache.retained_bytes,
            cache.fixed_bytes
                + cache
                    .entries
                    .iter()
                    .map(|entry| entry.backing_bytes)
                    .sum::<usize>()
        );
    }

    fn run(program: &CompiledProgram) -> (Vec<String>, u64, u64, u64) {
        let mut host = |request, _gas_remaining| panic!("unexpected host request: {request:?}");
        let result = execute_compiled(
            program,
            CharlieRunConfig {
                rules: program.rules(),
                entry: Some("main".to_owned()),
                stack: Vec::new(),
                gas_limit: 1000,
                limits: Default::default(),
                gas_costs: BTreeMap::new(),
            },
            &mut host,
        )
        .unwrap();
        (
            result
                .stack
                .iter()
                .map(|value| value.as_int().unwrap().to_string())
                .collect(),
            result.gas_used,
            result.gas_remaining,
            result.instruction_count,
        )
    }

    #[test]
    fn selecting_another_rule_set_resets_entries_and_exact_accounting() {
        let cache = ProgramCache::default();
        let first = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        cache
            .get_or_compile(&code(2), 1, ProtocolRules::V1)
            .unwrap();
        let invalid = ContractCode::new(": main nonexistent ;");
        assert!(
            cache
                .get_or_compile(&invalid, 1, ProtocolRules::TestNext)
                .is_err()
        );
        {
            let reset = cache.lock();
            assert_eq!(reset.rules, Some(ProtocolRules::TestNext));
            assert!(reset.entries.is_empty());
            assert_eq!(reset.retained_bytes, reset.fixed_bytes);
        }
        assert_eq!(run(&first).0, vec!["1"]);
        let rebuilt = cache
            .get_or_compile(&code(1), 1, ProtocolRules::TestNext)
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &rebuilt));
        assert_eq!(first.metadata(), rebuilt.metadata());
        assert_bounded(&cache);
    }

    #[test]
    fn cold_warm_and_reset_programs_preserve_metadata_and_execution() {
        let cache = ProgramCache::default();
        let source = ContractCode::new(": add 2 + ; : main 1 add ;");
        let cold = cache.get_or_compile(&source, 4, ProtocolRules::V1).unwrap();
        let warm = cache.get_or_compile(&source, 4, ProtocolRules::V1).unwrap();
        let reset = cache
            .get_or_compile(&source, 4, ProtocolRules::TestNext)
            .unwrap();
        assert!(Arc::ptr_eq(&cold, &warm));
        assert!(!Arc::ptr_eq(&cold, &reset));
        assert_eq!(cold.metadata(), warm.metadata());
        assert_eq!(cold.metadata(), reset.metadata());
        assert_eq!(cold.rules(), reset.rules());
        let expected = run(&cold);
        assert_eq!(expected.0, vec!["3"]);
        assert_eq!(run(&warm), expected);
        assert_eq!(run(&reset), expected);
        assert_bounded(&cache);
    }

    #[test]
    fn stale_compile_returns_its_own_program_without_changing_new_context() {
        let cache = ProgramCache::default();
        let worker_cache = cache.clone();
        let (started_send, started_receive) = mpsc::sync_channel(0);
        let (resume_send, resume_receive) = mpsc::sync_channel(0);
        let worker = std::thread::spawn(move || {
            let source = code(1);
            worker_cache
                .get_or_compile_with(&source, 1, ProtocolRules::V1, || {
                    started_send.send(()).unwrap();
                    resume_receive.recv().unwrap();
                    compile_program(source.as_str(), true, ProtocolRules::V1.charlie_rules())
                })
                .unwrap()
        });
        started_receive.recv().unwrap();
        let current = cache
            .get_or_compile(&code(1), 1, ProtocolRules::TestNext)
            .unwrap();
        let retained_bytes = cache.lock().retained_bytes;
        resume_send.send(()).unwrap();
        let stale = worker.join().unwrap();
        assert!(!Arc::ptr_eq(&stale, &current));
        assert_eq!(stale.metadata(), current.metadata());
        assert_eq!(run(&stale), run(&current));
        {
            let retained = cache.lock();
            assert_eq!(retained.rules, Some(ProtocolRules::TestNext));
            assert_eq!(retained.entries.len(), 1);
            assert_eq!(retained.retained_bytes, retained_bytes);
        }
        assert!(Arc::ptr_eq(
            &current,
            &cache
                .get_or_compile(&code(1), 1, ProtocolRules::TestNext)
                .unwrap()
        ));
        assert_bounded(&cache);
    }

    #[test]
    fn returning_to_the_same_rules_allows_an_inflight_compile_to_reuse_current_program() {
        let cache = ProgramCache::default();
        let worker_cache = cache.clone();
        let (started_send, started_receive) = mpsc::sync_channel(0);
        let (resume_send, resume_receive) = mpsc::sync_channel(0);
        let worker = std::thread::spawn(move || {
            let source = code(1);
            worker_cache
                .get_or_compile_with(&source, 1, ProtocolRules::V1, || {
                    started_send.send(()).unwrap();
                    resume_receive.recv().unwrap();
                    compile_program(source.as_str(), true, ProtocolRules::V1.charlie_rules())
                })
                .unwrap()
        });
        started_receive.recv().unwrap();
        cache
            .get_or_compile(&code(2), 1, ProtocolRules::TestNext)
            .unwrap();
        let current = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        resume_send.send(()).unwrap();
        let completed = worker.join().unwrap();
        assert!(Arc::ptr_eq(&completed, &current));
        let retained = cache.lock();
        assert_eq!(retained.rules, Some(ProtocolRules::V1));
        assert_eq!(retained.entries.len(), 1);
        drop(retained);
        assert_bounded(&cache);
    }

    #[test]
    fn independently_allocated_identical_source_reuses_one_program() {
        let cache = ProgramCache::default();
        let first = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        let second = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let different = cache
            .get_or_compile(&code(2), 1, ProtocolRules::V1)
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &different));
        assert_eq!(cache.lock().entries.len(), 2);
        assert_bounded(&cache);
    }

    #[test]
    fn clones_share_lru_entries_and_evicted_handles_remain_valid() {
        let cache = ProgramCache::with_limits(1024 * 1024, 2);
        let clone = cache.clone();
        let first = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        let evicted = cache
            .get_or_compile(&code(2), 1, ProtocolRules::V1)
            .unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &clone
                .get_or_compile(&code(1), 1, ProtocolRules::V1)
                .unwrap()
        ));
        cache
            .get_or_compile(&code(3), 1, ProtocolRules::V1)
            .unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &cache
                .get_or_compile(&code(1), 1, ProtocolRules::V1)
                .unwrap()
        ));
        let rebuilt = clone
            .get_or_compile(&code(2), 1, ProtocolRules::V1)
            .unwrap();
        assert!(!Arc::ptr_eq(&evicted, &rebuilt));
        assert_eq!(evicted.metadata().instruction_count, 1);
        assert_bounded(&cache);
    }

    #[test]
    fn byte_budget_evicts_before_fixed_entry_capacity_is_reached() {
        let probe = ProgramCache::with_limits(1024 * 1024, 4);
        probe
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        let cache = probe.lock();
        let budget = cache.fixed_bytes + cache.entries[0].backing_bytes;
        drop(cache);
        let cache = ProgramCache::with_limits(budget, 4);
        let first = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        cache
            .get_or_compile(&code(2), 1, ProtocolRules::V1)
            .unwrap();
        assert_eq!(cache.lock().entries.len(), 1);
        let rebuilt = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &rebuilt));
        assert_bounded(&cache);
    }

    #[test]
    fn oversized_program_is_compiled_without_retention_or_other_eviction() {
        let probe = ProgramCache::with_limits(1024 * 1024, 2);
        probe
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        let cache = probe.lock();
        let budget = cache.fixed_bytes + cache.entries[0].backing_bytes;
        drop(cache);
        let cache = ProgramCache::with_limits(budget, 2);
        let retained = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        let oversized = ContractCode::new(format!(": main \"{}\" ;", "x".repeat(8192)));
        let first = cache
            .get_or_compile(&oversized, 1, ProtocolRules::V1)
            .unwrap();
        let second = cache
            .get_or_compile(&oversized, 1, ProtocolRules::V1)
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(
            &retained,
            &cache
                .get_or_compile(&code(1), 1, ProtocolRules::V1)
                .unwrap()
        ));
        assert_eq!(cache.lock().entries.len(), 1);
        assert_bounded(&cache);
    }

    #[test]
    fn every_cache_hit_rechecks_the_callers_current_instruction_limit() {
        let cache = ProgramCache::default();
        let source = ContractCode::new(": main 1 2 + ;");
        let program = cache.get_or_compile(&source, 3, ProtocolRules::V1).unwrap();
        let error = cache
            .get_or_compile(&source, 2, ProtocolRules::V1)
            .unwrap_err();
        assert_eq!(error, STATIC_INSTRUCTION_LIMIT_ERROR);
        assert!(Arc::ptr_eq(
            &program,
            &cache.get_or_compile(&source, 3, ProtocolRules::V1).unwrap()
        ));
        let uncached = ContractCode::new(": main 2 3 + ;");
        assert_eq!(
            cache
                .get_or_compile(&uncached, 2, ProtocolRules::V1)
                .unwrap_err(),
            STATIC_INSTRUCTION_LIMIT_ERROR
        );
        assert_eq!(cache.lock().entries.len(), 1);
        assert_bounded(&cache);
    }

    #[test]
    fn invalid_source_is_not_retained() {
        let cache = ProgramCache::default();
        let source = ContractCode::new(": main nonexistent ;");
        assert!(cache.get_or_compile(&source, 1, ProtocolRules::V1).is_err());
        assert!(cache.lock().entries.is_empty());
        assert_bounded(&cache);
    }

    #[test]
    fn parallel_cache_clones_publish_one_immutable_program() {
        let cache = ProgramCache::default();
        let start = Arc::new(std::sync::Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let cache = cache.clone();
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    cache
                        .get_or_compile(&code(1), 1, ProtocolRules::V1)
                        .unwrap()
                })
            })
            .collect();
        let programs: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        for program in &programs[1..] {
            assert!(Arc::ptr_eq(&programs[0], program));
        }
        assert_eq!(cache.lock().entries.len(), 1);
        assert_bounded(&cache);
    }

    #[test]
    fn a_poisoned_derived_cache_discards_entries_and_recovers() {
        let cache = ProgramCache::default();
        let previous = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        let worker = cache.clone();
        assert!(
            std::thread::spawn(move || {
                let _guard = worker.inner.lock().unwrap();
                panic!("simulated panic while accessing the derived cache");
            })
            .join()
            .is_err()
        );
        let recovered = cache
            .get_or_compile(&code(1), 1, ProtocolRules::V1)
            .unwrap();
        assert!(!Arc::ptr_eq(&previous, &recovered));
        assert!(!cache.inner.is_poisoned());
        assert_bounded(&cache);
    }
}
