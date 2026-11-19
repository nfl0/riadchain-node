//! Disposable account-to-transaction coordinates derived from signed blocks.

use super::{SignedBlock, SignedTx, stable_account_id};
use crate::query_index::QueryIndex;
use crate::{Address, NodeError, Result};
use rusqlite::params;
use std::collections::BTreeMap;
use std::path::Path;

const INPUT_OWNER: u8 = 1;
const OUTPUT_RECIPIENT: u8 = 2;
const SIGNER: u8 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AccountPosition {
    pub(super) height: u64,
    pub(super) index: u32,
    pub(super) input_owner: bool,
    pub(super) output_recipient: bool,
    pub(super) signer: bool,
}

#[derive(Default)]
pub(super) struct AccountHistory {
    index: Option<QueryIndex>,
}

impl AccountHistory {
    pub(super) fn open(directory: Option<&Path>) -> Self {
        let index = directory.and_then(|directory| {
            let result = (|| {
                let index = QueryIndex::new(Some(directory))?;
                index.db()?.execute_batch(
                    "CREATE TABLE account_transactions (
                         account BLOB NOT NULL,
                         height INTEGER NOT NULL,
                         ordinal INTEGER NOT NULL,
                         roles INTEGER NOT NULL,
                         PRIMARY KEY (account, height DESC, ordinal DESC)
                     ) WITHOUT ROWID;",
                )?;
                Ok(index)
            })();
            match result {
                Ok(index) => Some(index),
                Err(error) => {
                    report_unavailable(error);
                    None
                }
            }
        });
        Self { index }
    }

    pub(super) fn record(&mut self, block: &SignedBlock) {
        if block.transactions.is_empty() {
            return;
        }
        if let Some(index) = &mut self.index
            && let Err(error) = index.apply(|db| {
                let mut insert = db.prepare_cached(
                    "INSERT INTO account_transactions(account, height, ordinal, roles)
                     VALUES (?1, ?2, ?3, ?4)",
                )?;
                for (ordinal, item) in block.transactions.iter().enumerate() {
                    for (address, roles) in roles(item) {
                        let account = stable_account_id(address)?;
                        insert.execute(params![
                            account.as_slice(),
                            block.height,
                            ordinal,
                            roles
                        ])?;
                    }
                }
                Ok(())
            })
        {
            self.disable(error);
        }
    }

    pub(super) fn finish_rebuild(&mut self) {
        if let Some(index) = &mut self.index
            && let Err(error) = index.finish_rebuild()
        {
            self.disable(error);
        }
    }

    pub(super) fn positions(
        &self,
        address: &Address,
        anchor_height: u64,
        before: Option<(u64, u32)>,
        limit: usize,
    ) -> Result<Vec<AccountPosition>> {
        let db = self
            .index
            .as_ref()
            .ok_or_else(|| NodeError::QueryIndex("account history is unavailable".into()))?
            .db()?;
        let account = stable_account_id(address)?;
        let mut query = db.prepare_cached(
            "SELECT height, ordinal, roles
             FROM account_transactions
             WHERE account = ?1 AND (height, ordinal) < (?2, ?3)
             ORDER BY height DESC, ordinal DESC
             LIMIT ?4",
        )?;
        let bound = match before {
            Some((height, ordinal)) if height <= anchor_height => (height, i64::from(ordinal)),
            Some(_) => {
                return Err(NodeError::invalid(
                    "cursor",
                    "outside account history anchor",
                ));
            }
            None => (anchor_height, i64::MAX),
        };
        let positions = query.query_map(
            params![account.as_slice(), bound.0, bound.1, limit],
            |row| {
                let roles = row.get::<_, u8>(2)?;
                Ok(AccountPosition {
                    height: row.get(0)?,
                    index: row.get(1)?,
                    input_owner: roles & INPUT_OWNER != 0,
                    output_recipient: roles & OUTPUT_RECIPIENT != 0,
                    signer: roles & SIGNER != 0,
                })
            },
        )?;
        Ok(positions.collect::<std::result::Result<_, _>>()?)
    }

    fn disable(&mut self, error: NodeError) {
        report_unavailable(error);
        self.index = None;
    }
}

fn report_unavailable(error: NodeError) {
    eprintln!("account history index unavailable until a successful rebuild: {error}");
}

fn roles(transaction: &SignedTx) -> BTreeMap<&Address, u8> {
    let mut roles = BTreeMap::new();
    for input in &transaction.tx.inputs {
        *roles.entry(&input.address).or_default() |= INPUT_OWNER;
    }
    for output in &transaction.tx.outputs {
        if output.address.is_pq_account() {
            *roles.entry(&output.address).or_default() |= OUTPUT_RECIPIENT;
        }
    }
    for witness in transaction.witnesses.keys() {
        *roles.entry(witness).or_default() |= SIGNER;
    }
    roles
}
