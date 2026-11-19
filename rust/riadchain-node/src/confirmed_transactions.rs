//! Exact transaction membership in the execution state.

use crate::error::Result;
use crate::types::TransactionId;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ConfirmedTransactions(BTreeSet<TransactionId>);

impl From<BTreeSet<TransactionId>> for ConfirmedTransactions {
    fn from(transactions: BTreeSet<TransactionId>) -> Self {
        Self(transactions)
    }
}

impl ConfirmedTransactions {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn contains(&self, id: &TransactionId) -> Result<bool> {
        Ok(self.0.contains(id))
    }

    pub(crate) fn insert(&mut self, id: TransactionId) -> Result<bool> {
        Ok(self.0.insert(id))
    }

    pub(crate) fn remove(&mut self, id: &TransactionId) -> Result<bool> {
        Ok(self.0.remove(id))
    }

    pub(crate) fn visit(&self, mut visit: impl FnMut(TransactionId) -> Result<()>) -> Result<()> {
        for id in &self.0 {
            visit(id.clone())?;
        }
        Ok(())
    }
}
