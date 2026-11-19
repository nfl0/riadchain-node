use super::*;

impl<V: SignatureVerifier> TransactionExecutor<V> {
    // Use the same transaction engine, fee and gas settlement, scheduled calls,
    // and private succession rules. The caller authenticates the PQ envelope.
    pub(crate) fn pq_execute_block(
        &self,
        state: &mut ChainState,
        previous: &Block,
        block: &Block,
        provisional: bool,
        authority: &impl Fn(&Address) -> Result<bool>,
    ) -> Result<(StateTransition, Vec<ExecutionReceipt>, Vec<Option<Address>>)> {
        let rules = ProtocolRules::V3;
        if state.active_protocol_version() != rules.version() || state.height() != previous.index {
            return Err(NodeError::consensus(
                "block execution state does not match the previous block",
            ));
        }
        let params = state.protocol_params().clone();
        consensus::validate_block_shell(previous, block, &params)?;
        consensus::validate_succession_with_authority(state, previous, block, &params, authority)?;
        let (coinbase, transactions) = block
            .transactions
            .split_first()
            .ok_or_else(|| NodeError::consensus("missing block reward transaction"))?;
        let mut journal = StateTransition::default();
        if provisional {
            if !transactions.is_empty() {
                return Err(NodeError::consensus(
                    "provisional block contains transactions",
                ));
            }
            // A branch that can be replaced must not execute scheduled calls,
            // distribute rewards, or publish application receipts.
            journal.apply(
                state,
                StateEffect::Height {
                    before: previous.index,
                    after: block.index,
                },
            )?;
            return Ok((journal, Vec::new(), Vec::new()));
        }
        Self::prune_expired_capabilities(state, &mut journal, block.index)?;
        let (mut receipts, scheduled_gas) = self.execute_due_scheduled_calls(
            state,
            &mut journal,
            block.index,
            block.timestamp_ms,
            params.gas_schedule.block_gas_limit,
            rules,
        )?;
        validate_declared_block_gas_with_reserved(transactions.iter(), &params, scheduled_gas)?;
        let mut gas = receipts.iter().try_fold(0_u64, |sum, receipt| {
            sum.checked_add(receipt.gas_used)
                .ok_or_else(|| NodeError::consensus("block gas overflow"))
        })?;
        let mut fees = Amount::ZERO;
        let mut file_owners = Vec::with_capacity(transactions.len());
        for tx in transactions {
            let receipt = self.apply_non_coinbase(
                state,
                &mut journal,
                tx,
                block.index,
                &block.chain_id,
                rules,
            )?;
            fees = fees.checked_add(receipt.fee_charged)?;
            gas = gas
                .checked_add(receipt.gas_used)
                .filter(|gas| *gas <= params.gas_schedule.block_gas_limit)
                .ok_or_else(|| NodeError::consensus("block gas limit exceeded"))?;
            let file_owner = match &tx.payload {
                TransactionPayload::File(file) if receipt.success => Some(
                    state
                        .files()
                        .get(&file.cid)?
                        .ok_or_else(|| NodeError::consensus("executed FILE missing its record"))?
                        .owner,
                ),
                _ => None,
            };
            file_owners.push(file_owner);
            receipts.push(receipt);
        }
        self.apply_and_validate_coinbase(state, &mut journal, coinbase, block, fees, &params)?;
        journal.apply(
            state,
            StateEffect::Height {
                before: previous.index,
                after: block.index,
            },
        )?;
        Ok((journal, receipts, file_owners))
    }
}
