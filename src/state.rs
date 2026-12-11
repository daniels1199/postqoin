use crate::block::Block;
use crate::crypto::{derive_address, verify_slh_dsa};
use crate::tx::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const INITIAL_BLOCK_REWARD: u64 = 2_500_000_000;
pub const HALVING_INTERVAL: u64 = 420_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountState {
    pub balance: u64,
    pub nonce: u64,
    pub slh_pk: Option<[u8; 32]>,
    pub active_ed_pk: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorldState {
    pub accounts: HashMap<[u8; 20], AccountState>,
}

impl WorldState {
    pub fn block_reward(height: u64) -> u64 {
        if height == 0 {
            return 5_000_000_000;
        } 
        let halvings = height / HALVING_INTERVAL;
        if halvings >= 64 {
            0
        } else {
            INITIAL_BLOCK_REWARD >> halvings
        }
    }

    pub fn validate_transaction(&self, tx: &Transaction) -> Result<(), String> {
        let sender_addr = tx.sender();
        let acc = self.accounts.get(&sender_addr).cloned().unwrap_or_default();

        match tx {
            Transaction::DelegateKey { slh_pk, nonce, fee, signature, .. } => {
                if derive_address(slh_pk) != sender_addr {
                    return Err("Endereco nao corresponde a chave mestra SLH-DSA".into());
                }
                if *nonce != acc.nonce {
                    return Err(format!("Nonce invalido: esperado {}, recebido {}", acc.nonce, nonce));
                }
                if acc.balance < *fee {
                    return Err("Saldo insuficiente para taxa de delegacao".into());
                }
                if !verify_slh_dsa(slh_pk, &tx.signing_payload(), signature) {
                    return Err("Assinatura SLH-DSA invalida".into());
                }
            }
            Transaction::Transfer { amount, nonce, fee, .. } => {
                if *nonce != acc.nonce {
                    return Err(format!("Nonce invalido: esperado {}, recebido {}", acc.nonce, nonce));
                }
                let total_cost = amount.checked_add(*fee).ok_or("Overflow de valor")?;
                if acc.balance < total_cost {
                    return Err("Saldo insuficiente".into());
                }
                if !tx.verify_signature(acc.active_ed_pk.as_ref(), acc.slh_pk.as_ref()) {
                    return Err("Assinatura operacional Ed25519 invalida ou chave nao delegada".into());
                }
            }
            Transaction::RevokeKey { old_ed_pk, nonce, fee, signature, .. } => {
                if *nonce != acc.nonce {
                    return Err(format!("Nonce invalido: esperado {}, recebido {}", acc.nonce, nonce));
                }
                if acc.balance < *fee {
                    return Err("Saldo insuficiente".into());
                }
                let Some(slh_pk) = acc.slh_pk else {
                    return Err("Conta sem chave mestra SLH-DSA registrada".into());
                };
                if acc.active_ed_pk.as_ref() != Some(old_ed_pk) {
                    return Err("Chave Ed25519 antiga nao confere".into());
                }
                if !verify_slh_dsa(&slh_pk, &tx.signing_payload(), signature) {
                    return Err("Assinatura mestra SLH-DSA invalida na revogacao".into());
                }
            }
        }
        Ok(())
    }

    pub fn apply_block(&mut self, block: &Block, expected_target: &[u8; 32]) -> Result<(), String> {
        if &block.header.target != expected_target {
            return Err("Target do bloco diverge do consenso atual".into());
        }
        
        if !block.header.is_valid_pow() {
            return Err("Proof-of-Work invalido no cabecalho".into());
        }

        let expected_merkle = Block::compute_merkle_root(&block.transactions);
        if block.header.height > 0 && expected_merkle != block.header.merkle_root {
            return Err("Merkle root divergente".into());
        }

        // Coleta enderecos que sofreram revogacao de emergencia neste bloco
        let mut revoked_senders = std::collections::HashSet::new();
        for tx in &block.transactions {
            if matches!(tx, Transaction::RevokeKey { .. }) {
                revoked_senders.insert(tx.sender());
            }
        }

        // Bloqueia qualquer Transfer do mesmo remetente no mesmo bloco (anti-front-running)
        for tx in &block.transactions {
            if matches!(tx, Transaction::Transfer { .. }) && revoked_senders.contains(&tx.sender()) {
                return Err("Consenso: Transferencia bloqueada no mesmo bloco de um RevokeKey".into());
            }
        }

        let mut total_fees: u64 = 0;

        for tx in &block.transactions {
            self.apply_transaction(tx)?;
            total_fees = total_fees.saturating_add(tx.fee());
        }

        let reward = Self::block_reward(block.header.height).saturating_add(total_fees);
        let miner_acc = self.accounts.entry(block.header.miner_address).or_default();
        miner_acc.balance = miner_acc.balance.saturating_add(reward);

        Ok(())
    }

    pub fn apply_transaction(&mut self, tx: &Transaction) -> Result<(), String> {
        self.validate_transaction(tx)?;

        let sender_addr = tx.sender();
        let acc = self.accounts.entry(sender_addr).or_default();

        match tx {
            Transaction::DelegateKey { slh_pk, ed_pk, fee, .. } => {
                acc.balance -= *fee;
                acc.nonce += 1;
                acc.slh_pk = Some(*slh_pk);
                acc.active_ed_pk = Some(*ed_pk);
            }
            Transaction::Transfer { to, amount, fee, .. } => {
                acc.balance -= *amount + *fee;
                acc.nonce += 1;

                let recipient = self.accounts.entry(*to).or_default();
                recipient.balance = recipient.balance.saturating_add(*amount);
            }
            Transaction::RevokeKey { fee, .. } => {
                acc.balance -= *fee;
                acc.nonce += 1;
                acc.active_ed_pk = None;
            }
        }

        Ok(())
    }
}
