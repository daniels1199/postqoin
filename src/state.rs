use crate::block::Block;
use crate::crypto::{derive_address, verify_slh_dsa};
use crate::tx::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const INITIAL_BLOCK_REWARD: u64 = 2_500_000_000;
pub const HALVING_INTERVAL: u64 = 420_000;
pub const MAX_TRANSFER_FEE: u64 = 1_000;
pub const CHALLENGE_WINDOW_BLOCKS: u64 = 2;
pub const MAX_WHITELIST_SIZE: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationSession {
    pub ed_pk: [u8; 32],
    pub remaining_uses: u32,
    pub expires_at_height: u64,
    #[serde(default)]
    pub allowed_recipients: Vec<[u8; 20]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingTransfer {
    pub from: [u8; 20],
    pub to: [u8; 20],
    pub amount: u64,
    pub unlock_height: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountState {
    pub balance: u64,
    pub nonce: u64,
    pub slh_pk: Option<[u8; 32]>,
    pub active_delegation: Option<DelegationSession>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorldState {
    pub accounts: HashMap<[u8; 20], AccountState>,
    #[serde(default)]
    pub pending_transfers: Vec<PendingTransfer>,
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

    pub fn settle_mature_transfers(&mut self, current_height: u64) {
        let mut remaining = Vec::with_capacity(self.pending_transfers.len());
        for pt in self.pending_transfers.drain(..) {
            if current_height >= pt.unlock_height {
                let recipient = self.accounts.entry(pt.to).or_default();
                recipient.balance = recipient.balance.saturating_add(pt.amount);
            } else {
                remaining.push(pt);
            }
        }
        self.pending_transfers = remaining;
    }

    pub fn revert_pending_transfers(&mut self, sender: &[u8; 20]) -> u64 {
        let mut refunded_total: u64 = 0;
        let mut remaining = Vec::with_capacity(self.pending_transfers.len());
        for pt in self.pending_transfers.drain(..) {
            if &pt.from == sender {
                refunded_total = refunded_total.saturating_add(pt.amount);
            } else {
                remaining.push(pt);
            }
        }
        self.pending_transfers = remaining;

        if refunded_total > 0 {
            let acc = self.accounts.entry(*sender).or_default();
            acc.balance = acc.balance.saturating_add(refunded_total);
        }
        refunded_total
    }

    pub fn validate_transaction(&self, tx: &Transaction, current_height: u64) -> Result<(), String> {
        let sender_addr = tx.sender();
        let acc = self.accounts.get(&sender_addr).cloned().unwrap_or_default();

        match tx {
            Transaction::DelegateKey {
                slh_pk,
                nonce,
                fee,
                max_uses,
                expires_at_height,
                allowed_recipients,
                signature,
                ..
            } => {
                if derive_address(slh_pk) != sender_addr {
                    return Err("Endereco nao corresponde a chave mestra SLH-DSA".into());
                }
                if *nonce != acc.nonce {
                    return Err(format!("Nonce invalido: esperado {}, recebido {}", acc.nonce, nonce));
                }
                if *max_uses == 0 {
                    return Err("Numero de usos da delegacao deve ser maior que zero".into());
                }
                if *expires_at_height <= current_height {
                    return Err(format!(
                        "Bloco de expiracao ({}) deve ser maior que a altura atual ({})",
                        expires_at_height, current_height
                    ));
                }
                if allowed_recipients.len() > MAX_WHITELIST_SIZE {
                    return Err(format!(
                        "Whitelist excede o maximo permitido ({} enderecos)",
                        MAX_WHITELIST_SIZE
                    ));
                }
                if acc.balance < *fee {
                    return Err("Saldo insuficiente para taxa de delegacao".into());
                }
                if !verify_slh_dsa(slh_pk, &tx.signing_payload(), signature) {
                    return Err("Assinatura SLH-DSA invalida".into());
                }
            }
            Transaction::Transfer { to, amount, nonce, fee, .. } => {
                if *fee > MAX_TRANSFER_FEE {
                    return Err(format!(
                        "Taxa excede o limite anti-front-running (maximo {} kitoshis)",
                        MAX_TRANSFER_FEE
                    ));
                }
                if *nonce != acc.nonce {
                    return Err(format!("Nonce invalido: esperado {}, recebido {}", acc.nonce, nonce));
                }
                let Some(session) = &acc.active_delegation else {
                    return Err("Nenhuma chave operacional Ed25519 delegada ativa".into());
                };
                if current_height > session.expires_at_height {
                    return Err("Sessao de delegacao expirada pela altura do bloco".into());
                }
                if session.remaining_uses == 0 {
                    return Err("Limite de usos da chave delegada esgotado".into());
                }
                if !session.allowed_recipients.is_empty() && !session.allowed_recipients.contains(to) {
                    return Err("Destino bloqueado: endereco nao consta na whitelist da delegacao".into());
                }
                let total_cost = amount.checked_add(*fee).ok_or("Overflow de valor")?;
                if acc.balance < total_cost {
                    return Err("Saldo insuficiente".into());
                }
                if !tx.verify_signature(Some(&session.ed_pk), acc.slh_pk.as_ref()) {
                    return Err("Assinatura operacional Ed25519 invalida".into());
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
                let Some(session) = &acc.active_delegation else {
                    return Err("Nenhuma delegacao ativa para revogar".into());
                };
                if &session.ed_pk != old_ed_pk {
                    return Err("Chave Ed25519 antiga nao confere com a sessao ativa".into());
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

        self.settle_mature_transfers(block.header.height);

        let mut revoked_senders = std::collections::HashSet::new();
        for tx in &block.transactions {
            if matches!(tx, Transaction::RevokeKey { .. }) {
                revoked_senders.insert(tx.sender());
            }
        }

        for tx in &block.transactions {
            if matches!(tx, Transaction::Transfer { .. }) && revoked_senders.contains(&tx.sender()) {
                return Err("Consenso: Transferencia bloqueada no mesmo bloco de um RevokeKey".into());
            }
        }

        let mut total_fees: u64 = 0;

        for tx in &block.transactions {
            self.apply_transaction(tx, block.header.height)?;
            total_fees = total_fees.saturating_add(tx.fee());
        }

        let reward = Self::block_reward(block.header.height).saturating_add(total_fees);
        let miner_acc = self.accounts.entry(block.header.miner_address).or_default();
        miner_acc.balance = miner_acc.balance.saturating_add(reward);

        Ok(())
    }

    pub fn apply_transaction(&mut self, tx: &Transaction, current_height: u64) -> Result<(), String> {
        self.validate_transaction(tx, current_height)?;

        let sender_addr = tx.sender();

        match tx {
            Transaction::DelegateKey {
                slh_pk,
                ed_pk,
                fee,
                max_uses,
                expires_at_height,
                allowed_recipients,
                ..
            } => {
                let acc = self.accounts.entry(sender_addr).or_default();
                acc.balance -= *fee;
                acc.nonce += 1;
                acc.slh_pk = Some(*slh_pk);
                acc.active_delegation = Some(DelegationSession {
                    ed_pk: *ed_pk,
                    remaining_uses: *max_uses,
                    expires_at_height: *expires_at_height,
                    allowed_recipients: allowed_recipients.clone(),
                });
            }
            Transaction::Transfer { to, amount, fee, .. } => {
                let acc = self.accounts.entry(sender_addr).or_default();
                acc.balance -= *amount + *fee;
                acc.nonce += 1;

                if let Some(session) = &mut acc.active_delegation {
                    session.remaining_uses = session.remaining_uses.saturating_sub(1);
                    if session.remaining_uses == 0 {
                        acc.active_delegation = None;
                    }
                }

                self.pending_transfers.push(PendingTransfer {
                    from: sender_addr,
                    to: *to,
                    amount: *amount,
                    unlock_height: current_height + CHALLENGE_WINDOW_BLOCKS,
                });
            }
            Transaction::RevokeKey { fee, .. } => {
                {
                    let acc = self.accounts.entry(sender_addr).or_default();
                    acc.balance -= *fee;
                    acc.nonce += 1;
                    acc.active_delegation = None;
                }
                self.revert_pending_transfers(&sender_addr);
            }
        }

        Ok(())
    }
}
