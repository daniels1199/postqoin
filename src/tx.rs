use crate::crypto::{derive_address, double_sha256, verify_ed25519, verify_slh_dsa};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Transaction {
    DelegateKey {
        slh_pk: [u8; 32],
        ed_pk: [u8; 32],
        nonce: u64,
        fee: u64,
        signature: Vec<u8>,
    },
    Transfer {
        from: [u8; 20],
        to: [u8; 20],
        amount: u64,
        nonce: u64,
        fee: u64,
        signature: Vec<u8>,
    },
    RevokeKey {
        from: [u8; 20],
        old_ed_pk: [u8; 32],
        new_ed_pk: [u8; 32],
        nonce: u64,
        fee: u64,
        signature: Vec<u8>,
    },
}

impl Transaction {
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Transaction::DelegateKey { slh_pk, ed_pk, nonce, fee, .. } => {
                buf.push(0x01);
                buf.extend_from_slice(slh_pk);
                buf.extend_from_slice(ed_pk);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(&fee.to_le_bytes());
            }
            Transaction::Transfer { from, to, amount, nonce, fee, .. } => {
                buf.push(0x02);
                buf.extend_from_slice(from);
                buf.extend_from_slice(to);
                buf.extend_from_slice(&amount.to_le_bytes());
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(&fee.to_le_bytes());
            }
            Transaction::RevokeKey { from, old_ed_pk, new_ed_pk, nonce, fee, .. } => {
                buf.push(0x03);
                buf.extend_from_slice(from);
                buf.extend_from_slice(old_ed_pk);
                buf.extend_from_slice(new_ed_pk);
                buf.extend_from_slice(&nonce.to_le_bytes());
                buf.extend_from_slice(&fee.to_le_bytes());
            }
        }
        buf
    }

    pub fn serialize_binary(&self) -> Vec<u8> {
        let mut raw = self.signing_payload();
        match self {
            Transaction::DelegateKey { signature, .. }
            | Transaction::Transfer { signature, .. }
            | Transaction::RevokeKey { signature, .. } => {
                raw.extend_from_slice(signature);
            }
        }
        raw
    }

    pub fn deserialize_binary(data: &[u8]) -> Result<Self, &'static str> {
        if data.is_empty() {
            return Err("Transacao vazia");
        }
        match data[0] {
            0x01 => {
                if data.len() != 1 + 32 + 32 + 8 + 8 + 7856 {
                    return Err("Tamanho invalido para TX_DELEGATE_KEY");
                }
                let mut slh_pk = [0u8; 32];
                slh_pk.copy_from_slice(&data[1..33]);
                let mut ed_pk = [0u8; 32];
                ed_pk.copy_from_slice(&data[33..65]);
                let nonce = u64::from_le_bytes(data[65..73].try_into().unwrap());
                let fee = u64::from_le_bytes(data[73..81].try_into().unwrap());
                let signature = data[81..].to_vec();
                Ok(Transaction::DelegateKey { slh_pk, ed_pk, nonce, fee, signature })
            }
            0x02 => {
                if data.len() != 1 + 20 + 20 + 8 + 8 + 8 + 64 {
                    return Err("Tamanho invalido para TX_TRANSFER");
                }
                let mut from = [0u8; 20];
                from.copy_from_slice(&data[1..21]);
                let mut to = [0u8; 20];
                to.copy_from_slice(&data[21..41]);
                let amount = u64::from_le_bytes(data[41..49].try_into().unwrap());
                let nonce = u64::from_le_bytes(data[49..57].try_into().unwrap());
                let fee = u64::from_le_bytes(data[57..65].try_into().unwrap());
                let signature = data[65..].to_vec();
                Ok(Transaction::Transfer { from, to, amount, nonce, fee, signature })
            }
            0x03 => {
                if data.len() != 1 + 20 + 32 + 32 + 8 + 8 + 7856 {
                    return Err("Tamanho invalido para TX_REVOKE_KEY");
                }
                let mut from = [0u8; 20];
                from.copy_from_slice(&data[1..21]);
                let mut old_ed_pk = [0u8; 32];
                old_ed_pk.copy_from_slice(&data[21..53]);
                let mut new_ed_pk = [0u8; 32];
                new_ed_pk.copy_from_slice(&data[53..85]);
                let nonce = u64::from_le_bytes(data[85..93].try_into().unwrap());
                let fee = u64::from_le_bytes(data[93..101].try_into().unwrap());
                let signature = data[101..].to_vec();
                Ok(Transaction::RevokeKey { from, old_ed_pk, new_ed_pk, nonce, fee, signature })
            }
            _ => Err("Tipo de transacao desconhecido"),
        }
    }

    pub fn hash(&self) -> [u8; 32] {
        double_sha256(&self.serialize_binary())
    }

    pub fn fee(&self) -> u64 {
        match self {
            Transaction::DelegateKey { fee, .. }
            | Transaction::Transfer { fee, .. }
            | Transaction::RevokeKey { fee, .. } => *fee,
        }
    }

    pub fn sender(&self) -> [u8; 20] {
        match self {
            Transaction::DelegateKey { slh_pk, .. } => derive_address(slh_pk),
            Transaction::Transfer { from, .. } | Transaction::RevokeKey { from, .. } => *from,
        }
    }

    pub fn verify_signature(&self, active_ed_pk: Option<&[u8; 32]>, slh_pk_opt: Option<&[u8; 32]>) -> bool {
        let payload = self.signing_payload();
        match self {
            Transaction::DelegateKey { slh_pk, signature, .. } => {
                verify_slh_dsa(slh_pk, &payload, signature)
            }
            Transaction::Transfer { signature, .. } => {
                let Some(ed_pk) = active_ed_pk else {
                    return false;
                };
                let Ok(sig_arr): Result<[u8; 64], _> = signature.as_slice().try_into() else {
                    return false;
                };
                verify_ed25519(ed_pk, &payload, &sig_arr)
            }
            Transaction::RevokeKey { signature, .. } => {
                let Some(slh_pk) = slh_pk_opt else {
                    return false;
                };
                verify_slh_dsa(slh_pk, &payload, signature)
            }
        }
    }
}
