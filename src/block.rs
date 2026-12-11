use crate::crypto::double_sha256;
use crate::difficulty::{hash_meets_target, initial_target};
use crate::tx::Transaction;
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub timestamp: u64,
    pub miner_address: [u8; 20],
    pub target: [u8; 32],
    pub nonce: u64,
}

impl BlockHeader {
    pub fn to_bytes(&self) -> [u8; 144] {
        let mut buf = [0u8; 144];
        buf[0..8].copy_from_slice(&self.height.to_le_bytes());
        buf[8..40].copy_from_slice(&self.prev_hash);
        buf[40..72].copy_from_slice(&self.merkle_root);
        buf[72..80].copy_from_slice(&self.timestamp.to_le_bytes());
        buf[80..100].copy_from_slice(&self.miner_address);
        buf[100..132].copy_from_slice(&self.target);
        buf[132..140].copy_from_slice(&self.nonce.to_le_bytes());
        buf
    }

    pub fn hash(&self) -> [u8; 32] {
        double_sha256(&self.to_bytes())
    }

    pub fn pow_hash(&self) -> [u8; 32] {
        // 2048 KiB (2 MB) de RAM por tentativa, 1 iteracao, 1 lane (nivelamento CPU vs GPU/ASIC)
        let params = Params::new(2048, 1, 1, Some(32)).expect("Parametros Argon2 validos");
        let argon2 = Argon2::new(Algorithm::Argon2d, Version::V0x13, params);

        let header_bytes = self.to_bytes();
        let salt = self.prev_hash;

        let mut output = [0u8; 32];
        argon2
            .hash_password_into(&header_bytes, &salt, &mut output)
            .expect("Falha ao calcular PoW Argon2d");
        output
    }

    pub fn is_valid_pow(&self) -> bool {
        hash_meets_target(&self.pow_hash(), &self.target)
    }
}

pub const GENESIS_COINBASE_MSG: &[u8] = b"The Times 10/Dec/2026 Quantum advances challenge classical encryption standards";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    #[serde(default)]
    pub coinbase_data: Vec<u8>,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn compute_merkle_root(txs: &[Transaction]) -> [u8; 32] {
        if txs.is_empty() {
            return [0u8; 32];
        }
        let mut layer: Vec<[u8; 32]> = txs.iter().map(|tx| tx.hash()).collect();
        while layer.len() > 1 {
            if layer.len() % 2 != 0 {
                let last = *layer.last().unwrap();
                layer.push(last);
            }
            let mut next_layer = Vec::with_capacity(layer.len() / 2);
            for pair in layer.chunks(2) {
                let mut combined = [0u8; 64];
                combined[..32].copy_from_slice(&pair[0]);
                combined[32..].copy_from_slice(&pair[1]);
                next_layer.push(double_sha256(&combined));
            }
            layer = next_layer;
        }
        layer[0]
    }

    pub fn compute_merkle_root_with_coinbase(coinbase_data: &[u8], txs: &[Transaction]) -> [u8; 32] {
        if coinbase_data.is_empty() {
            return Self::compute_merkle_root(txs);
        }
        let mut layer: Vec<[u8; 32]> = Vec::with_capacity(txs.len() + 1);
        layer.push(double_sha256(coinbase_data));
        layer.extend(txs.iter().map(|tx| tx.hash()));
        while layer.len() > 1 {
            if layer.len() % 2 != 0 {
                let last = *layer.last().unwrap();
                layer.push(last);
            }
            let mut next_layer = Vec::with_capacity(layer.len() / 2);
            for pair in layer.chunks(2) {
                let mut combined = [0u8; 64];
                combined[..32].copy_from_slice(&pair[0]);
                combined[32..].copy_from_slice(&pair[1]);
                next_layer.push(double_sha256(&combined));
            }
            layer = next_layer;
        }
        layer[0]
    }

    pub fn genesis(miner_address: [u8; 20]) -> Self {
        let coinbase_data = GENESIS_COINBASE_MSG.to_vec();
        let header = BlockHeader {
            height: 0,
            prev_hash: [0u8; 32],
            merkle_root: Self::compute_merkle_root_with_coinbase(&coinbase_data, &[]),
            timestamp: 1796947200,
            miner_address,
            target: initial_target(),
            nonce: 0,
        };
        Block {
            header,
            coinbase_data,
            transactions: Vec::new(),
        }
    }
}
