use crate::block::{Block, BlockHeader};
use crate::difficulty::hash_meets_target;
use crate::tx::Transaction;
use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn mine_block(
    height: u64,
    prev_hash: [u8; 32],
    miner_address: [u8; 20],
    target: [u8; 32],
    transactions: Vec<Transaction>,
) -> Block {
    let (coinbase_data, merkle_root) = if height == 0 {
        let g = Block::genesis(miner_address);
        (g.coinbase_data, g.header.merkle_root)
    } else {
        (Vec::new(), Block::compute_merkle_root(&transactions))
    };

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let found = AtomicBool::new(false);
    let chunk_size: u64 = 1_000;
    let mut base_nonce: u64 = 0;

    loop {
        let result = (0..rayon::current_num_threads() as u64)
            .into_par_iter()
            .find_map_any(|thread_idx| {
                let start = base_nonce + thread_idx * chunk_size;
                let end = start + chunk_size;
                let mut header = BlockHeader {
                    height,
                    prev_hash,
                    merkle_root,
                    timestamp,
                    miner_address,
                    target,
                    nonce: start,
                };

                for nonce in start..end {
                    if found.load(Ordering::Relaxed) {
                        return None;
                    }
                    header.nonce = nonce;
                    if hash_meets_target(&header.pow_hash(), &target) {
                        found.store(true, Ordering::Relaxed);
                        return Some(header);
                    }
                }
                None
            });

        if let Some(valid_header) = result {
            return Block {
                header: valid_header,
                coinbase_data,
                transactions,
            };
        }

        base_nonce = base_nonce.saturating_add(chunk_size * rayon::current_num_threads() as u64);
    }
}
