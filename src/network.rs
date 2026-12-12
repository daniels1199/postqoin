use crate::block::Block;
use crate::difficulty::{block_work, calculate_lwma_target, initial_target, LWMA_WINDOW};
use crate::rpc::SharedNodeState;
use crate::state::WorldState;
use crate::tx::Transaction;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2PMessage {
    Ping,
    Pong,
    BroadcastTx(Transaction),
    BroadcastBlock(Block),
    RequestBlock(u64),
    RequestTipHeight,
    TipHeight(u64),
}

fn tx_nonce(tx: &Transaction) -> u64 {
    match tx {
        Transaction::DelegateKey { nonce, .. }
        | Transaction::Transfer { nonce, .. }
        | Transaction::RevokeKey { nonce, .. } => *nonce,
    }
}

pub async fn start_p2p_server(
    bind_addr: &str,
    shared: Arc<Mutex<SharedNodeState>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(bind_addr).await?;
    println!("[P2P] Escutando conexoes da rede PostQoin em {}", bind_addr);

    loop {
        let (mut socket, peer) = listener.accept().await?;
        let state_ref = Arc::clone(&shared);

        tokio::spawn(async move {
            let mut len_buf = [0u8; 4];
            if socket.read_exact(&mut len_buf).await.is_err() {
                return;
            }
            let msg_len = u32::from_be_bytes(len_buf) as usize;
            if msg_len > 10 * 1024 * 1024 {
                return;
            }
            let mut payload = vec![0u8; msg_len];
            if socket.read_exact(&mut payload).await.is_err() {
                return;
            }

            if let Ok(msg) = bincode::deserialize::<P2PMessage>(&payload) {
                match msg {
                    P2PMessage::Ping => {
                        let reply = bincode::serialize(&P2PMessage::Pong).unwrap();
                        let _ = socket.write_all(&(reply.len() as u32).to_be_bytes()).await;
                        let _ = socket.write_all(&reply).await;
                    }
                    P2PMessage::RequestTipHeight => {
                        let tip = {
                            let guard = state_ref.lock().unwrap();
                            guard.storage.get_tip_height().ok().flatten().unwrap_or(0)
                        };
                        if let Ok(reply) = bincode::serialize(&P2PMessage::TipHeight(tip)) {
                            let _ = socket.write_all(&(reply.len() as u32).to_be_bytes()).await;
                            let _ = socket.write_all(&reply).await;
                        }
                    }
                    P2PMessage::BroadcastTx(tx) => {
                        let tx_hash = hex::encode(tx.hash());
                        let mut guard = state_ref.lock().unwrap();

                        if guard.mempool.contains_key(&tx.hash()) {
                            return;
                        }

                        let sender = tx.sender();
                        let next_height = guard.storage.get_tip_height().ok().flatten().unwrap_or(0) + 1;

                        if matches!(tx, Transaction::Transfer { .. }) {
                            let has_pending_revoke = guard
                                .mempool
                                .values()
                                .any(|m_tx| m_tx.sender() == sender && matches!(m_tx, Transaction::RevokeKey { .. }));
                            if has_pending_revoke {
                                return;
                            }
                        }

                        // Expurgo incondicional anti-front-running: remove TODAS as Transfers pendentes do remetente
                        if matches!(tx, Transaction::RevokeKey { .. }) {
                            if let Err(e) = guard.state.validate_transaction(&tx, next_height) {
                                eprintln!("[P2P] RevokeKey {} rejeitada de {}: {}", tx_hash, peer, e);
                                return;
                            }
                            guard.mempool.retain(|_, m_tx| {
                                !(m_tx.sender() == sender && matches!(m_tx, Transaction::Transfer { .. }))
                            });
                            guard.mempool.insert(tx.hash(), tx);
                            println!("[P2P] RevokeKey {} validada e Transfers expurgadas (peer {})", tx_hash, peer);
                            return;
                        }

                        let mut temp_state = guard.state.clone();
                        let mut sender_pending: Vec<Transaction> = guard
                            .mempool
                            .values()
                            .filter(|m_tx| m_tx.sender() == sender)
                            .cloned()
                            .collect();
                        sender_pending.sort_by_key(tx_nonce);

                        for p_tx in &sender_pending {
                            if temp_state.apply_transaction(p_tx, next_height).is_err() {
                                return;
                            }
                        }

                        match temp_state.validate_transaction(&tx, next_height) {
                            Ok(()) => {
                                guard.mempool.insert(tx.hash(), tx);
                                println!(
                                    "[P2P] Tx {} validada e adicionada a mempool (peer {})",
                                    tx_hash, peer
                                );
                            }
                            Err(e) => {
                                eprintln!("[P2P] Tx {} rejeitada de {}: {}", tx_hash, peer, e);
                            }
                        }
                    }
                    P2PMessage::BroadcastBlock(block) => {
                        let block_hash = hex::encode(block.header.hash());
                        let peer_addr = peer.to_string();

                        let needs_reorg = {
                            let mut guard = state_ref.lock().unwrap();
                            let tip_height = match guard.storage.get_tip_height() {
                                Ok(Some(h)) => h,
                                _ => return,
                            };

                            if block.header.height == tip_height + 1 {
                                let tip_block = guard.storage.get_block(tip_height).unwrap().unwrap();
                                if block.header.prev_hash == tip_block.header.hash() {
                                    let expected_target =
                                        compute_expected_target(&guard.storage, tip_height);
                                    if let Err(e) =
                                        guard.state.apply_block(&block, &expected_target)
                                    {
                                        eprintln!(
                                            "[P2P] Bloco #{} rejeitado de {}: {}",
                                            block.header.height, peer, e
                                        );
                                        return;
                                    }
                                    for tx in &block.transactions {
                                        guard.mempool.remove(&tx.hash());
                                    }
                                    if guard.storage.save_block(&block).is_ok() {
                                        let snapshot = guard.state.clone();
                                        let _ = guard.storage.save_state(&snapshot);
                                        println!(
                                            "[P2P] Bloco #{} aceito de {}! Hash: 0x{}",
                                            block.header.height, peer, block_hash
                                        );
                                    }
                                    false
                                } else {
                                    true
                                }
                            } else if block.header.height > tip_height + 1 {
                                true
                            } else {
                                println!(
                                    "[P2P] Bloco #{} de {} ignorado (altura local: #{})",
                                    block.header.height, peer, tip_height
                                );
                                false
                            }
                        };

                        if needs_reorg {
                            println!(
                                "[Consensus] Possivel fork detectado no bloco #{} vindo de {}. Avaliando trabalho acumulado...",
                                block.header.height, peer_addr
                            );
                        }
                    }
                    P2PMessage::RequestBlock(h) => {
                        let maybe_block = {
                            let guard = state_ref.lock().unwrap();
                            guard.storage.get_block(h).ok().flatten()
                        };
                        if let Some(block) = maybe_block {
                            if let Ok(reply) =
                                bincode::serialize(&P2PMessage::BroadcastBlock(block))
                            {
                                let _ = socket.write_all(&(reply.len() as u32).to_be_bytes()).await;
                                let _ = socket.write_all(&reply).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
    }
}

pub fn compute_expected_target(storage: &crate::storage::ChainStorage, tip_height: u64) -> [u8; 32] {
    let window_start = tip_height.saturating_sub(LWMA_WINDOW as u64);
    let mut window_blocks = Vec::new();
    for h in window_start..=tip_height {
        if let Ok(Some(b)) = storage.get_block(h) {
            window_blocks.push((b.header.timestamp, b.header.target));
        }
    }
    calculate_lwma_target(&window_blocks)
}

pub async fn resolve_fork_with_peer(
    peer_addr: &str,
    shared: &Arc<Mutex<SharedNodeState>>,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let peer_tip = match request_tip_height(peer_addr).await? {
        Some(h) => h,
        None => return Ok(false),
    };

    let local_tip = {
        let guard = shared.lock().unwrap();
        guard.storage.get_tip_height().ok().flatten().unwrap_or(0)
    };

    if peer_tip <= local_tip {
        return Ok(false);
    }

    let mut fork_height = local_tip;
    let mut candidate_blocks: Vec<Block> = Vec::new();

    for h in ((local_tip + 1)..=peer_tip).rev() {
        if let Some(b) = request_block_from_peer(peer_addr, h).await? {
            candidate_blocks.push(b);
        } else {
            return Ok(false);
        }
    }

    loop {
        let local_hash = {
            let guard = shared.lock().unwrap();
            guard
                .storage
                .get_block(fork_height)
                .ok()
                .flatten()
                .map(|b| b.header.hash())
        };
        let peer_block = match request_block_from_peer(peer_addr, fork_height).await? {
            Some(b) => b,
            None => return Ok(false),
        };

        if Some(peer_block.header.hash()) == local_hash {
            break;
        }

        candidate_blocks.push(peer_block);
        if fork_height == 0 {
            return Ok(false);
        }
        fork_height -= 1;
    }

    candidate_blocks.reverse();

    let local_work: u128 = {
        let guard = shared.lock().unwrap();
        let mut work = 0u128;
        for h in (fork_height + 1)..=local_tip {
            if let Ok(Some(b)) = guard.storage.get_block(h) {
                work = work.saturating_add(block_work(&b.header.target));
            }
        }
        work
    };

    let peer_work: u128 = candidate_blocks
        .iter()
        .map(|b| block_work(&b.header.target))
        .fold(0u128, |acc, w| acc.saturating_add(w));

    if peer_work <= local_work {
        println!(
            "[Consensus] Fork ignorado de {}: trabalho local ({}) >= trabalho do peer ({})",
            peer_addr, local_work, peer_work
        );
        return Ok(false);
    }

    let mut new_state = WorldState::default();
    let mut orphaned_txs: Vec<Transaction> = Vec::new();

    {
        let guard = shared.lock().unwrap();
        for h in 0..=fork_height {
            let b = guard.storage.get_block(h).unwrap().unwrap();
            let exp_target = if h == 0 {
                initial_target()
            } else {
                compute_expected_target(&guard.storage, h - 1)
            };
            new_state
                .apply_block(&b, &exp_target)
                .map_err(|e| e.to_string())?;
        }

        for h in (fork_height + 1)..=local_tip {
            if let Ok(Some(b)) = guard.storage.get_block(h) {
                orphaned_txs.extend(b.transactions);
            }
        }
    }

    let mut temp_chain: Vec<Block> = {
        let guard = shared.lock().unwrap();
        let start = fork_height.saturating_sub(LWMA_WINDOW as u64);
        (start..=fork_height)
            .filter_map(|h| guard.storage.get_block(h).ok().flatten())
            .collect()
    };

    for block in &candidate_blocks {
        let prev = temp_chain.last().unwrap();
        if block.header.prev_hash != prev.header.hash() {
            return Err("Encadeamento invalido no fork candidato".into());
        }
        let window_slice: Vec<(u64, [u8; 32])> = temp_chain
            .iter()
            .rev()
            .take(LWMA_WINDOW + 1)
            .rev()
            .map(|b| (b.header.timestamp, b.header.target))
            .collect();
        let expected_target = calculate_lwma_target(&window_slice);

        new_state
            .apply_block(block, &expected_target)
            .map_err(|e| e.to_string())?;
        temp_chain.push(block.clone());
    }

    {
        let mut guard = shared.lock().unwrap();
        for block in &candidate_blocks {
            guard.storage.save_block(block).map_err(|e| e.to_string())?;
            for tx in &block.transactions {
                guard.mempool.remove(&tx.hash());
            }
        }
        guard.state = new_state;
        let snapshot = guard.state.clone();
        guard
            .storage
            .save_state(&snapshot)
            .map_err(|e| e.to_string())?;

        let next_height = peer_tip + 1;
        for tx in orphaned_txs {
            if !guard.mempool.contains_key(&tx.hash())
                && guard.state.validate_transaction(&tx, next_height).is_ok()
            {
                guard.mempool.insert(tx.hash(), tx);
            }
        }
    }

    println!(
        "[Consensus] REORG CONCLUIDO a partir do bloco #{}! Nova ponta: #{} (Trabalho: {} > {})",
        fork_height, peer_tip, peer_work, local_work
    );
    Ok(true)
}

pub async fn request_tip_height(
    addr: &str,
) -> Result<Option<u64>, Box<dyn std::error::Error + Send + Sync>> {
    let mut stream = TcpStream::connect(addr).await?;
    let encoded = bincode::serialize(&P2PMessage::RequestTipHeight)?;
    stream
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&encoded).await?;

    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).await.is_err() {
        return Ok(None);
    }
    let msg_len = u32::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; msg_len];
    stream.read_exact(&mut payload).await?;

    if let Ok(P2PMessage::TipHeight(h)) = bincode::deserialize::<P2PMessage>(&payload) {
        Ok(Some(h))
    } else {
        Ok(None)
    }
}

pub async fn request_block_from_peer(
    addr: &str,
    height: u64,
) -> Result<Option<Block>, Box<dyn std::error::Error + Send + Sync>> {
    let mut stream = TcpStream::connect(addr).await?;
    let encoded = bincode::serialize(&P2PMessage::RequestBlock(height))?;
    stream
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&encoded).await?;

    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).await.is_err() {
        return Ok(None);
    }
    let msg_len = u32::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > 10 * 1024 * 1024 {
        return Ok(None);
    }
    let mut payload = vec![0u8; msg_len];
    stream.read_exact(&mut payload).await?;

    if let Ok(P2PMessage::BroadcastBlock(block)) = bincode::deserialize::<P2PMessage>(&payload) {
        Ok(Some(block))
    } else {
        Ok(None)
    }
}

pub async fn send_message(addr: &str, msg: &P2PMessage) -> Result<(), Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr).await?;
    let encoded = bincode::serialize(msg)?;
    stream
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&encoded).await?;
    Ok(())
}
