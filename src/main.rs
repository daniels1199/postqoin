use clap::Parser;
use postqoin::difficulty::{calculate_lwma_target, initial_target, LWMA_WINDOW};
use postqoin::miner::mine_block;
use postqoin::network::{
    request_block_from_peer, resolve_fork_with_peer, send_message, start_p2p_server, P2PMessage,
};
use postqoin::rpc::{start_rpc_server, SharedNodeState};
use postqoin::storage::ChainStorage;
use postqoin::tx::Transaction;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "postqoin-node")]
#[command(about = "No completo, minerador e servidor JSON-RPC da PostQoin (PSQ)")]
struct NodeCli {
    #[arg(long, default_value = "./psq_data")]
    data_dir: String,

    #[arg(long, default_value = "127.0.0.1:9333")]
    listen: String,

    #[arg(long, default_value = "127.0.0.1:8545")]
    rpc: String,

    #[arg(long, default_value = "0000000000000000000000000000000000000000")]
    miner: String,

    #[arg(long, default_value_t = false)]
    mine: bool,

    #[arg(long, value_delimiter = ',')]
    peers: Vec<String>,
}

fn tx_nonce(tx: &Transaction) -> u64 {
    match tx {
        Transaction::DelegateKey { nonce, .. }
        | Transaction::Transfer { nonce, .. }
        | Transaction::RevokeKey { nonce, .. } => *nonce,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = NodeCli::parse();

    let miner_clean = cli.miner.trim_start_matches("0x");
    let miner_bytes_vec = hex::decode(miner_clean)?;
    let miner_address: [u8; 20] = miner_bytes_vec
        .try_into()
        .map_err(|_| "O endereco do minerador deve ter 20 bytes (40 caracteres hex)")?;

    let storage = ChainStorage::open(&cli.data_dir)?;
    let initial_state = storage.load_state()?;

    let shared = Arc::new(Mutex::new(SharedNodeState {
        state: initial_state,
        mempool: HashMap::new(),
        storage,
    }));

    start_rpc_server(cli.rpc.clone(), Arc::clone(&shared));

    let listen_addr = cli.listen.clone();
    let shared_p2p = Arc::clone(&shared);
    tokio::spawn(async move {
        if let Err(e) = start_p2p_server(&listen_addr, shared_p2p).await {
            eprintln!("[P2P] Erro no servidor: {}", e);
        }
    });

    // Sincronizacao inicial com os peers conhecidos (IBD)
    for peer in &cli.peers {
        println!("[P2P] Sincronizando cadeia com peer {}...", peer);
        loop {
            let next_h = {
                let guard = shared.lock().unwrap();
                match guard.storage.get_tip_height()? {
                    Some(h) => h + 1,
                    None => 0,
                }
            };

            match request_block_from_peer(peer, next_h).await {
                Ok(Some(block)) => {
                    let mut guard = shared.lock().unwrap();
                    let expected_target = if next_h == 0 {
                        initial_target()
                    } else {
                        let tip_h = next_h - 1;
                        let tip_block = guard.storage.get_block(tip_h)?.unwrap();
                        if block.header.prev_hash != tip_block.header.hash() {
                            eprintln!(
                                "[P2P] Bloco #{} de {} com prev_hash divergente",
                                next_h, peer
                            );
                            break;
                        }
                        let window_start = tip_h.saturating_sub(LWMA_WINDOW as u64);
                        let mut window_blocks = Vec::new();
                        for h in window_start..=tip_h {
                            if let Some(b) = guard.storage.get_block(h)? {
                                window_blocks.push((b.header.timestamp, b.header.target));
                            }
                        }
                        calculate_lwma_target(&window_blocks)
                    };

                    if let Err(e) = guard.state.apply_block(&block, &expected_target) {
                        eprintln!("[P2P] Bloco #{} rejeitado na sincronizacao: {}", next_h, e);
                        break;
                    }
                    guard.storage.save_block(&block)?;
                    let snapshot = guard.state.clone();
                    guard.storage.save_state(&snapshot)?;
                    println!("[P2P] Bloco #{} baixado e validado de {}", next_h, peer);
                }
                _ => break,
            }
        }
    }

    {
        let mut guard = shared.lock().unwrap();
        if guard.storage.get_tip_height()?.is_none() {
            println!("[Chain] Inicializando Bloco Genesis (Bloco 0)...");
            let genesis = mine_block(0, [0u8; 32], miner_address, initial_target(), Vec::new());
            guard.state.apply_block(&genesis, &genesis.header.target)?;
            guard.storage.save_block(&genesis)?;
            let state_snapshot = guard.state.clone();
            guard.storage.save_state(&state_snapshot)?;
            println!(
                "[Chain] Bloco 0 minerado! Hash: 0x{} | Nonce: {}",
                hex::encode(genesis.header.hash()),
                genesis.header.nonce
            );
        }
    }

    // Tarefa em segundo plano para verificar forks e sincronizar com peers periodicamente
    if !cli.peers.is_empty() {
        let peers_bg = cli.peers.clone();
        let shared_bg = Arc::clone(&shared);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                interval.tick().await;
                for peer in &peers_bg {
                    if let Err(e) = resolve_fork_with_peer(peer, &shared_bg).await {
                        eprintln!("[Consensus] Erro ao verificar fork com {}: {}", peer, e);
                    }
                }
            }
        });
    }

    if cli.mine {
        println!(
            "[Miner] Iniciando mineracao multi-thread para 0x{}...",
            hex::encode(miner_address)
        );
        loop {
            for peer in &cli.peers {
                let _ = resolve_fork_with_peer(peer, &shared).await;
            }

            let (next_height, prev_hash, target, candidate_txs) = {
                let guard = shared.lock().unwrap();
                let tip_height = guard.storage.get_tip_height()?.unwrap_or(0);
                let tip_block = guard.storage.get_block(tip_height)?.unwrap();
                let next_height = tip_height + 1;

                let window_start = tip_height.saturating_sub(LWMA_WINDOW as u64);
                let mut window_blocks = Vec::new();
                for h in window_start..=tip_height {
                    if let Some(b) = guard.storage.get_block(h)? {
                        window_blocks.push((b.header.timestamp, b.header.target));
                    }
                }

                let next_target = calculate_lwma_target(&window_blocks);

                // Prioridade absoluta para RevokeKey, depois ordena por nonce crescente e fee decrescente
                let mut raw_txs: Vec<Transaction> = guard.mempool.values().cloned().collect();
                raw_txs.sort_by(|a, b| {
                    let a_is_revoke = matches!(a, Transaction::RevokeKey { .. });
                    let b_is_revoke = matches!(b, Transaction::RevokeKey { .. });
                    b_is_revoke
                        .cmp(&a_is_revoke)
                        .then_with(|| tx_nonce(a).cmp(&tx_nonce(b)))
                        .then_with(|| b.fee().cmp(&a.fee()))
                });

                let mut revoking_senders = HashSet::new();
                let mut txs = Vec::new();

                for tx in raw_txs {
                    match &tx {
                        Transaction::RevokeKey { .. } => {
                            revoking_senders.insert(tx.sender());
                            txs.push(tx);
                        }
                        Transaction::Transfer { .. } => {
                            if !revoking_senders.contains(&tx.sender()) {
                                txs.push(tx);
                            }
                        }
                        _ => {
                            txs.push(tx);
                        }
                    }
                }

                (next_height, tip_block.header.hash(), next_target, txs)
            };

            let start = Instant::now();
            let new_block = tokio::task::spawn_blocking(move || {
                mine_block(next_height, prev_hash, miner_address, target, candidate_txs)
            })
            .await?;
            let elapsed = start.elapsed();

            let mut guard = shared.lock().unwrap();

            // Verifica se outro peer ja avancou a cadeia enquanto este bloco era minerado
            let current_tip = guard.storage.get_tip_height()?.unwrap_or(0);
            if current_tip >= next_height {
                println!(
                    "[Miner] Bloco #{} descartado: cadeia ja avancou para #{}",
                    next_height, current_tip
                );
                continue;
            }

            let mut revoking_in_block = HashSet::new();
            for tx in &new_block.transactions {
                if matches!(tx, Transaction::RevokeKey { .. }) {
                    if guard.state.validate_transaction(tx, next_height).is_ok() {
                        revoking_in_block.insert(tx.sender());
                    }
                }
            }

            // Simula o estado sequencialmente para permitir multiplas Txs da mesma conta no mesmo bloco
            let mut temp_state = guard.state.clone();
            let mut valid_txs = Vec::new();
            for tx in &new_block.transactions {
                if matches!(tx, Transaction::Transfer { .. }) {
                    if revoking_in_block.contains(&tx.sender()) {
                        continue;
                    }
                }
                if temp_state.apply_transaction(tx, next_height).is_ok() {
                    valid_txs.push(tx.clone());
                }
            }

            let mut final_block = new_block;
            if valid_txs.len() != final_block.transactions.len() {
                final_block = mine_block(
                    next_height,
                    prev_hash,
                    miner_address,
                    target,
                    valid_txs,
                );
            }

            guard.state.apply_block(&final_block, &target)?;
            for tx in &final_block.transactions {
                guard.mempool.remove(&tx.hash());
            }
            guard.storage.save_block(&final_block)?;
            let state_snapshot = guard.state.clone();
            guard.storage.save_state(&state_snapshot)?;

            let balance = guard
                .state
                .accounts
                .get(&miner_address)
                .map(|a| a.balance)
                .unwrap_or(0);
            drop(guard);

            println!(
                "[Miner] Bloco #{} selado em {:.2?} | Txs: {} | Nonce: {} | Target[0..4]: {:02x?} | Saldo: {:.8} PSQ",
                final_block.header.height,
                elapsed,
                final_block.transactions.len(),
                final_block.header.nonce,
                &final_block.header.target[0..4],
                balance as f64 / 100_000_000.0
            );

            for peer in &cli.peers {
                let msg = P2PMessage::BroadcastBlock(final_block.clone());
                if let Err(e) = send_message(peer, &msg).await {
                    eprintln!(
                        "[P2P] Falha ao propagar bloco #{} para {}: {}",
                        final_block.header.height, peer, e
                    );
                }
            }
        }
    } else {
        println!("[Node] No sincronizado e RPC ativo. Pressione Ctrl+C para encerrar.");
        tokio::signal::ctrl_c().await?;
    }

    Ok(())
}
