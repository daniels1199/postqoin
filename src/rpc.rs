use crate::block::Block;
use crate::difficulty::initial_target;
use crate::state::WorldState;
use crate::storage::ChainStorage;
use crate::tx::Transaction;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex};
use tiny_http::{Header, Method, Response, Server};

const EXPLORER_HTML: &str = include_str!("explorer.html");

pub struct SharedNodeState {
    pub state: WorldState,
    pub mempool: HashMap<[u8; 32], Transaction>,
    pub storage: ChainStorage,
}

#[derive(Deserialize)]
struct RpcRequest {
    method: String,
    #[serde(default)]
    params: Value,
    id: Value,
}

#[derive(Serialize)]
struct RpcResponse {
    jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RpcError>,
    id: Value,
}

#[derive(Serialize)]
struct RpcError {
    code: i32,
    message: String,
}

fn rpc_ok(id: Value, result: Value) -> String {
    serde_json::to_string(&RpcResponse { jsonrpc: "2.0", result: Some(result), error: None, id }).unwrap()
}

fn rpc_error(id: Value, code: i32, message: &str) -> String {
    serde_json::to_string(&RpcResponse { jsonrpc: "2.0", result: None, error: Some(RpcError { code, message: message.to_string() }), id }).unwrap()
}

fn extract_str(params: &Value, key: &str, idx: usize) -> Option<String> {
    params.get(key).and_then(|v| v.as_str()).or_else(|| params.get(idx).and_then(|v| v.as_str())).map(|s| s.to_string())
}
fn format_block_json(block: &Block) -> Value {
    let txs: Vec<Value> = block.transactions.iter().map(|tx| match tx {
        Transaction::Transfer { to, amount, fee, nonce, .. } => json!({
            "type": "Transfer", "hash": format!("0x{}", hex::encode(tx.hash())),
            "from": format!("0x{}", hex::encode(tx.sender())), "to": format!("0x{}", hex::encode(to)),
            "amount": amount, "fee": fee, "nonce": nonce
        }),
        Transaction::RevokeKey { new_ed_pk, fee, nonce, .. } => json!({
            "type": "RevokeKey", "hash": format!("0x{}", hex::encode(tx.hash())),
            "from": format!("0x{}", hex::encode(tx.sender())), "newEdPk": format!("0x{}", hex::encode(new_ed_pk)),
            "fee": fee, "nonce": nonce
        }),
        Transaction::DelegateKey { fee, nonce, .. } => json!({
            "type": "DelegateKey", "hash": format!("0x{}", hex::encode(tx.hash())),
            "from": format!("0x{}", hex::encode(tx.sender())), "fee": fee, "nonce": nonce
        }),
    }).collect();

    json!({
        "height": block.header.height, "hash": format!("0x{}", hex::encode(block.header.hash())),
        "prevHash": format!("0x{}", hex::encode(block.header.prev_hash)),
        "miner": format!("0x{}", hex::encode(block.header.miner_address)),
        "nonce": block.header.nonce,
        "coinbaseHex": format!("0x{}", hex::encode(&block.coinbase_data)),
        "coinbaseText": String::from_utf8_lossy(&block.coinbase_data),
        "transactions": txs, "txCount": txs.len()
    })
}

fn handle_rpc_call(body: &str, shared: &Arc<Mutex<SharedNodeState>>) -> String {
    let req: RpcRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return rpc_error(Value::Null, -32700, "JSON invalido"),
    };
    match req.method.as_str() {
        "psq_getBalance" | "getBalance" => {
            let addr_hex = extract_str(&req.params, "address", 0).unwrap_or_default().trim_start_matches("0x").to_string();
            let bytes = match hex::decode(&addr_hex) { Ok(b) if b.len() == 20 => b, _ => return rpc_error(req.id, -32602, "Endereco invalido") };
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&bytes);
            let guard = shared.lock().unwrap();
            let (bal, confirmed_nonce, has_delegated) = guard.state.accounts.get(&addr).map(|a| (a.balance, a.nonce, a.active_ed_pk.is_some())).unwrap_or((0, 0, false));
            let pending = guard.mempool.values().filter(|tx| tx.sender() == addr).count() as u64;
            rpc_ok(req.id, json!({
                "address": format!("0x{}", hex::encode(addr)),
                "balance_kitoshis": bal,
                "balance_psq": bal as f64 / 100_000_000.0,
                "confirmed_nonce": confirmed_nonce,
                "next_nonce": confirmed_nonce + pending,
                "has_delegated_key": has_delegated
            }))
        }
        "psq_sendRawTransaction" | "sendRawTransaction" => {
            let raw_hex = extract_str(&req.params, "raw_tx", 0).unwrap_or_default().trim_start_matches("0x").to_string();
            let bytes = match hex::decode(&raw_hex) { Ok(b) => b, _ => return rpc_error(req.id, -32602, "Hex invalido") };
            let tx: Transaction = match Transaction::deserialize_binary(&bytes) { Ok(t) => t, _ => return rpc_error(req.id, -32602, "Tx invalida") };
            let mut guard = shared.lock().unwrap();
            let sender = tx.sender();
            let pending_transfers = guard.mempool.values().filter(|m| m.sender() == sender && matches!(m, Transaction::Transfer { .. })).count() as u64;
            let expected_auto_nonce = guard.state.accounts.get(&sender).map(|a| a.nonce).unwrap_or(0) + pending_transfers;
            let is_auto_revoke = matches!(tx, Transaction::RevokeKey { nonce, .. } if pending_transfers > 0 && nonce == expected_auto_nonce);
            if !is_auto_revoke {
                if let Err(e) = guard.state.validate_transaction(&tx) { return rpc_error(req.id, -32000, &e.to_string()); }
            }
            if matches!(tx, Transaction::Transfer { .. }) && guard.mempool.values().any(|m| m.sender() == sender && matches!(m, Transaction::RevokeKey { .. })) {
                return rpc_error(req.id, -32001, "Conta em quarentena: RevokeKey pendente");
            }
            if let Transaction::RevokeKey { nonce: rev_nonce, .. } = tx {
                guard.mempool.retain(|_, m| {
                    let tr_sender = m.sender();
                    match &*m {
                        Transaction::Transfer { nonce: tr_nonce, .. } if tr_sender == sender => *tr_nonce < rev_nonce,
                        _ => true,
                    }
                });
            }
            let h = tx.hash();
            guard.mempool.insert(h, tx);
            rpc_ok(req.id, json!({ "tx_hash": format!("0x{}", hex::encode(h)) }))
        }
        "getChainInfo" => {
            let guard = shared.lock().unwrap();
            let tip = guard.storage.get_tip_height().ok().flatten().unwrap_or(0);
            let target = guard.storage.get_block(tip).ok().flatten().map(|b| b.header.target).unwrap_or_else(initial_target);
            rpc_ok(req.id, json!({ "height": tip, "target": format!("0x{}", hex::encode(target)), "mempoolSize": guard.mempool.len(), "accountCount": guard.state.accounts.len() }))
        }
        "getBlockByNumber" => {
            let h = req.params.get("height").and_then(|v| v.as_u64()).or_else(|| req.params.get(0).and_then(|v| v.as_u64())).unwrap_or(0);
            let guard = shared.lock().unwrap();
            match guard.storage.get_block(h) { Ok(Some(b)) => rpc_ok(req.id, format_block_json(&b)), _ => rpc_ok(req.id, Value::Null) }
        }
        _ => rpc_error(req.id, -32601, "Metodo nao encontrado"),
    }
}
pub fn start_rpc_server(bind_addr: String, shared: Arc<Mutex<SharedNodeState>>) {
    std::thread::spawn(move || {
        let server = Server::http(&bind_addr).expect("Falha ao abrir porta RPC");
        println!("[RPC] Servidor HTTP/RPC e Explorer ativos em http://{}", bind_addr);
        for mut req in server.incoming_requests() {
            let shared_ref = Arc::clone(&shared);
            std::thread::spawn(move || {
                let cors = Header::from_bytes(&b"Access-Control-Allow-Origin"[..], &b"*"[..]).unwrap();
                let cors_m = Header::from_bytes(&b"Access-Control-Allow-Methods"[..], &b"GET, POST, OPTIONS"[..]).unwrap();
                let cors_h = Header::from_bytes(&b"Access-Control-Allow-Headers"[..], &b"Content-Type"[..]).unwrap();
                match req.method() {
                    Method::Options => {
                        let _ = req.respond(Response::from_string("").with_status_code(204).with_header(cors).with_header(cors_m).with_header(cors_h));
                    }
                    Method::Get => {
                        let ct = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
                        let _ = req.respond(Response::from_string(EXPLORER_HTML).with_header(ct).with_header(cors));
                    }
                    Method::Post => {
                        let mut body = String::new();
                        if req.as_reader().take(65_536).read_to_string(&mut body).is_err() {
                            let _ = req.respond(Response::from_string("400").with_status_code(400));
                            return;
                        }
                        let ct = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                        let _ = req.respond(Response::from_string(handle_rpc_call(&body, &shared_ref)).with_header(ct).with_header(cors));
                    }
                    _ => { let _ = req.respond(Response::from_string("405").with_status_code(405)); }
                }
            });
        }
    });
}
