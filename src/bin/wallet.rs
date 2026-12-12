use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes, Signer as SlhSigner};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

const KITOSHIS_PER_PSQ: u64 = 100_000_000;

#[derive(Parser)]
#[command(name = "psq-wallet")]
#[command(about = "Carteira CLI Hibrida Pos-Quantica com Integracao JSON-RPC para PostQoin (PSQ)")]
struct Cli {
    #[arg(short, long, default_value = "wallet.json")]
    file: PathBuf,

    /// URL do servidor JSON-RPC do no PostQoin
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Gera carteira fria (SLH-DSA + Ed25519) e exporta carteira quente (Watch-Only)
    New {
        /// Arquivo de saida para a carteira quente (sem chave privada SLH-DSA)
        #[arg(long, default_value = "hot_wallet.json")]
        hot_out: PathBuf,
    },
    /// Exibe o endereco PSQ, tipo da carteira (Fria/Quente) e chaves publicas locais
    Info,
    /// Consulta saldo, nonce e limites da sessao delegada diretamente no no via RPC
    Balance,
    /// [ONLINE] Gera nova chave Ed25519 e exporta pedido de delegacao (unsigned_del.json)
    PrepareDelegate {
        /// Numero maximo de transferencias permitidas nesta sessao
        #[arg(short, long, default_value_t = 50)]
        uses: u32,
        /// Duracao da sessao em blocos a partir da altura atual
        #[arg(short, long, default_value_t = 144)]
        blocks: u64,
        /// Lista opcional de enderecos permitidos separados por virgula (ex: 0x111...,0x222...)
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,
        #[arg(short, long)]
        nonce: Option<u64>,
        #[arg(short, long, default_value_t = 1000)]
        fee: u64,
        /// Arquivo de saida do pedido para assinar na maquina offline
        #[arg(short, long, default_value = "unsigned_del.json")]
        out: PathBuf,
    },
    /// [OFFLINE] Assina um pedido de delegacao usando a chave mestra SLH-DSA do cofre frio
    SignDelegate {
        /// Arquivo JSON gerado pelo comando prepare-delegate
        #[arg(short, long, default_value = "unsigned_del.json")]
        request: PathBuf,
        /// Salva o Raw TX Hex diretamente em um arquivo de texto (ex: signed_del.txt)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Se informado, transmite direto ao no via RPC
        #[arg(long, default_value_t = false)]
        broadcast: bool,
    },
    /// [ONLINE] Transmite um Raw TX Hex ja assinado (via string ou arquivo .txt) para o no via RPC
    Broadcast {
        /// String hexadecimal da transacao assinada
        #[arg(long)]
        raw_tx: Option<String>,
        /// Arquivo de texto contendo o Raw TX Hex assinado (ex: signed_del.txt)
        #[arg(long)]
        tx_file: Option<PathBuf>,
    },
    /// [ONLINE] Assina e envia TX_TRANSFER usando a chave operacional Ed25519 ativa
    Send {
        #[arg(short, long)]
        to: String,
        #[arg(short, long)]
        amount: f64,
        #[arg(short, long)]
        nonce: Option<u64>,
        #[arg(short, long, default_value_t = 1000)]
        fee: u64,
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
    /// [OFFLINE/ONLINE] Assina TX_REVOKE_KEY de emergencia com a chave mestra SLH-DSA
    Revoke {
        #[arg(short, long)]
        nonce: Option<u64>,
        #[arg(short, long, default_value_t = 1000)]
        fee: u64,
        /// Salva o Raw TX Hex de revogacao em arquivo de texto
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
}

#[derive(Serialize, Deserialize, Clone)]
struct WalletData {
    address_hex: String,
    slh_pk_hex: String,
    slh_sk_hex: Option<String>,
    ed_pk_hex: String,
    ed_sk_hex: String,
}

#[derive(Serialize, Deserialize)]
struct UnsignedDelegation {
    address_hex: String,
    slh_pk_hex: String,
    ed_pk_hex: String,
    nonce: u64,
    fee: u64,
    max_uses: u32,
    expires_at_height: u64,
    #[serde(default)]
    allowed_recipients: Vec<String>,
}

fn derive_address(slh_pk_bytes: &[u8]) -> [u8; 20] {
    let hash = Sha256::digest(slh_pk_bytes);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[..20]);
    addr
}

fn rpc_call(rpc_url: &str, method: &str, params: Value) -> Result<Value, Box<dyn std::error::Error>> {
    let payload = json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1
    });
    let resp: Value = ureq::post(rpc_url).send_json(payload)?.into_json()?;
    if let Some(err) = resp.get("error") {
        return Err(format!("Erro RPC: {}", err).into());
    }
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

fn fetch_next_nonce(rpc_url: &str, address_hex: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let res = rpc_call(rpc_url, "psq_getBalance", json!({ "address": address_hex }))?;
    res.get("next_nonce")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Nao foi possivel obter next_nonce do no".into())
}

fn fetch_confirmed_nonce(rpc_url: &str, address_hex: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let res = rpc_call(rpc_url, "psq_getBalance", json!({ "address": address_hex }))?;
    res.get("confirmed_nonce")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Nao foi possivel obter confirmed_nonce do no".into())
}

fn fetch_chain_height(rpc_url: &str, address_hex: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let res = rpc_call(rpc_url, "psq_getBalance", json!({ "address": address_hex }))?;
    res.get("current_height")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Nao foi possivel obter current_height do no".into())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::New { hot_out } => {
            if cli.file.exists() || hot_out.exists() {
                eprintln!("Erro: Arquivo de carteira ja existe. Especifique outros nomes.");
                std::process::exit(1);
            }

            println!("Gerando chaves pos-quanticas SLH-DSA-SHA2-128s...");
            let (slh_pk, slh_sk) = slh_dsa_sha2_128s::try_keygen_with_rng(&mut OsRng)?;
            let slh_pk_bytes = slh_pk.into_bytes();
            let slh_sk_bytes = slh_sk.into_bytes();

            let mut csprng = OsRng;
            let ed_sk = EdSigningKey::generate(&mut csprng);
            let ed_pk = ed_sk.verifying_key();
            let address = derive_address(&slh_pk_bytes);

            let cold_wallet = WalletData {
                address_hex: hex::encode(address),
                slh_pk_hex: hex::encode(slh_pk_bytes),
                slh_sk_hex: Some(hex::encode(slh_sk_bytes)),
                ed_pk_hex: hex::encode(ed_pk.to_bytes()),
                ed_sk_hex: hex::encode(ed_sk.to_bytes()),
            };

            let mut hot_wallet = cold_wallet.clone();
            hot_wallet.slh_sk_hex = None;

            fs::write(&cli.file, serde_json::to_string_pretty(&cold_wallet)?)?;
            fs::write(&hot_out, serde_json::to_string_pretty(&hot_wallet)?)?;

            println!("Cofre Frio salvo em  : {:?} (MANTENHA OFFLINE)", cli.file);
            println!("Carteira Quente em   : {:?} (Use no dia a dia)", hot_out);
            println!("Endereco PSQ         : 0x{}", cold_wallet.address_hex);
        }

        Commands::Info => {
            let wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            let tipo = if wallet.slh_sk_hex.is_some() {
                "COFRE FRIO (Chave Mestra SLH-DSA Presente)"
            } else {
                "CARTEIRA QUENTE / WATCH-ONLY (Apenas Ed25519)"
            };
            println!("=== Carteira Local PostQoin ===");
            println!("Tipo de Arquivo         : {}", tipo);
            println!("Endereco PSQ (20 bytes) : 0x{}", wallet.address_hex);
            println!("Chave Publica Mestra    : {}...", &wallet.slh_pk_hex[..16]);
            println!("Chave Publica Ed25519   : {}", wallet.ed_pk_hex);
        }

        Commands::Balance => {
            let wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            let res = rpc_call(&cli.rpc, "psq_getBalance", json!({ "address": wallet.address_hex }))?;
            println!("=== Estado da Conta na Rede ({}) ===", cli.rpc);
            println!("Endereco          : {}", res["address"].as_str().unwrap_or(""));
            println!(
                "Saldo             : {:.8} PSQ ({} kitoshis)",
                res["balance_psq"].as_f64().unwrap_or(0.0),
                res["balance_kitoshis"].as_u64().unwrap_or(0)
            );
            println!("Altura Atual      : {}", res["current_height"].as_u64().unwrap_or(0));
            println!("Nonce Confirmado  : {}", res["confirmed_nonce"].as_u64().unwrap_or(0));
            println!("Proximo Nonce     : {}", res["next_nonce"].as_u64().unwrap_or(0));
            let has_del = res["has_delegated_key"].as_bool().unwrap_or(false);
            println!("Chave Delegada    : {}", has_del);
            if has_del {
                println!("Usos Restantes    : {}", res["remaining_uses"].as_u64().unwrap_or(0));
                println!("Expira no Bloco   : {}", res["expires_at_height"].as_u64().unwrap_or(0));
            }
        }

        Commands::PrepareDelegate { uses, blocks, allow, nonce, fee, out } => {
            let mut wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            let actual_nonce = match nonce {
                Some(n) => n,
                None => fetch_next_nonce(&cli.rpc, &wallet.address_hex)?,
            };
            let current_height = fetch_chain_height(&cli.rpc, &wallet.address_hex)?;
            let expires_at_height = current_height + blocks;

            let mut clean_allow = Vec::new();
            for item in allow {
                let trimmed = item.trim().trim_start_matches("0x");
                if trimmed.is_empty() {
                    continue;
                }
                let decoded = hex::decode(trimmed)
                    .map_err(|_| format!("Endereco invalido na whitelist: {}", item))?;
                if decoded.len() != 20 {
                    return Err(format!("Endereco na whitelist deve ter 20 bytes: {}", item).into());
                }
                clean_allow.push(hex::encode(decoded));
            }

            let mut csprng = OsRng;
            let fresh_ed_sk = EdSigningKey::generate(&mut csprng);
            let fresh_ed_pk = fresh_ed_sk.verifying_key();

            wallet.ed_pk_hex = hex::encode(fresh_ed_pk.to_bytes());
            wallet.ed_sk_hex = hex::encode(fresh_ed_sk.to_bytes());
            fs::write(&cli.file, serde_json::to_string_pretty(&wallet)?)?;

            let req = UnsignedDelegation {
                address_hex: wallet.address_hex,
                slh_pk_hex: wallet.slh_pk_hex,
                ed_pk_hex: wallet.ed_pk_hex,
                nonce: actual_nonce,
                fee,
                max_uses: uses,
                expires_at_height,
                allowed_recipients: clean_allow.clone(),
            };

            fs::write(&out, serde_json::to_string_pretty(&req)?)?;
            println!("Pedido de delegacao gerado em {:?}", out);
            println!("Limites: {} usos | Expira no bloco {}", uses, expires_at_height);
            if clean_allow.is_empty() {
                println!("Whitelist: Aberta (qualquer destino permitido)");
            } else {
                println!("Whitelist ({} destinos): {:?}", clean_allow.len(), clean_allow);
            }
            println!("Leve este arquivo para a maquina offline e execute 'sign-delegate'.");
        }

        Commands::SignDelegate { request, out, broadcast } => {
            let wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            let slh_sk_hex = wallet.slh_sk_hex
                .as_deref()
                .ok_or("Erro: Este arquivo nao contem a chave privada SLH-DSA (use o cofre frio).")?;

            let req: UnsignedDelegation = serde_json::from_str(&fs::read_to_string(&request)?)?;
            if wallet.address_hex != req.address_hex {
                return Err("Erro: O pedido pertence a outro endereco PSQ!".into());
            }

            let slh_pk_bytes: [u8; 32] = hex::decode(&req.slh_pk_hex)?.try_into().map_err(|_| "SLH PK invalida")?;
            let slh_sk_bytes: [u8; 64] = hex::decode(slh_sk_hex)?.try_into().map_err(|_| "SLH SK invalida")?;
            let ed_pk_bytes: [u8; 32] = hex::decode(&req.ed_pk_hex)?.try_into().map_err(|_| "Ed25519 PK invalida")?;
            let slh_sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&slh_sk_bytes)?;

            let mut allow_bytes = Vec::with_capacity(req.allowed_recipients.len());
            for addr_str in &req.allowed_recipients {
                let dec = hex::decode(addr_str.trim_start_matches("0x"))?;
                let arr: [u8; 20] = dec.try_into().map_err(|_| "Endereco na whitelist deve ter 20 bytes")?;
                allow_bytes.push(arr);
            }

            let mut payload = Vec::new();
            payload.push(0x01);
            payload.extend_from_slice(&slh_pk_bytes);
            payload.extend_from_slice(&ed_pk_bytes);
            payload.extend_from_slice(&req.nonce.to_le_bytes());
            payload.extend_from_slice(&req.fee.to_le_bytes());
            payload.extend_from_slice(&req.max_uses.to_le_bytes());
            payload.extend_from_slice(&req.expires_at_height.to_le_bytes());
            payload.extend_from_slice(&(allow_bytes.len() as u16).to_le_bytes());
            for addr in &allow_bytes {
                payload.extend_from_slice(addr);
            }

            let sig = slh_sk.try_sign_with_rng(&mut OsRng, &payload, &[], true)?;
            let mut raw_tx = payload;
            raw_tx.extend_from_slice(&sig);
            let raw_hex = hex::encode(&raw_tx);

            if let Some(out_path) = out {
                fs::write(&out_path, &raw_hex)?;
                println!("=== Assinatura SLH-DSA Concluida ===");
                println!("Transacao assinada salva em: {:?} ({} caracteres)", out_path, raw_hex.len());
                println!("Na maquina online, execute: broadcast --tx-file {:?}", out_path);
            } else if broadcast {
                let res = rpc_call(&cli.rpc, "psq_sendRawTransaction", json!({ "raw_tx": raw_hex }))?;
                println!("TX_DELEGATE_KEY enviada! Hash: {} (Nonce: {})", res["tx_hash"], req.nonce);
            } else {
                println!("=== Assinatura SLH-DSA Concluida ===");
                println!("Raw TX Hex:
{}", raw_hex);
            }
        }

        Commands::Broadcast { raw_tx, tx_file } => {
            let hex_str = match (raw_tx, tx_file) {
                (Some(h), _) => h,
                (None, Some(path)) => fs::read_to_string(&path)
                    .map_err(|e| format!("Falha ao ler arquivo {:?}: {}", path, e))?,
                (None, None) => {
                    return Err("Informe --raw-tx <HEX> ou --tx-file <ARQUIVO.txt>".into());
                }
            };

            let clean_hex = hex_str.trim().trim_start_matches("0x");
            let res = rpc_call(&cli.rpc, "psq_sendRawTransaction", json!({ "raw_tx": clean_hex }))?;
            println!("Transacao transmitida com sucesso! Hash: {}", res["tx_hash"]);
        }

        Commands::Send { to, amount, nonce, fee, offline } => {
            let wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            let actual_nonce = match nonce {
                Some(n) => n,
                None => fetch_next_nonce(&cli.rpc, &wallet.address_hex)?,
            };

            let to_bytes = hex::decode(to.trim_start_matches("0x"))?;
            if to_bytes.len() != 20 {
                return Err("Endereco de destino deve ter 20 bytes".into());
            }

            let amount_kitoshis = (amount * KITOSHIS_PER_PSQ as f64).round() as u64;
            let from_bytes = hex::decode(&wallet.address_hex)?;
            let ed_sk_bytes: [u8; 32] = hex::decode(&wallet.ed_sk_hex)?.try_into().map_err(|_| "Ed25519 SK invalida")?;
            let ed_sk = EdSigningKey::from_bytes(&ed_sk_bytes);

            let mut payload = Vec::new();
            payload.push(0x02);
            payload.extend_from_slice(&from_bytes);
            payload.extend_from_slice(&to_bytes);
            payload.extend_from_slice(&amount_kitoshis.to_le_bytes());
            payload.extend_from_slice(&actual_nonce.to_le_bytes());
            payload.extend_from_slice(&fee.to_le_bytes());

            let sig = ed_sk.sign(&payload);
            let mut raw_tx = payload;
            raw_tx.extend_from_slice(&sig.to_bytes());
            let raw_hex = hex::encode(&raw_tx);

            if offline {
                println!("Raw TX Hex:
{}", raw_hex);
            } else {
                let res = rpc_call(&cli.rpc, "psq_sendRawTransaction", json!({ "raw_tx": raw_hex }))?;
                println!(
                    "TX_TRANSFER enviada! {} PSQ -> 0x{} | Hash: {} (Nonce: {})",
                    amount,
                    hex::encode(&to_bytes),
                    res["tx_hash"],
                    actual_nonce
                );
            }
        }

        Commands::Revoke { nonce, fee, out, offline } => {
            let mut wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            let slh_sk_hex = wallet.slh_sk_hex
                .as_deref()
                .ok_or("Erro: Revogacao de emergencia exige o arquivo do cofre frio (com chave SLH-DSA).")?;

            let actual_nonce = match nonce {
                Some(n) => n,
                None => fetch_confirmed_nonce(&cli.rpc, &wallet.address_hex)?,
            };

            let slh_sk_bytes: [u8; 64] = hex::decode(slh_sk_hex)?.try_into().map_err(|_| "SLH SK invalida")?;
            let from_bytes = hex::decode(&wallet.address_hex)?;
            let old_ed_pk_bytes = hex::decode(&wallet.ed_pk_hex)?;

            let mut csprng = OsRng;
            let new_ed_sk = EdSigningKey::generate(&mut csprng);
            let new_ed_pk = new_ed_sk.verifying_key();
            let slh_sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&slh_sk_bytes)?;

            let mut payload = Vec::new();
            payload.push(0x03);
            payload.extend_from_slice(&from_bytes);
            payload.extend_from_slice(&old_ed_pk_bytes);
            payload.extend_from_slice(&new_ed_pk.to_bytes());
            payload.extend_from_slice(&actual_nonce.to_le_bytes());
            payload.extend_from_slice(&fee.to_le_bytes());

            let sig = slh_sk.try_sign_with_rng(&mut OsRng, &payload, &[], true)?;
            let mut raw_tx = payload;
            raw_tx.extend_from_slice(&sig);
            let raw_hex = hex::encode(&raw_tx);

            wallet.ed_pk_hex = hex::encode(new_ed_pk.to_bytes());
            wallet.ed_sk_hex = hex::encode(new_ed_sk.to_bytes());
            fs::write(&cli.file, serde_json::to_string_pretty(&wallet)?)?;

            if let Some(out_path) = out {
                fs::write(&out_path, &raw_hex)?;
                println!("TX_REVOKE_KEY salva em: {:?} ({} caracteres)", out_path, raw_hex.len());
            } else if offline {
                println!("Raw TX Hex:
{}", raw_hex);
            } else {
                let res = rpc_call(&cli.rpc, "psq_sendRawTransaction", json!({ "raw_tx": raw_hex }))?;
                println!("TX_REVOKE_KEY enviada! Nova Ed25519 salva | Hash: {}", res["tx_hash"]);
            }
        }
    }

    Ok(())
}
