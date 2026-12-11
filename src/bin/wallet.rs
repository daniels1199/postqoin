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
    /// Gera uma nova carteira (Chave Mestra SLH-DSA + Chave Operacional Ed25519)
    New,
    /// Exibe o endereco PSQ e as chaves publicas locais
    Info,
    /// Consulta saldo, nonce e status de delegacao diretamente no no via RPC
    Balance,
    /// Assina e envia TX_DELEGATE_KEY automaticamente para o no via RPC
    Delegate {
        #[arg(short, long)]
        nonce: Option<u64>,
        #[arg(short, long, default_value_t = 1000)]
        fee: u64,
        /// Apenas imprime o Raw TX Hex sem transmitir ao no
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
    /// Assina e envia TX_TRANSFER automaticamente para o no via RPC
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
    /// Assina e envia TX_REVOKE_KEY para rotacionar a chave Ed25519
    Revoke {
        #[arg(short, long)]
        nonce: Option<u64>,
        #[arg(short, long, default_value_t = 1000)]
        fee: u64,
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
}

#[derive(Serialize, Deserialize)]
struct WalletData {
    address_hex: String,
    slh_pk_hex: String,
    slh_sk_hex: String,
    ed_pk_hex: String,
    ed_sk_hex: String,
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::New => {
            if cli.file.exists() {
                eprintln!(
                    "Erro: O arquivo {:?} ja existe. Use --file para especificar outro caminho.",
                    cli.file
                );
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

            let wallet = WalletData {
                address_hex: hex::encode(address),
                slh_pk_hex: hex::encode(slh_pk_bytes),
                slh_sk_hex: hex::encode(slh_sk_bytes),
                ed_pk_hex: hex::encode(ed_pk.to_bytes()),
                ed_sk_hex: hex::encode(ed_sk.to_bytes()),
            };

            fs::write(&cli.file, serde_json::to_string_pretty(&wallet)?)?;
            println!("Carteira criada com sucesso em {:?}", cli.file);
            println!("Endereco PSQ: 0x{}", wallet.address_hex);
        }

        Commands::Info => {
            let wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            println!("=== Carteira Local PostQoin ===");
            println!("Endereco PSQ (20 bytes) : 0x{}", wallet.address_hex);
            println!("Chave Publica Mestra    : {}...", &wallet.slh_pk_hex[..16]);
            println!("Chave Publica Ed25519   : {}", wallet.ed_pk_hex);
        }

        Commands::Balance => {
            let wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            let res = rpc_call(&cli.rpc, "psq_getBalance", json!({ "address": wallet.address_hex }))?;
            println!("=== Estado da Conta na Rede ({}) ===", cli.rpc);
            println!("Endereco         : {}", res["address"].as_str().unwrap_or(""));
            println!(
                "Saldo            : {:.8} PSQ ({} kitoshis)",
                res["balance_psq"].as_f64().unwrap_or(0.0),
                res["balance_kitoshis"].as_u64().unwrap_or(0)
            );
            println!("Nonce Confirmado : {}", res["confirmed_nonce"].as_u64().unwrap_or(0));
            println!("Proximo Nonce    : {}", res["next_nonce"].as_u64().unwrap_or(0));
            println!("Chave Delegada   : {}", res["has_delegated_key"].as_bool().unwrap_or(false));
        }

        Commands::Delegate { nonce, fee, offline } => {
            let mut wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            let actual_nonce = match nonce {
                Some(n) => n,
                None => fetch_next_nonce(&cli.rpc, &wallet.address_hex)?,
            };

            let mut csprng = OsRng;
            let fresh_ed_sk = EdSigningKey::generate(&mut csprng);
            let fresh_ed_pk = fresh_ed_sk.verifying_key();
            wallet.ed_pk_hex = hex::encode(fresh_ed_pk.to_bytes());
            wallet.ed_sk_hex = hex::encode(fresh_ed_sk.to_bytes());
            fs::write(&cli.file, serde_json::to_string_pretty(&wallet)?)?;

            let slh_pk_bytes: [u8; 32] = hex::decode(&wallet.slh_pk_hex)?.try_into().map_err(|_| "SLH PK invalida")?;
            let slh_sk_bytes: [u8; 64] = hex::decode(&wallet.slh_sk_hex)?.try_into().map_err(|_| "SLH SK invalida")?;
            let ed_pk_bytes = fresh_ed_pk.to_bytes().to_vec();
            let slh_sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&slh_sk_bytes)?;

            let mut payload = Vec::new();
            payload.push(0x01);
            payload.extend_from_slice(&slh_pk_bytes);
            payload.extend_from_slice(&ed_pk_bytes);
            payload.extend_from_slice(&actual_nonce.to_le_bytes());
            payload.extend_from_slice(&fee.to_le_bytes());

            let sig = slh_sk.try_sign_with_rng(&mut OsRng, &payload, &[], true)?;
            let mut raw_tx = payload;
            raw_tx.extend_from_slice(&sig);
            let raw_hex = hex::encode(&raw_tx);

            if offline {
                println!("Raw TX Hex:
{}", raw_hex);
            } else {
                let res = rpc_call(&cli.rpc, "psq_sendRawTransaction", json!({ "raw_tx": raw_hex }))?;
                println!("TX_DELEGATE_KEY enviada! Hash: {} (Nonce: {})", res["tx_hash"], actual_nonce);
            }
        }

        Commands::Send { to, amount, nonce, fee, offline } => {
            let mut wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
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

                let slh_sk_bytes: [u8; 64] = hex::decode(&wallet.slh_sk_hex)?.try_into().map_err(|_| "SLH SK invalida")?;
                let old_ed_pk_bytes = hex::decode(&wallet.ed_pk_hex)?;
                let mut csprng = OsRng;
                let new_ed_sk = EdSigningKey::generate(&mut csprng);
                let new_ed_pk = new_ed_sk.verifying_key();
                let slh_sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&slh_sk_bytes)?;

                let revoke_nonce = actual_nonce + 1;
                let mut rev_payload = Vec::new();
                rev_payload.push(0x03);
                rev_payload.extend_from_slice(&from_bytes);
                rev_payload.extend_from_slice(&old_ed_pk_bytes);
                rev_payload.extend_from_slice(&new_ed_pk.to_bytes());
                rev_payload.extend_from_slice(&revoke_nonce.to_le_bytes());
                rev_payload.extend_from_slice(&fee.to_le_bytes());

                let rev_sig = slh_sk.try_sign_with_rng(&mut OsRng, &rev_payload, &[], true)?;
                let mut rev_raw = rev_payload;
                rev_raw.extend_from_slice(&rev_sig);
                let rev_hex = hex::encode(&rev_raw);

                wallet.ed_pk_hex = hex::encode(new_ed_pk.to_bytes());
                wallet.ed_sk_hex = hex::encode(new_ed_sk.to_bytes());
                fs::write(&cli.file, serde_json::to_string_pretty(&wallet)?)?;

                let rev_res = rpc_call(&cli.rpc, "psq_sendRawTransaction", json!({ "raw_tx": rev_hex }))?;
                println!(
                    "AUTO-REVOKE enviado! Nova chave Ed25519 salva | Hash: {} (Nonce: {})",
                    rev_res["tx_hash"],
                    revoke_nonce
                );
            }
        }

        Commands::Revoke { nonce, fee, offline } => {
            let mut wallet: WalletData = serde_json::from_str(&fs::read_to_string(&cli.file)?)?;
            let actual_nonce = match nonce {
                Some(n) => n,
                None => fetch_confirmed_nonce(&cli.rpc, &wallet.address_hex)?,
            };

            let slh_sk_bytes: [u8; 64] = hex::decode(&wallet.slh_sk_hex)?.try_into().map_err(|_| "SLH SK invalida")?;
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

            if offline {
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
