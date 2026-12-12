# PostQoin: A Peer-to-Peer Post-Quantum Electronic Cash System

> 🌐 **Language:** **English** | [🇧🇷 Português (Brasil)](./README.pt-BR.md)

**Author:** Kitoshi Nakamura  
**Date:** December 2026  

---

## Abstract

A purely peer-to-peer version of electronic cash would allow online payments to be sent directly from one party to another without going through a financial institution and without vulnerability to cryptographic breakage by quantum computers. Classical digital signatures based on elliptic curves provide part of the solution, but become obsolete against Shor's algorithm. We propose a solution to the post-quantum transition problem using a hybrid key architecture with bounded temporary delegation (*Bounded Operational Keys*), memory-hard proof-of-work (`Argon2d`), and a consensus layer resistant to front-running attacks during emergency revocations. The network timestamps transactions by hashing them into an ongoing chain of proof-of-work, forming a record that cannot be changed without redoing all computational and memory effort.

---

## 1. Introduction

Commerce on the Internet has come to rely almost exclusively on classical public-key cryptography (ECDSA and Ed25519) to authenticate fund ownership. While such schemes are compact and fast, the evolution of quantum computing directly threatens the discrete logarithm problem, allowing an adversary with access to a cryptographically relevant quantum computer to derive private keys from public keys exposed on the blockchain.

On the other hand, purely post-quantum hash-based schemes, such as SLH-DSA (SPHINCS+), offer mathematically proven security against quantum attacks, but produce significantly larger signatures (tens of kilobytes), which would hinder scalability if required for every everyday microtransaction.

What is needed is an electronic payment system that combines post-quantum cryptographic sovereignty at the root of identity with the operational efficiency of ephemeral keys bounded by usage policies, ensuring no classical key remains exposed or active beyond the limits defined by its owner.

---

## 2. Hybrid Architecture and Bounded Operational Keys

Each account on the **PostQoin (PSQ)** network, whose smallest indivisible unit is the **kitoshi** ($1\text{ PSQ} = 10^8\text{ kitoshis}$), has a 20-byte address derived from the first 160 bits of the SHA-256 hash of its **Post-Quantum Master Key (`SLH-DSA-SHA2-128s`)**.

To balance maximum security with high transactional throughput, the operation lifecycle is divided into three compact binary primitives:

* **Delegation (`TX_DELEGATE_KEY` / `0x01`):** The owner uses their SLH-DSA master key (preferably stored in an **Air-Gapped Cold Vault**) to authorize a temporary `Ed25519` operational key. The authorization enforces native protocol constraints: maximum number of transactions (`max_uses`), expiration block height (`expires_at_height`), and an optional whitelist of allowed destination addresses (`allowed_recipients`).
* **Transfer (`TX_TRANSFER` / `0x02`):** Everyday payments are signed by the **Hot Wallet** using the active `Ed25519` operational key, keeping transaction sizes compact and verification instantaneous. With each confirmed transfer, the session's remaining usage counter is decremented.
* **Emergency Revocation and Rotation (`TX_REVOKE_KEY` / `0x03`):** If the hot wallet is suspected of compromise or an early session termination is required, the owner broadcasts a revocation transaction signed by the SLH-DSA master key, immediately invalidating the compromised `Ed25519` key and rotating the operational keypair.

---

## 3. Front-Running Protection in Mempool and Consensus

If an `Ed25519` operational key is compromised before expiration, an attacker might attempt to broadcast a fraudulent transaction offering a high mining fee to jump the queue (*front-running*). PostQoin neutralizes this attack vector across three simultaneous layers:

* **Deterministic Mempool Purge:** Upon receiving a valid `RevokeKey` transaction at nonce $N$, network nodes immediately discard any pending `Transfer` transaction from the same sender with nonce $\ge N$, regardless of the fee offered.
* **Account Quarantine:** While a `RevokeKey` awaits confirmation in the mempool, new `Transfer` transactions originating from that account are rejected at both the RPC and P2P layers.
* **Consensus Invariant:** A candidate block is considered invalid by the network if it simultaneously contains both a `Transfer` and a `RevokeKey` from the same sender address. Honest miners prioritize revocations at the very top of the block.

---

## 4. Memory-Hard Proof-of-Work and LWMA Difficulty

To prevent premature centralization of mining on specialized hardware (ASICs) and maintain fair block distribution, PostQoin uses **Argon2d** as its Proof-of-Work function (*Memory-Hard Proof-of-Work*), requiring dedicated RAM allocation per hash attempt.

* **Dynamic Difficulty Adjustment:** The target is recalculated every block via a Linear Weighted Moving Average (**LWMA**), reacting rapidly to abrupt shifts in network hashrate.
* **Fork Resolution:** In the event of chain splits, nodes adopt the valid chain with the greatest accumulated work (*heaviest chain*), computed from the sum of inverse target work across blocks, returning transactions from orphaned blocks back to the mempool.
* **Genesis Block:** Block 0 embeds the historic cryptographic transition headline in its `coinbase_data`:
  > *"The Times 10/Dec/2026 Quantum advances challenge classical encryption standards"*

---

## 5. Project Structure and Execution

### Implemented Modules (`src/`)

| File | Responsibility |
| :--- | :--- |
| `crypto.rs` | Double SHA-256 primitives, 20-byte address derivation, and `SLH-DSA` / `Ed25519` verification. |
| `tx.rs` | Compact binary serialization (*little-endian*) and transaction hashing (`0x01`, `0x02`, `0x03`). |
| `block.rs` | Block header, `Argon2d` PoW, Merkle tree with coinbase, and Genesis Block. |
| `state.rs` | Deterministic state machine, nonce/balance validation, delegation limits, and anti-front-running rules. |
| `difficulty.rs` | Initial target calculation, cumulative work, and LWMA algorithm. |
| `miner.rs` | Parallel multi-threaded miner powered by `rayon`. |
| `network.rs` | Asynchronous TCP P2P protocol, block/transaction propagation, and chain reorganization (*reorg*). |
| `rpc.rs` | Multi-threaded JSON-RPC server protected against Slowloris (64 KB limit) and embedded web Block Explorer. |
| `bin/wallet.rs` | CLI wallet (`psq-wallet`) with Cold Vault / Hot Wallet separation, air-gapped workflow, and JSON-RPC client. |

### Building and Running the Node

Make sure you have **Rust / Cargo** installed (2021 edition or newer):

```bash
# Clone the repository and build release binaries
git clone https://github.com/your-username/postqoin.git
cd postqoin
cargo build --release

# Start the full node (P2P + Miner + JSON-RPC Server on port 8545)
./target/release/postqoin
```

---

## 6. CLI Wallet (`psq-wallet`)

**`psq-wallet`** is the command-line interface for operating accounts on the PostQoin network. It separates key storage into a **Cold Vault** (holding the `SLH-DSA-SHA2-128s` private key) and a **Hot Wallet** (holding only the `Ed25519` operational key), communicating with the node via JSON-RPC.

### Global Flags

Applicable to any CLI subcommand:

| Flag | Short | Default | Description |
| :--- | :--- | :--- | :--- |
| `--file <PATH>` | `-f` | `wallet.json` | Path to the wallet file (Cold or Hot). |
| `--rpc <URL>` | — | `http://127.0.0.1:8545` | PostQoin node JSON-RPC server endpoint. |

### Command Overview

| Command | Environment | Description |
| :--- | :--- | :--- |
| `new` | Offline | Generates the Cold Vault (`SLH-DSA` + `Ed25519`) and exports the Hot Wallet. |
| `info` | Offline | Displays the PSQ address, wallet type, and local public keys. |
| `balance` | Online | Queries balance (PSQ and kitoshis), nonces, and delegation status from the node. |
| `prepare-delegate` | Online | Generates a new `Ed25519` key and creates an unsigned delegation request. |
| `sign-delegate` | Offline | Signs the delegation request using the `SLH-DSA` master key. |
| `broadcast` | Online | Broadcasts a signed transaction (`Raw TX Hex`) to the network. |
| `send` | Online/Offline | Signs and sends transfers (`TX_TRANSFER`) using the `Ed25519` key. |
| `revoke` | Offline/Online | Issues an emergency revocation (`TX_REVOKE_KEY`) rotating the `Ed25519` key. |

---

### Detailed Usage and Examples

#### 1. Creation and Inspection

* **`new`**  
  Generates the post-quantum keypair and writes two files: the **Cold Vault** (which must remain offline) and the **Hot Wallet** (without the `SLH-DSA` private key).

  ```bash
  ./target/release/psq-wallet --file cold_wallet.json new --hot-out hot_wallet.json
  ```

* **`info`**  
  Inspects the local JSON wallet file to check whether it is a Cold Vault or Hot Wallet and displays its public keys.

  ```bash
  ./target/release/psq-wallet --file hot_wallet.json info
  ```

* **`balance`**  
  Queries the node directly via RPC (`psq_getBalance`) to display balance, current block height, `next_nonce`, remaining uses, and expiration block of the delegated key.

  ```bash
  ./target/release/psq-wallet --file hot_wallet.json balance
  ```

---

#### 2. Hybrid Delegation Workflow (Air-Gapped)

To operate without ever exposing your master key to the Internet, authorize a temporary operational key in three steps:

* **`prepare-delegate`** *(Online Machine)*  
  Rotates the hot wallet's `Ed25519` key and creates a JSON request containing the session parameters.

  ```bash
  ./target/release/psq-wallet --file hot_wallet.json prepare-delegate \
    --uses 50 \
    --blocks 144 \
    --allow 0x1111111111111111111111111111111111111111,0x2222222222222222222222222222222222222222 \
    --fee 1000 \
    --out unsigned_del.json
  ```

  *Optional flags:* `--nonce <N>` (automatically fetched via RPC if omitted), `--allow` (comma-separated list of 20-byte addresses; if omitted, any destination is permitted).

* **`sign-delegate`** *(Offline Machine / Cold Vault)*  
  Signs the request (`0x01`) with the `SLH-DSA` master key. Saves the hexadecimal payload to a file or broadcasts directly if executed on an online machine (`--broadcast`).

  ```bash
  ./target/release/psq-wallet --file cold_wallet.json sign-delegate \
    --request unsigned_del.json \
    --out signed_del.txt
  ```

* **`broadcast`** *(Online Machine)*  
  Submits any pre-signed raw transaction to the node (`psq_sendRawTransaction`), reading from a `.txt` file or directly via a hex string.

  ```bash
  # Broadcasting from a file:
  ./target/release/psq-wallet broadcast --tx-file signed_del.txt

  # Or via direct hex string:
  ./target/release/psq-wallet broadcast --raw-tx <TRANSACTION_HEX>
  ```

---

#### 3. Transfers and Emergency Revocation

* **`send`**  
  Signs (`0x02`) and broadcasts a transfer using the delegated `Ed25519` key. The `--amount` value in PSQ is automatically converted to **kitoshis** ($1\text{ PSQ} = 100,000,000\text{ kitoshis}$).

  ```bash
  ./target/release/psq-wallet --file hot_wallet.json send \
    --to 0x<20_BYTE_RECIPIENT_ADDRESS> \
    --amount 12.5 \
    --fee 1000
  ```

  *Note:* Add `--offline --nonce <N>` to print the `Raw TX Hex` to the terminal without broadcasting it.

* **`revoke`**  
  Emergency command executed with the **Cold Vault** (`0x03`). Invalidates the current `Ed25519` key, generates a fresh `Ed25519` keypair, and signs the revocation with the `SLH-DSA` master key.

  ```bash
  # Offline mode (generates file for subsequent broadcast on an online machine):
  ./target/release/psq-wallet --file cold_wallet.json revoke --nonce <CONFIRMED_NONCE> --offline --out revoke_tx.txt

  # Online mode (signs and broadcasts directly to the node):
  ./target/release/psq-wallet --file cold_wallet.json revoke
  ```

---

## 7. Conclusion

We have proposed and implemented an electronic cash system resistant to quantum computing without sacrificing network efficiency or usability. By combining hash-based `SLH-DSA` master keys with policy-bounded `Ed25519` operational keys—protected by deterministic mempool purging and memory-hard proof-of-work (`Argon2d`)—PostQoin ensures that ownership of funds remains secure against both classical and quantum adversaries.
