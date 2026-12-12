# PostQoin: Um Sistema de Dinheiro Eletrônico Ponto-a-Ponto Pós-Quântico

> 🌐 **Idioma:** [🇺🇸 English](./README.md) | **Português (Brasil)**

**Autor:** Kitoshi Nakamura  
**Data:** Dezembro de 2026  

---

## Resumo

Uma versão puramente ponto-a-ponto de dinheiro eletrônico permitiria que pagamentos online fossem enviados diretamente de uma parte para outra sem passar por uma instituição financeira e sem vulnerabilidade à quebra criptográfica por computadores quânticos. Assinaturas digitais clássicas baseadas em curvas elípticas fornecem parte da solução, mas tornam-se obsoletas diante do algoritmo de Shor. Propomos uma solução para o problema da transição pós-quântica utilizando uma arquitetura híbrida de chaves com delegação temporária restrita (*Bounded Operational Keys*), prova de trabalho vinculada à memória (`Argon2d`) e uma camada de consenso resistente a ataques de *front-running* durante revogações de emergência. A rede marca o tempo das transações encadeando-as em uma cadeia contínua de prova de trabalho baseada em hash, formando um registro que não pode ser alterado sem refazer todo o esforço computacional e de memória.

---

## 1. Introdução

O comércio na Internet depende quase exclusivamente de criptografia de chave pública clássica (ECDSA e Ed25519) para autenticar a posse de fundos. Embora tais esquemas sejam compactos e rápidos, a evolução da computação quântica ameaça diretamente o problema do logaritmo discreto, permitindo que um adversário com acesso a um computador quanticamente relevante derive chaves privadas a partir de chaves públicas expostas na blockchain.

Por outro lado, esquemas puramente pós-quânticos baseados em hash, como o SLH-DSA (SPHINCS+), oferecem segurança matemática comprovada contra ataques quânticos, mas produzem assinaturas significativamente maiores (dezenas de kilobytes), o que inviabilizaria a escalabilidade se exigidas em cada microtransação cotidiana.

O que é necessário é um sistema de pagamento eletrônico que combine a soberania criptográfica pós-quântica na raiz da identidade com a eficiência operacional de chaves efêmeras delimitadas por políticas de uso, garantindo que nenhuma chave clássica permaneça exposta ou ativa além dos limites definidos pelo proprietário.

---

## 2. Arquitetura Híbrida e Chaves Operacionais Delimitadas

Cada conta na rede **PostQoin (PSQ)**, cuja unidade indivisível mínima é o **kitoshi** ($1\text{ PSQ} = 10^8\text{ kitoshis}$), possui um endereço de 20 bytes derivado dos primeiros 160 bits do hash SHA-256 de sua **Chave Mestra Pós-Quântica (`SLH-DSA-SHA2-128s`)**.

Para equilibrar segurança máxima e alto desempenho transacional, o ciclo de vida das operações divide-se em três primitivas binárias compactas:

* **Delegação (`TX_DELEGATE_KEY` / `0x01`):** O proprietário utiliza sua chave mestra SLH-DSA (armazenada preferencialmente em um **Cofre Frio / Air-Gapped**) para autorizar uma chave operacional `Ed25519` temporária. A autorização impõe restrições nativas no protocolo: número máximo de transações (`max_uses`), altura de expiração (`expires_at_height`) e uma *whitelist* opcional de endereços de destino (`allowed_recipients`).
* **Transferência (`TX_TRANSFER` / `0x02`):** Pagamentos cotidianos são assinados pela **Carteira Quente** utilizando a chave operacional `Ed25519` ativa, mantendo o tamanho das transações compacto e a verificação instantânea. A cada transferência confirmada, o contador de usos restantes da sessão é decrementado.
* **Revogação e Rotação de Emergência (`TX_REVOKE_KEY` / `0x03`):** Caso ocorra suspeita de comprometimento da carteira quente ou necessidade de encerramento antecipado da sessão, o proprietário emite uma transação de revogação assinada pela chave mestra SLH-DSA, invalidando imediatamente a chave `Ed25519` comprometida e rotacionando o par operacional.

---

## 3. Proteção Contra Front-Running na Mempool e no Consenso

Caso uma chave operacional `Ed25519` seja comprometida antes de expirar, um invasor pode tentar transmitir uma transação fraudulenta oferecendo uma taxa de mineração elevada para furar a fila (*front-running*). A PostQoin neutraliza esse vetor em três camadas simultâneas:

* **Expurgo Determinístico na Mempool:** Ao receber uma transação `RevokeKey` válida no nonce $N$, os nós da rede descartam imediatamente qualquer transação `Transfer` pendente do mesmo remetente com nonce $\ge N$, independentemente da taxa oferecida.
* **Quarentena de Conta:** Enquanto houver uma `RevokeKey` aguardando confirmação na mempool, novas transações `Transfer` originadas daquela conta são rejeitadas na camada RPC e P2P.
* **Invariante de Consenso:** Um bloco candidato é considerado inválido pela rede se contiver simultaneamente uma `Transfer` e uma `RevokeKey` do mesmo endereço remetente. Mineradores honestos ordenam revogações no topo absoluto do bloco.

---

## 4. Prova de Trabalho Vinculada à Memória e Dificuldade LWMA

Para impedir a centralização prematura da mineração em hardware especializado (ASICs) e manter a distribuição justa dos blocos, a PostQoin utiliza **Argon2d** como função de prova de trabalho (*Memory-Hard Proof-of-Work*), exigindo alocação dedicada de memória RAM por tentativa de hash.

* **Ajuste Dinâmico de Dificuldade:** O alvo (*target*) é recalculado a cada bloco por meio de uma Média Móvel Ponderada Linear (**LWMA**), reagindo rapidamente a variações abruptas de poder computacional na rede.
* **Resolução de Forks:** Em caso de bifurcações na cadeia, os nós adotam a cadeia válida com o maior trabalho acumulado (*heaviest chain*), calculado a partir da soma do esforço matemático inverso aos alvos de cada bloco, devolvendo transações de blocos órfãos à mempool.
* **Bloco Genesis:** O Bloco 0 registra em sua `coinbase_data` a manchete histórica de transição criptográfica:
  > *"The Times 10/Dec/2026 Quantum advances challenge classical encryption standards"*

---

## 5. Estrutura do Projeto e Execução

### Módulos Implementados (`src/`)

| Arquivo | Responsabilidade |
| :--- | :--- |
| `crypto.rs` | Primitivas SHA-256 duplo, derivação de endereços (20 bytes) e verificação `SLH-DSA` / `Ed25519`. |
| `tx.rs` | Serialização binária compacta (*little-endian*) e cálculo de hashes das transações (`0x01`, `0x02`, `0x03`). |
| `block.rs` | Cabeçalho de bloco, PoW `Argon2d`, árvore de Merkle com coinbase e Bloco Genesis. |
| `state.rs` | Máquina de estados determinística, validação de nonces, saldos, limites de delegação e regra anti-front-running. |
| `difficulty.rs` | Cálculo de alvo inicial, trabalho acumulado e algoritmo LWMA. |
| `miner.rs` | Minerador multi-thread paralelo via `rayon`. |
| `network.rs` | Protocolo P2P TCP assíncrono, propagação de blocos/transações e reorganização de cadeia (*reorg*). |
| `rpc.rs` | Servidor JSON-RPC multi-thread protegido contra Slowloris (limite de 64 KB) e Block Explorer web embutido. |
| `bin/wallet.rs` | Carteira CLI (`psq-wallet`) com separação Cofre Frio / Carteira Quente, fluxo *air-gapped* e cliente JSON-RPC. |

### Compilação e Execução do Nó

Certifique-se de ter o **Rust / Cargo** instalado (edição 2021 ou superior):

```bash
# Clonar o repositório e compilar os binários em modo release
git clone https://github.com/seu-usuario/postqoin.git
cd postqoin
cargo build --release

# Iniciar o nó completo (P2P + Minerador + Servidor JSON-RPC na porta 8545)
./target/release/postqoin
```

---

## 6. Carteira CLI (`psq-wallet`)

A **`psq-wallet`** é a interface de linha de comando para operar contas na rede PostQoin. Ela separa o armazenamento entre **Cofre Frio** (contendo a chave privada `SLH-DSA-SHA2-128s`) e **Carteira Quente** (contendo apenas a chave operacional `Ed25519`), comunicando-se com o nó via JSON-RPC.

### Flags Globais

Aplicáveis a qualquer subcomando da CLI:

| Flag | Curta | Padrão | Descrição |
| :--- | :--- | :--- | :--- |
| `--file <CAMINHO>` | `-f` | `wallet.json` | Caminho para o arquivo da carteira (Fria ou Quente). |
| `--rpc <URL>` | — | `http://127.0.0.1:8545` | Endereço do servidor JSON-RPC do nó PostQoin. |

### Visão Geral dos Comandos

| Comando | Ambiente | Descrição |
| :--- | :--- | :--- |
| `new` | Offline | Gera o Cofre Frio (`SLH-DSA` + `Ed25519`) e exporta a Carteira Quente. |
| `info` | Offline | Exibe o endereço PSQ, o tipo da carteira e as chaves públicas locais. |
| `balance` | Online | Consulta saldo (PSQ e kitoshis), nonces e status da delegação no nó. |
| `prepare-delegate` | Online | Gera nova chave `Ed25519` e cria um pedido de delegação não assinado. |
| `sign-delegate` | Offline | Assina o pedido de delegação usando a chave mestra `SLH-DSA`. |
| `broadcast` | Online | Transmite uma transação assinada (`Raw TX Hex`) para a rede. |
| `send` | Online/Offline | Assina e envia transferências (`TX_TRANSFER`) usando a chave `Ed25519`. |
| `revoke` | Offline/Online | Emite revogação de emergência (`TX_REVOKE_KEY`) rotacionando a chave `Ed25519`. |

---

### Detalhamento e Exemplos de Uso

#### 1. Criação e Consulta

* **`new`**  
  Cria o par de chaves pós-quânticas e salva dois arquivos: o **Cofre Frio** (que deve ficar offline) e a **Carteira Quente** (sem a chave privada `SLH-DSA`).

  ```bash
  ./target/release/psq-wallet --file cold_wallet.json new --hot-out hot_wallet.json
  ```

* **`info`**  
  Inspeciona o arquivo JSON local para verificar se é um Cofre Frio ou Carteira Quente e exibe as chaves públicas.

  ```bash
  ./target/release/psq-wallet --file hot_wallet.json info
  ```

* **`balance`**  
  Consulta diretamente o nó via RPC (`psq_getBalance`) para exibir saldo, altura atual, `next_nonce`, usos restantes e bloco de expiração da chave delegada.

  ```bash
  ./target/release/psq-wallet --file hot_wallet.json balance
  ```

---

#### 2. Fluxo de Delegação Híbrida (Air-Gapped)

Para operar sem nunca expor a chave mestra à internet, autorize uma chave operacional temporária em três etapas:

* **`prepare-delegate`** *(Máquina Online)*  
  Rotaciona a chave `Ed25519` da carteira quente e gera o arquivo JSON com os parâmetros da sessão.

  ```bash
  ./target/release/psq-wallet --file hot_wallet.json prepare-delegate \
    --uses 50 \
    --blocks 144 \
    --allow 0x1111111111111111111111111111111111111111,0x2222222222222222222222222222222222222222 \
    --fee 1000 \
    --out unsigned_del.json
  ```

  *Flags opcionais:* `--nonce <N>` (obtido automaticamente via RPC se omitido), `--allow` (lista de endereços de 20 bytes separados por vírgula; se omitido, permite qualquer destino).

* **`sign-delegate`** *(Máquina Offline / Cofre Frio)*  
  Assina o pedido (`0x01`) com a chave mestra `SLH-DSA`. Salva o payload hexadecimal em arquivo ou transmite diretamente se executado em ambiente conectado (`--broadcast`).

  ```bash
  ./target/release/psq-wallet --file cold_wallet.json sign-delegate \
    --request unsigned_del.json \
    --out signed_del.txt
  ```

* **`broadcast`** *(Máquina Online)*  
  Envia qualquer transação bruta já assinada para o nó (`psq_sendRawTransaction`), lendo de um arquivo `.txt` ou diretamente via string hexadecimal.

  ```bash
  # Enviando a partir de arquivo:
  ./target/release/psq-wallet broadcast --tx-file signed_del.txt

  # Ou via string hexadecimal direta:
  ./target/release/psq-wallet broadcast --raw-tx <HEX_DA_TRANSACAO>
  ```

---

#### 3. Transferências e Revogação de Emergência

* **`send`**  
  Assina (`0x02`) e transmite uma transferência usando a chave `Ed25519` delegada. O valor em `--amount` é convertido automaticamente para **kitoshis** ($1\text{ PSQ} = 100.000.000\text{ kitoshis}$).

  ```bash
  ./target/release/psq-wallet --file hot_wallet.json send \
    --to 0x<ENDERECO_DESTINO_20_BYTES> \
    --amount 12.5 \
    --fee 1000
  ```

  *Nota:* Adicione `--offline --nonce <N>` para apenas imprimir o `Raw TX Hex` no terminal sem transmiti-lo.

* **`revoke`**  
  Comando de emergência executado com o **Cofre Frio** (`0x03`). Invalida a chave `Ed25519` atual, gera um novo par `Ed25519` e assina a revogação com a chave mestra `SLH-DSA`.

  ```bash
  # Modo offline (gera arquivo para broadcast posterior na máquina online):
  ./target/release/psq-wallet --file cold_wallet.json revoke --nonce <CONFIRMED_NONCE> --offline --out revoke_tx.txt

  # Modo online (assina e envia diretamente ao nó):
  ./target/release/psq-wallet --file cold_wallet.json revoke
  ```

---

## 7. Conclusão

Propusemos e implementamos um sistema de dinheiro eletrônico resistente à computação quântica sem sacrificar a eficiência e a usabilidade da rede. Ao combinar chaves mestras `SLH-DSA` baseadas em hash com chaves operacionais `Ed25519` delimitadas por políticas de uso e expiração, protegidas por expurgo determinístico na mempool e prova de trabalho vinculada à memória (`Argon2d`), a PostQoin garante que a propriedade dos fundos permaneça inviolável tanto contra atacantes clássicos quanto quânticos.
