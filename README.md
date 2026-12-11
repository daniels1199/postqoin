# PostQoin: Um Sistema de Dinheiro Eletrônico Ponto-a-Ponto Pós-Quântico

**Autor:** Kitoshi Nakamura  
**Data:** Dezembro de 2026  

---

## Resumo

Uma versão puramente ponto-a-ponto de dinheiro eletrônico permitiria que pagamentos online fossem enviados diretamente de uma parte para outra sem passar por uma instituição financeira e sem vulnerabilidade à quebra criptográfica por computadores quânticos. Assinaturas digitais clássicas baseadas em curvas elípticas fornecem parte da solução, mas tornam-se obsoletas diante do algoritmo de Shor. Propomos uma solução para o problema da transição pós-quântica utilizando uma arquitetura híbrida de chaves com rotação automática de uso único (*One-Time Operational Keys*), prova de trabalho vinculada à memória (**Argon2d**) e uma camada de consenso resistente a ataques de *front-running* durante revogações de emergência. A rede marca o tempo das transações encadeando-as em uma cadeia contínua de prova de trabalho baseada em hash, formando um registro que não pode ser alterado sem refazer todo o esforço computacional e de memória.

---

## 1. Introdução

O comércio na Internet depende quase exclusivamente de criptografia de chave pública clássica (ECDSA e Ed25519) para autenticar a posse de fundos. Embora tais esquemas sejam compactos e rápidos, a evolução da computação quântica ameaça diretamente o problema do logaritmo discreto, permitindo que um adversário com acesso a um computador quânticamente relevante derive chaves privadas a partir de chaves públicas expostas na blockchain.

Por outro lado, esquemas puramente pós-quânticos baseados em hash, como o **SLH-DSA (SPHINCS+)**, oferecem segurança matemática comprovada contra ataques quânticos, mas produzem assinaturas significativamente maiores (dezenas de kilobytes), o que inviabilizaria a escalabilidade se exigidas em cada microtransação cotidiana.

O que é necessário é um sistema de pagamento eletrônico que combine a **soberania criptográfica pós-quântica** na raiz da identidade com a **eficiência operacional** de chaves efêmeras descartáveis, garantindo que nenhuma chave clássica permaneça exposta tempo suficiente para ser quebrada ou explorada.

---

## 2. Arquitetura Híbrida e Chaves Operacionais de Uso Único

Cada conta na rede PostQoin (PSQ), cuja unidade indivisível mínima é o **kitoshi** ($1\text{ PSQ} = 10^8\text{ kitoshis}$), é derivada de uma **Chave Mestra Pós-Quântica (SLH-DSA-SHA2-128s)**.

Para equilibrar segurança e desempenho, o ciclo de vida das transações divide-se em três primitivas criptográficas:

1. **Delegação (`DelegateKey`):** O proprietário utiliza sua chave mestra **SLH-DSA** (armazenada preferencialmente em ambiente frio/*offline*) para autorizar uma chave operacional **Ed25519** temporária.
2. **Transferência (`Transfer`):** Pagamentos cotidianos são assinados com a chave operacional **Ed25519** ativa, mantendo o tamanho das transações enxuto e a verificação instantânea.
3. **Rotação Automática e Revogação de Emergência (`RevokeKey`):** Ao concluir uma transferência legítima, a carteira dispara automaticamente uma transação `RevokeKey` assinada pela chave mestra **SLH-DSA**, invalidando a chave Ed25519 recém-utilizada (`active_ed_pk = None`). A conta retorna ao estado de cofre frio até que uma nova delegação seja autorizada.

Dessa forma, cada chave pública Ed25519 é revelada na blockchain apenas uma única vez, eliminando a janela de exposição para ataques quânticos futuros ou comprometimento de memória.

---

## 3. Proteção Contra Front-Running na Mempool e no Consenso

Caso uma chave operacional Ed25519 seja comprometida antes de sua revogação, um invasor pode tentar transmitir uma transação fraudulenta oferecendo uma taxa de mineração elevada para furar a fila (*front-running*). A PostQoin neutraliza esse vetor em três camadas simultâneas:

* **Expurgo Determinístico na Mempool:** Ao receber uma transação `RevokeKey` válida no nonce $N$, os nós da rede descartam imediatamente qualquer transação `Transfer` pendente do mesmo remetente com nonce $\ge N$, independentemente da taxa oferecida.
* **Quarentena de Conta:** Enquanto houver uma `RevokeKey` aguardando confirmação na mempool, novas transações `Transfer` originadas daquela conta são rejeitadas na camada RPC e P2P.
* **Invariante de Consenso:** Um bloco candidato é considerado inválido pela rede se contiver simultaneamente uma `Transfer` e uma `RevokeKey` do mesmo endereço remetente. Mineradores honestos ordenam revogações no topo absoluto do bloco.

---

## 4. Prova de Trabalho Vinculada à Memória e Dificuldade LWMA

Para impedir a centralização prematura da mineração em hardware especializado (ASICs) e manter a distribuição justa dos blocos, a PostQoin utiliza **Argon2d** como função de prova de trabalho (*Memory-Hard Proof-of-Work*), exigindo alocação dedicada de memória RAM por tentativa de hash.

* **Ajuste Dinâmico de Dificuldade:** O alvo (*target*) é recalculado a cada bloco por meio de uma Média Móvel Ponderada Linear (**LWMA**), reagindo rapidamente a variações abruptas de poder computacional na rede.
* **Resolução de Forks:** Em caso de bifurcações na cadeia, os nós adotam a cadeia válida com o **maior trabalho acumulado** (*heaviest chain*), calculado a partir da soma do esforço matemático inverso aos alvos de cada bloco, devolvendo transações de blocos órfãos à mempool.
* **Bloco Genesis:** O Bloco 0 registra em sua `coinbase_data` a manchete histórica de transição criptográfica:  
  > *"The Times 10/Dec/2026 Quantum advances challenge classical encryption standards"*

---

## 5. Estrutura do Projeto e Execução

### Módulos Principais (`src/`)

| Arquivo | Responsabilidade |
| :--- | :--- |
| `crypto.rs` | Primitivas SHA-256 duplo, derivação de endereços e verificação SLH-DSA / Ed25519. |
| `tx.rs` | Serialização binária compacta e cálculo de hashes das transações (`DelegateKey`, `Transfer`, `RevokeKey`). |
| `block.rs` | Cabeçalho de bloco, PoW Argon2d, árvore de Merkle com *coinbase* e Bloco Genesis. |
| `state.rs` | Máquina de estados determinística, validação de nonces, saldos e regra anti-front-running. |
| `difficulty.rs` | Cálculo de alvo inicial, trabalho acumulado e algoritmo LWMA. |
| `miner.rs` | Minerador multi-thread paralelo via `rayon`. |
| `network.rs` | Protocolo P2P TCP assíncrono, propagação de blocos/transações e reorganização de cadeia (*reorg*). |
| `rpc.rs` | Servidor JSON-RPC multi-thread protegido contra Slowloris (limite de 64 KB) e Block Explorer web embutido. |
| `bin/wallet.rs` | Carteira CLI com geração de chaves híbridas, consulta de saldo, delegação, revogação e auto-rotação. |

### Compilação e Uso Rápido

```bash
# 1. Compilar o nó e a carteira em modo release
cargo build --release

# 2. Criar uma nova carteira híbrida (SLH-DSA + Ed25519)
./target/release/wallet --file miner.json new

# 3. Iniciar o nó completo, minerador e Block Explorer (http://127.0.0.1:8545)
./target/release/postqoin-node --mine --miner <SEU_ENDERECO_HEX>

# 4. Consultar saldo e estado da delegação
./target/release/wallet --file miner.json balance

# 5. Delegar chave operacional e realizar transferência com auto-revogação
./target/release/wallet --file miner.json delegate
./target/release/wallet --file miner.json send --to <DESTINO_HEX> --amount 25.5
```

---

## 6. Conclusão

Propusemos um sistema para transações eletrônicas resistente à computação quântica sem sacrificar a eficiência da rede. Ao combinar chaves mestras SLH-DSA baseadas em hash com chaves operacionais Ed25519 de uso único, protegidas por expurgo determinístico na mempool e prova de trabalho vinculada à memória, a PostQoin garante que a propriedade dos fundos permaneça inviolável tanto contra atacantes clássicos quanto quânticos.
