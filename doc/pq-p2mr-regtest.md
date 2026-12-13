# DogePQ P2MR regtest prototype — tests and measurements

**Branch:** `pq-regtest-p2mr` (base: `1.14-maint` = tag `v1.14.9`, commit `e0a1c157`)
**Status:** regtest-only research prototype. Not reviewed. Mainnet and testnet behaviour is unchanged:
`SegwitHeight` and `P2MRHeight` stay at `INT_MAX` there, and the new options are refused outside regtest.

This branch implements stages 1 and 2 of the DogePQ DIP
([skardas/dip-pq](https://github.com/skardas/dip-pq), `DIP-PQ-Migration-and-Spending.md`):
native witness (v0) and pay-to-Merkle-root (P2MR, witness v2) spending. Stage 3 (direct P2PKH
migration with a STARK proof) is **not** implemented, because no proving backend has been selected.

## 1. What changed

| Area | File(s) | Change |
|---|---|---|
| Activation | `consensus/params.h`, `chainparams.*`, `init.cpp` | `SegwitHeight`, `P2MRHeight` per consensus copy; `-segwitheight`, `-p2mrheight` (regtest only, `p2mr ≥ segwit`). |
| Stage 1 | `validation.cpp` | `IsWitnessEnabled()` is height-based. The witness **commitment check now uses the same predicate** as script flags (it used `VersionBitsState` directly). Commitment generation also uses it. |
| Stage 2 | `validation.cpp` | `SCRIPT_VERIFY_P2MR` in block and mempool flags. Per-input boundary: a coin created **below** `P2MRHeight` keeps old witness-v2 semantics (DIP 5.3). |
| Mining | `rpc/mining.cpp` | `fMineWitnessTx = true`; still gated by `IsWitnessEnabled()`, so it has no effect on mainnet. |
| Interpreter | `script/interpreter.*`, `script_error.*` | P2MR witness parsing, leaf/branch/key commitments, `DogePQ/Spend/v1` digest with a cached base midstate (O(1) per input), five specific errors. No fallback to unknown-version success. |
| Verifiers | `script/pqverify.*`, `script/sigcache.*` | P: ECDSA secp521r1 + SHA-512 with canonical checks (x < p, on curve, 1 ≤ r < n, 1 ≤ s ≤ n/2). F: Falcon-padded-1024. H: SPHINCS+-SHA2-128s-simple (liboqs 0.12.0). Kept out of `libdogecoinconsensus`. |
| Policy | `script/standard.*`, `policy/policy.cpp` | `witness_v2_p2mr` output type, standard only once witness is enabled. |
| Tests | `src/test/p2mr_tests.cpp`, `qa/rpc-tests/p2mr-pq.py`, `qa/rpc-tests/test_framework/p2mr.py` | Unit tests (consensus path, DIP Appendix B vectors, timings) and an end-to-end regtest run with real wallet transactions and an independent Python implementation of the spec. |
| Reproduction | `contrib/pq-docker/` | Docker images and `run.sh`. |

### Suite identifiers (private test fixtures only)

| Byte | Suite | Status in this prototype |
|---|---|---|
| `0x51` | P · ECDSA P-521 / SHA-512 | Implemented (OpenSSL 1.1.1f) |
| `0x53` | F · Falcon-padded-1024 | Implemented (liboqs 0.12.0) |
| `0x54` | S · SHRINCS | **Rejected.** The specification is an open Bitcoin BIP draft, with no pinned revision and no reviewed verifier. |
| `0x55` | H · SPHINCS+-SHA2-128s-simple | Implemented. This is a **stand-in** hash-based suite so that AND(P, hash-based) policies can be tested end to end. It is not SHRINCS. |

## 2. How to reproduce

```sh
git clone -b 1.14-maint https://github.com/dogecoin/dogecoin.git ../dogecoin-base   # unmodified v1.14.9
contrib/pq-docker/run.sh ../dogecoin-base
```

Environment of the recorded run: Docker 29.9.3 on Apple Silicon (`aarch64` Linux VM, 8 vCPU),
Ubuntu 20.04, GCC 9, OpenSSL 1.1.1f, liboqs 0.12.0, Python 3.8.

## 3. Results

* Existing unit tests: **256/256 pass** on the unmodified tree and on this branch. This branch also adds 3 P2MR test cases, which pass.
* End-to-end regtest test: **39/39 pass** (`qa/rpc-tests/p2mr-pq.py`).

Heights used: native witness from **150**, P2MR from **200**. Four nodes run:
node0 (upgraded miner, `-promiscuousmempoolflags=2049`), node1 (upgraded, default policy),
node2 (**unmodified v1.14.9**, `-bip9params=segwit:0:0`, which behaves like mainnet and does not
advertise `NODE_WITNESS`) and node3 (**unmodified v1.14.9**, regtest defaults, which advertises `NODE_WITNESS`).

### 3.1 Test cases (real transactions, broadcast and mined)

All funding transactions are created by the node wallet (`signrawtransaction`) from mined coinbase
outputs. Every spend is signed by the independent Python implementation (`test_framework/p2mr.py`)
and checked by the C++ node. Negative cases are submitted to node1 and the node's own error text is shown.

| # | Case | Result | Node message / detail |
|---|---|---|---|
| 1 | A1 witness tx before stage 1 rejected | PASS | 64: no-witness-yet |
| 2 | B1 native P2WPKH fund+spend after stage 1 | PASS |  |
| 3 | B3 pre-stage-2 v2 spend is non-standard on default policy | PASS | 64: non-mandatory-script-verify-flag (Witness version reserved for soft-fork upgrades) |
| 4 | C0 identical v2 program created at H-1 and H | PASS | heights 199 and 200 |
| 5 | C1 coin created at H: empty witness rejected by P2MR rule | PASS | 64: non-mandatory-script-verify-flag (P2MR witness malformed (arity, leaf body or control block)) |
| 6 | C2 coin created at H-1 keeps legacy unknown-version semantics (mined) | PASS |  |
| 7 | C3 spend single-leaf P | PASS |  |
| 8 | C3 spend single-leaf F | PASS |  |
| 9 | C3 spend single-leaf H | PASS |  |
| 10 | C3 spend single-leaf PF | PASS |  |
| 11 | C3 spend single-leaf PH | PASS |  |
| 12 | C3 spend single-leaf FH | PASS |  |
| 13 | C3 spend single-leaf PFH | PASS |  |
| 14 | C4 OR(P,H) tree spend via P path | PASS |  |
| 15 | C4 OR(P,H) tree spend via H path | PASS |  |
| 16 | C5 5-leaf tree, PH leaf at depth 2 | PASS |  |
| 17 | C6 fund and spend in the same block | PASS |  |
| 18 | C7a witnesses swapped between inputs | PASS | 64: non-mandatory-script-verify-flag (P2MR signature verification failed) |
| 19 | C7b two P2MR inputs, index-bound signatures | PASS |  |
| 20 | N1 missing one signature (PFH, 2 of 3) | PASS | 64: non-mandatory-script-verify-flag (P2MR witness malformed (arity, leaf body or control block)) |
| 21 | N2 extra witness item | PASS | 64: non-mandatory-script-verify-flag (P2MR witness malformed (arity, leaf body or control block)) |
| 22 | N3 substituted P key | PASS | 64: non-mandatory-script-verify-flag (P2MR key does not match leaf key commitment) |
| 23 | N4 signed wrong input amount | PASS | 64: non-mandatory-script-verify-flag (P2MR signature verification failed) |
| 24 | N5 signed wrong input index | PASS | 64: non-mandatory-script-verify-flag (P2MR signature verification failed) |
| 25 | N6 signed for another chain (genesis) | PASS | 64: non-mandatory-script-verify-flag (P2MR signature verification failed) |
| 26 | N7 control block not a multiple of 32 bytes | PASS | 64: non-mandatory-script-verify-flag (P2MR witness malformed (arity, leaf body or control block)) |
| 27 | N8 wrong control byte (0xc0) | PASS | 64: non-mandatory-script-verify-flag (P2MR witness malformed (arity, leaf body or control block)) |
| 28 | N9 high-s P-521 signature | PASS | 64: non-mandatory-script-verify-flag (P2MR signature verification failed) |
| 29 | N10 SPHINCS+ signature bit flip | PASS | 64: non-mandatory-script-verify-flag (P2MR signature verification failed) |
| 30 | N11 P-521 signature r bit flip | PASS | 64: non-mandatory-script-verify-flag (P2MR signature verification failed) |
| 31 | N12 extra wrong sibling (root mismatch) | PASS | 64: non-mandatory-script-verify-flag (P2MR Merkle path does not reconstruct the output root) |
| 32 | N13 SHRINCS (0x54) leaf rejected: no pinned verifier | PASS | 64: non-mandatory-script-verify-flag (P2MR suite unknown/disabled or key/signature length wrong) |
| 33 | N14 reordered suites in leaf body | PASS | 64: non-mandatory-script-verify-flag (P2MR witness malformed (arity, leaf body or control block)) |
| 34 | N15 rejected spends absent from mempools | PASS |  |
| 35 | R1 invalidate block H: tip below activation | PASS |  |
| 36 | R2 reconsider: original tip restored | PASS |  |
| 37 | R3 reindex replays every P2MR block to the same tip | PASS |  |
| 38 | L1 unmodified v1.14.9 without NODE_WITNESS (mainnet-like) follows the chain | PASS | height 227 |
| 39 | L2 unmodified v1.14.9 WITH NODE_WITNESS (regtest default) rejects first witness block | PASS | stuck at height 149 (debug.log: unexpected-witness) |

Rejections are reported as `non-mandatory-script-verify-flag`. In v1.14.9 `SCRIPT_VERIFY_WITNESS` is not part of
`MANDATORY_SCRIPT_VERIFY_FLAGS`, so a peer relaying an invalid P2MR spend is not banned. This matches the segwit
deployment behaviour inherited from Bitcoin Core 0.14. Block validation applies the full flags: see
`p2mr_consensus_path`, which calls the same `VerifyScript` as `CScriptCheck` uses from `ConnectBlock`.

### 3.2 Transaction sizes (measured on the regtest transactions above)

Each transaction has one P2PKH output. Weight = 3 × stripped + total, as in BIP 141, with Dogecoin's
`MAX_BLOCK_WEIGHT = 4,000,000` and `MAX_BLOCK_BASE_SIZE = 1,000,000`. "Txs per block" is the weight
bound alone, and CPU is single-threaded signature verification at the median timings of 3.3.

| Spend (1 output) | Inputs | Total bytes | Stripped | Witness | Weight | vsize | Txs per 4 MWU block | Verify CPU per tx (µs, median) | Verify CPU per full block |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| P2WPKH (witness v0, secp256k1) | 1 | 194 | 85 | 109 | 449 | 113 | 8908 | 29 | 0.26 s |
| P2MR P (single leaf) | 1 | 326 | 85 | 241 | 581 | 146 | 6884 | 1261 | 8.68 s |
| P2MR F (single leaf) | 1 | 3204 | 85 | 3119 | 3459 | 865 | 1156 | 60 | 0.07 s |
| P2MR H (single leaf) | 1 | 8017 | 85 | 7932 | 8272 | 2068 | 483 | 253 | 0.12 s |
| P2MR PF (single leaf) | 1 | 3438 | 85 | 3353 | 3693 | 924 | 1083 | 1321 | 1.43 s |
| P2MR PH (single leaf) | 1 | 8251 | 85 | 8166 | 8506 | 2127 | 470 | 1514 | 0.71 s |
| P2MR FH (single leaf) | 1 | 11129 | 85 | 11044 | 11384 | 2846 | 351 | 313 | 0.11 s |
| P2MR PFH (single leaf) | 1 | 11363 | 85 | 11278 | 11618 | 2905 | 344 | 1574 | 0.54 s |
| P2MR OR(P,H) via P path | 1 | 358 | 85 | 273 | 613 | 154 | 6525 | 1261 | 8.23 s |
| P2MR OR(P,H) via H path | 1 | 8049 | 85 | 7964 | 8304 | 2076 | 481 | 253 | 0.12 s |
| P2MR PH leaf in 5-leaf tree (path 2) | 1 | 8315 | 85 | 8230 | 8570 | 2143 | 466 | 1514 | 0.71 s |
| P2MR P x2 inputs | 2 | 606 | 126 | 480 | 984 | 246 | 4065 | 2522 | 10.25 s |

### 3.3 Signature verification cost (`p2mr_falcon_padding_and_timing`, 101 runs, 3 repetitions)

| Suite | Public key (B) | Signature (B) | Verify median (µs) | Verify p99 (µs) | Relative to secp256k1 |
|---|---:|---:|---:|---:|---:|
| secp256k1 ECDSA (legacy, libsecp256k1) | 33 | 70–72 (DER) | 28.8 | 46.5 | 1.0× |
| P · ECDSA P-521 + SHA-512 (OpenSSL) | 67 | 132 | 1261.1 | 1552.9 | 43.8× |
| F · Falcon-padded-1024 (liboqs) | 1793 | 1280 | 59.9 | 71.5 | 2.1× |
| H · SPHINCS+-SHA2-128s-simple (liboqs) | 32 | 7856 | 253.1 | 329.8 | 8.8× |

**Implication.** P-521 through OpenSSL is the most expensive component, not the PQ schemes.
A block filled with P-only (or OR-tree P-path) spends needs about **8–10 s** of single-threaded
verification per one-minute block, against about 0.26 s for P2WPKH. Consensus needs a per-suite
validation-weight budget, similar to the BIP 342 sigops budget, before any mainnet consideration.
Note that OpenSSL 1.1.1 on aarch64 uses a generic P-521 implementation. A constant-time optimised implementation
would be faster, but it has to be specified and measured.

### 3.4 Compatibility with unmodified v1.14.9 nodes

| Node | Behaviour observed | Height at end |
|---|---|---|
| node2: v1.14.9 without `NODE_WITNESS` (mainnet configuration) | Followed every block: witness v0, P2MR spends, the invalidate/reconsider across H, everything. It receives stripped blocks. | 227 / 227 |
| node3: v1.14.9 with `NODE_WITNESS` (regtest default) | Requested witness-serialised blocks and rejected the first block with a coinbase witness: `ContextualCheckBlock: unexpected-witness`. Permanently split. | 149 / 227 |

So the soft-fork property holds **only** for legacy nodes that do not advertise `NODE_WITNESS`. On v1.14.9 mainnet
and testnet `vDeployments[DEPLOYMENT_SEGWIT].nTimeout == 0`, so they do not advertise it (`init.cpp` L1626–L1636).
Any node or fork that sets a non-zero segwit timeout would split.

## 4. Not implemented / open

* Stage 3 migration (STARK verifier, `MIGRATE_V1`, destination PoP). Also, `MAX_STANDARD_VERSION` is 2 in v1.14.9, so a new transaction version is non-standard until policy changes.
* SHRINCS (suite `0x54`): needs a pinned spec and test vectors.
* A validation-cost budget per suite, and sigop accounting for P2MR (currently 0, as for any unknown witness version).
* A signature cache for P2MR signatures.
* Address encoding, wallet support, descriptors and `getblocktemplate` rule naming for P2MR.
* Replay separation after a stage-3 hard fork: the spend digest commits only to the genesis hash.
* BIP9-style signalling. Dogecoin's miner always sets base version 4 (`miner.cpp` L156–L158) and the chain ID occupies bits 16–31, so BIP9's top-bits pattern never matches (`versionbits.cpp` L155). The prototype uses fixed heights.
