# @veilroll/audit

Auditor engine for private payroll on Hinkal (BNB Chain). Given a payer identity's viewing key (Hinkal nullifying key) and the signed payroll manifest, it rebuilds the account from public BSC events and reconciles it line by line. It never calls a Hinkal server: no `prepare*`, enclave, relayer, snapshot or `/monitor` module is imported (`test/isolation.test.ts` checks the source and counts HTTP requests).

Only pure crypto/data modules of `@hinkal/common@0.4.2` are used (`Utxo`, `UserKeys`, `decryptUtxoConstructorArgs`, Poseidon init). The package export map hides them, so `src/sdk.ts` loads them from the CommonJS build by file path (the ESM entry fails in Node because of lodash).

## Modules

| file | what it does |
|---|---|
| `src/events.ts` | `fetchHinkalEvents`: `eth_getLogs` in chunks for `NewCommitment` / `Nullified` from >= 2 RPCs; `incomplete` on RPC mismatch, unanswered range, leaf-index gap or conflict. Injectable RPC. |
| `src/decrypt.ts` | `decryptNote` (sealed and on-chain outputs), `buildAccountNotes` (own notes + spending tx via nullifier), `splitIndex`. |
| `src/merkle.ts` | Rebuilds the commitment tree (SDK `MerkleTree`: Poseidon, dynamic height `ceil(log2 N)`, empty node = 0) from `NewCommitment` leaves and compares the root and leaf count with `getRootHash()` / `m_index()` read by `eth_call` at the same block on every endpoint. A mismatch gives `rootCheck.ok = false`, which makes `reconcile` report `INCOMPLETE`. |
| `src/commitment.ts` | `recomputeOutputCommitment`: Poseidon(amount, token, stealth, timeStamp) through the SDK `Utxo`, stealth = first segment of the private address. |
| `src/txparse.ts` | `parseHinkalTx`: ABI-decodes `transact` calldata (nullifiers, outputs, timeStamp, relay, fee) and the receipt (ERC-20 `Transfer`, relayer fee, `Nullified`, `NewCommitment`). |
| `src/reconcile.ts` | Spec 3.4 points 3-8: per line `PASS / FAIL / UNVERIFIED_RECIPIENT`, report `INCOMPLETE` on incomplete data, per-token conservation, non-payroll outflows, report hash. |
| `src/manifest.ts` | Strict CSV, leaf encoding, Merkle tree, proofs, EIP-191 audit and slip messages. |

## Run

```
npm install            # from the repo root
npm test -w packages/audit
npm run verify:deposit -w packages/audit   # the key verification below (needs network, ~1 min, downloads a 34 MB zkey)
```

Tests: see `npm test` (txparse and events on real mainnet fixtures, decrypt, commitment against the SDK's own `outputUtxoProcessing`, manifest incl. fast-check properties, reconcile scenarios, isolation). Seeds in tests are marked test only.

## Root check on mainnet (2026-12-18)

`scripts/verify-root.ts` rebuilt the tree from all 1,337 `NewCommitment` events in `test/fixtures/hinkal-newcommitments-all-1337.jsonl` (blocks 112,880,948 to 139,968,208) plus 2 newer tail events read live (blocks 140,049,047 and 140,049,345), and compared it at block 140,053,520: computed root = on-chain `getRootHash()` = `0x02e827f4b47104e971486cb02e331adf7fef6b6af521c6955cd5484ef9657eec` on two endpoints (`bsc-rpc.publicnode.com`, `bsc-dataseed.binance.org`); `m_index` leaf count 1,339 on both. On 2026-12-19, full leaf-0 root verification was extended to 1,363 leaves at block 140,237,525 (`0x0927888b767711fe268bdbbdb0e824477f56f3d4517b53bc101c436f24f82232` on both `bsc.rpc.blxrbdn.com` and `bsc-dataseed.binance.org`), closing the 2026-12-18 mainnet audit with 0 warnings (`reportHash: 4aed045b...f1c`). Earlier snapshot at block 140,039,538 matched 1,337 leaves (`0x01a72a7e...a791`, pinned in `test/merkle.test.ts`).

## Mutation testing (Stryker, 2026-12-18)

Run `npx stryker run` inside `packages/audit` (raw HTML/JSON reports under `reports/mutation/` are gitignored).

| File | Score (total) | Killed + Timeout | Survived | No coverage |
|---|---:|---:|---:|---:|
| `src/commitment.ts` | 100.00% | 41 | 0 | 0 |
| `src/manifest.ts` | 97.13% | 473 | 14 | 0 |
| `src/reconcile.ts` | 96.91% | 564 | 18 | 0 |
| `src/txparse.ts` | 92.91% | 118 | 8 | 1 |
| `src/merkle.ts` | 90.80% | 158 | 16 | 0 |
| `src/events.ts` | 88.89% | 232 | 23 | 6 |
| **All 6 files** | **94.86%** | **1,586** | **79** | **7** |

Remaining survivors are primarily equivalent mutants (symmetric `.toLowerCase()`/`.toUpperCase()` on both sides of equality, sort tie-breakers on deduplicated keys, `getAddress` accepting unprefixed 40-hex strings, and defensive guards whose preconditions are already enforced upstream) plus unreachable fallback defaults for malformed RPC objects.

## Key verification (done 2026-12-18)

Question: can an auditor check a private payment's recipient from the list alone? Setup: fresh random zero-balance wallet (in memory only), SDK with `generateProofRemotely:false`, `deposit(56,[USDT],[0.1 USDT], false, true)` which returns the unsigned transaction. Nothing was signed or sent. The SDK initialisation sent the random address to Hinkal `/monitor` (known).

Result, `scripts/verify-deposit.ts`:

- calldata 3,364 bytes to `0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4`; decoded by ABI: `timeStamp = 1797581218`, `amountChanges = [100000000000000000]`, 1 output.
- `decrypt.ts` opened the output with the wallet's nullifying key: amount 100000000000000000, token USDT, sealed kind, note timestamp = calldata timestamp.
- Commitment in calldata `0x2a33e4de...ad900d` = commitment recomputed by `commitment.ts` from (amount, token, the note's private address, calldata timeStamp) = commitment from the decrypted note. MATCH, 1 of 1.
- Fields used: amount, token, stealthAddress (first segment of the private address; H0/H1/encryption key are parsed but do not enter the hash), timeStamp from calldata.

Also tested offline: the SDK's own `outputUtxoProcessing` for a private transfer produces the recipient commitment that `recomputeOutputCommitment` reproduces; changing amount, token, stealth address or the timestamp by 1 s changes it.

Not done: no real private transfer was observed on mainnet (the four fixtures are withdrawals/deposit, none carries a private recipient output), so the recipient formula is verified against the SDK code and a deposit output, not against a foreign transfer on chain.

## Limits

- The root check needs every leaf from leaf 0 (BSC contract: first leaf at block 112,880,948, 1,337 leaves on 2026-12-18). Public RPCs only serve recent logs and state (about 250k blocks of logs, about 5,000 blocks of state), so the full history has to come from an archive-capable source; the root is then compared at a block near the tip. `scripts/verify-root.ts` does this from a JSONL log file. `reconcile` takes the result as `rootCheck` (`requireRootCheck: true` makes a missing check INCOMPLETE; by default a missing check is a warning).
- A transaction shape other than `transact()` can only yield `UNVERIFIED_RECIPIENT` (amount-only), and a fee transfer inside such a transaction cannot be told from a payout.
- Relayer fee paid directly by a depositor (as in `0xbf233a6e...`) is outside the shielded account and not counted as a fee.
- Manifest encoding choices the spec leaves open: `method` is `uint8` (private 0, public 1); private `addressBytes` are the UTF-8 bytes of the canonical comma-joined address; odd Merkle nodes are promoted, inner nodes are `keccak(abi.encode("veilroll/v1/node", l, r))`; signed messages are JSON with fixed key order and lower-case addresses.
