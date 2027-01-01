# Veilroll

**Private payouts powered by Hinkal. Books your accountant can verify.**

*Pay contractors through Hinkal's shielded pool on BNB Smart Chain. No direct treasury-to-contractor transfer on BscScan; your accountant verifies every cent.*

- **Live App (Overview & Auditor):** [https://veilroll.sidecoo.com](https://veilroll.sidecoo.com)
- **Live Pay Console (`@hinkal/common@0.4.2` + MetaMask):** [https://veilroll.sidecoo.com/pay](https://veilroll.sidecoo.com/pay)
- **Air-Gapped Offline Auditor (`connect-src 'none'`):** [https://veilroll.sidecoo.com/offline.html](https://veilroll.sidecoo.com/offline.html)
- **Repository:** [https://github.com/sidecoo/veilroll](https://github.com/sidecoo/veilroll)
- **Demo Video:** [https://youtu.be/25lCjJpQidY](https://youtu.be/25lCjJpQidY)
- **License:** [MIT](LICENSE)

---

## Try Veilroll in 60 Seconds

1. **Compare Three Perspectives (`/`):** Inspect our real BSC Mainnet payroll runs from the **Public BscScan**, **Contractor**, and **Accountant** perspectives side by side.
2. **Run or Quote a Live Batch (`/pay`):** Import a payroll CSV, click **Fetch Live BSC Mainnet Quote & Pool Root** (no wallet funds required), or connect MetaMask to run Hinkal **Private Routing** (`depositAndWithdraw`), **Shield Deposit**, or **Private Transfer** via lazy-loaded `@hinkal/common@0.4.2`.
3. **Try to Fake the Books (`Auditor` or `/offline.html`):** Inject 6 real-mainnet tamper attacks against raw BSC receipts, verify the 4-layer **Sigstore × Live GCP AMD SEV** enclave trust chain, or open `/offline.html` for strictly air-gapped verification (`connect-src 'none'`).

### Why This Matters (Empirical BSC Mainnet 2.5-Hour Slice)

Measured directly from public BSC mainnet USDT `Transfer` logs in blocks `140,000,000–140,019,999` (2026-12-18 12:19–14:49 UTC+8; 2,055,139 transfers; heuristic sample slice, not a census — see [`THREAT-MODEL.md`](THREAT-MODEL.md) §5):

- **10,052** one-to-many batch payout transactions (`>= 5` distinct recipients from one sender), covering **486** payers and **42,864** recipients (135,308 transfer legs)
- **96** payroll-like batches (heuristic: `>= 80%` of legs in `10–5,000 USDT` and round integers or `>= 4` equal amounts) across **22** payers and **992** recipient addresses
- **150 USDT** median / **2,100 USDT** P90 per recipient — **100%** of recipient addresses, amounts, and payer links publicly visible on-chain

---

## Live BSC Mainnet Proof — 4 Payment Paths LIVE (17 Real Mainnet Txs across Scopes A–D)

Veilroll deploys **no custom smart contracts** and runs **no backend servers**. It integrates directly with Hinkal's official BNB Smart Chain mainnet deployment (`chainId: 56`, Pool `0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4`, `DepositOnChainUtxos` `0x5c678009c53b154dE1baE9a0b6daE5eB9cE902B0`, BSC-USD `0x55d398326f99059fF775485246999027B3197955`). Testnet contracts: **None** (Hinkal on BNB Chain is mainnet-only).

### Scope D — 2027-01-01 Flagship `/pay` Browser UI Mode A 1→3 `Shielded → Shielded` Payroll (7 Real Mainnet Txs)

Executed **directly through the live browser UI** ([https://veilroll.sidecoo.com/pay](https://veilroll.sidecoo.com/pay), local Groth16 proving in browser WebWorker) from a **fresh single-period `nonce=0` payer** (`0xb8af9ab0A671c12A569488D8670DB9f0433F3Eb9`) with a real self-controlled **125-second (+276 BSC blocks)** delay before 3 equal-denomination `0.50 USDT × 3` `Shielded → Shielded` stealth transfers (**ZERO public contractor addresses exposed on BscScan**, `0` public refund — `0.0319 USDT` closing surplus kept shielded), followed by **3 staggered contractor self-withdrawals** (`+96s` and `+168s` apart):

| Path / Step | Exact Verified Detail | Block | BSC Mainnet Transaction |
|---|---|---:|---|
| **01 · `/pay` Shield Deposit (`Public → Shielded`)** | `1.60 USDT` shielded directly from live `/pay` (`nonce=0` payer `0xb8af…3Eb9`, `14:04:52Z`, local Groth16 WebWorker, leaf `#1,576`, commitment `0x1b90ce45…bbcd`) | `142,764,367` | [`0xc0473ca6…c7c4d0`](https://bscscan.com/tx/0xc0473ca6093af84d3cf27d589ad9f4839c5f0af98b4628c31d112c5f28c7c4d0) |
| **02 · `/pay` Stealth Transfer #1 (`SD-01`, `Shielded → Shielded`)** | `0.50 USDT` (+ `0.022690250936558248 USDT` fee) to stealth `0x2fb5b574…4d5a45` at `14:06:57Z` (**+125s / +276 blks** after deposit); Poseidon4 `0x1bc903a8…1fe5` matched 1/1 (leaf `#1,578`, **0 public recipient**) | `142,764,643` | [`0x46825d51…db9b9d`](https://bscscan.com/tx/0x46825d51a60a5591a5f1eed9e8c28b7c2085032021cd7692ab432a37b6db9b9d) |
| **02 · `/pay` Stealth Transfer #2 (`SD-02`, `Shielded → Shielded`)** | `0.50 USDT` (+ `0.022690250936558248 USDT` fee) to stealth `0x2e9fccc2…03276b` at `14:07:22Z`; Poseidon4 `0x14322f80…51fc` matched 1/1 (leaf `#1,580`, **0 public recipient**) | `142,764,700` | [`0x0f791d2e…be2ff9`](https://bscscan.com/tx/0x0f791d2e798c2c1179884ac277b4d20929b303bc678895f20d6d8fafbcbe2ff9) |
| **02 · `/pay` Stealth Transfer #3 (`SD-03`, `Shielded → Shielded`)** | `0.50 USDT` (+ `0.022690250936558248 USDT` fee) to stealth `0x12fcfeb8…1815de` at `14:08:39Z`; Poseidon4 `0x088d422d…46e6` matched 1/1 (leaf `#1,582`, **0 public recipient**) | `142,764,870` | [`0x30343b13…0693a8`](https://bscscan.com/tx/0x30343b13c71d0dacbf1919cc4469fbde91c72536beaf56d821dc7028650693a8) |
| **03 · Contractor Self-Withdraw #1 (`SD-01`)** | Contractor C1 decrypted `0.50 USDT` note & self-withdrew `0.4753704859 USDT` net (+ `0.0214410878 USDT` fee) at `14:16:42Z` (leaf `#1,583`) | `142,765,940` | [`0x9d00cd06…b73016`](https://bscscan.com/tx/0x9d00cd0621fb60f7bf631967068f3911dbc4cbf082db2bc2de5079ff3db73016) |
| **03 · Contractor Self-Withdraw #2 (`SD-02`)** | Contractor C2 self-withdrew `0.4753704859 USDT` net (+ `0.0214410878 USDT` fee) at `14:18:18Z` (**+96s** after C1, leaf `#1,584`) | `142,766,154` | [`0x4012e8e7…6f377`](https://bscscan.com/tx/0x4012e8e75b4f87c9cfeb6f59d638b99e03a3c5176b19eeb3302e72f3bad6f377) |
| **03 · Contractor Self-Withdraw #3 (`SD-03`)** | Contractor C3 self-withdrew `0.4753704859 USDT` net (+ `0.0214410878 USDT` fee) at `14:21:06Z` (**+168s** after C2, leaf `#1,585`) | `142,766,528` | [`0xd0cf6e5e…71dd6d`](https://bscscan.com/tx/0xd0cf6e5eda7265ade118f011c78a0638b5afe6f635652e32a0360779f471dd6d) |
| **Offline Audit (Scope D)** | Reconciled via `@veilroll/audit` (**`status: PASS`**, **`warnings: []`**, **`difference: 0` wei**, **3/3** BN254 Poseidon4 stealth matches, `0.068070752809674744 USDT` transfer fees, `0.031929247190325256 USDT` kept shielded / `0` public refund, `reportHash: 1db748fa…c042`, `bundleSha256: bc8bf82e…c75f`; leaves `#1,576, #1,578, #1,580, #1,582` verified inside the unified **1,586-leaf** dual-RPC Poseidon root `0x07eaa17ac441afbf32d96525ee1022675a0fcb4154467b12ebcff7275feba179` at block `142,767,641`) — loaded as the **default** Auditor preset & Hero Live Verify proof | `142,764,367–142,767,641` | [`browser-shielded-mode-a-2027-01-01.json`](packages/audit/test/fixtures/browser-shielded-mode-a-2027-01-01.json) & [`mainnetBrowserShieldedBundle.ts`](apps/web/src/data/mainnetBrowserShieldedBundle.ts) |

- **Candid Scope D Privacy Boundaries:** Executing Mode A `Shielded → Shielded` directly from `/pay` eliminates all public recipient addresses on BscScan, enforces a real self-controlled `125s` (`+276` blocks) deposit-to-spend delay, and keeps closing surplus shielded (`0` public refund). Candidly, the `1.60 USDT` shielding deposit and relayer fees (`0.02269025 USDT` per transfer, embedding BSC's 25 bps surcharge) remain publicly observable on BSC, Hinkal's enclave key can decrypt sealed output notes, and the ephemeral payer + 3 contractor wallets were operator-controlled test wallets whose recovered principal was subsequently swept back to our test treasury (`0xb892…2939`).

### Scope C — 2026-12-31 1→3 Fresh-Payer Equal-Denomination Batch Private Routing (4 Real Mainnet Txs)

Executed via `packages/runner/src/run-v6-batch-pr.ts` (`--execute --amounts 0.50,0.50,0.50 --delay-seconds 300`) from a **fresh single-period `nonce=0` payer** (`0x5Fa06A15290d32cd803B4229bD742B80bDFd4FBe`; `approve()` at `nonce 0`, deposit `transact()` at `nonce 1`) to **3 distinct operator-controlled fresh test wallets** in a single `DepositOnChainUtxos` batch (`scheduleId: 559aa239f4219c9a0fe88c6f`; demo principal subsequently swept back after verification, so all 3 test wallets currently hold `0 USDT`):

| Path / Step | Exact Verified Detail | Block | BSC Mainnet Transaction |
|---|---|---:|---|
| **04 · 1→3 Batch Deposit (`Public → Public`)** | `1.569381177676026075 USDT` gross (`0.523127059225342025 USDT × 3`) from fresh `nonce=0` payer `0x5Fa0…4FBe` via `DepositOnChainUtxos` (`0x5c67…02B0`, `1,539,265` gas, `09:04:52Z`, `scheduleId: 559aa239f4219c9a0fe88c6f`); **3/3 BN254 Poseidon4** on-chain UTXO `NewCommitment` events (`logIndex: 840, 841, 842`, leaves `#1,556–#1,558`) matched | `142,532,476` | [`0x53b83496…65a28f`](https://bscscan.com/tx/0x53b834964821193b9f96e063734d986c8b270790ad4b0273e6c598f68065a28f) |
| **04 · Relayed Withdrawal #1 (`0.50 USDT`)** | `0.50 USDT` net to operator test wallet `0x4528…A065` (`logIndex: 467`, `521,038` gas, `09:05:50Z`, +58s) + `0.023127059225342025 USDT` relayer fee (`Nullified: 0x1f1d8478…aab8`) | `142,532,605` | [`0x27e2637a…f03d428`](https://bscscan.com/tx/0x27e2637a68b3659a7ce4b0b4d6db8e8ab728b25776840e56e3a3e335af03d428) |
| **04 · Relayed Withdrawal #2 (`0.50 USDT`)** | `0.50 USDT` net to operator test wallet `0x952E…f074` (`logIndex: 195`, `521,062` gas, `09:05:50Z`, +58s) + `0.023127059225342025 USDT` relayer fee (`Nullified: 0x23191e03…c09a`) | `142,532,606` | [`0x2bcf7b3a…95a5d6d`](https://bscscan.com/tx/0x2bcf7b3a3965a6f00a0b4de9d8484b12819727d66f12b15ab30d319d995a5d6d) |
| **04 · Relayed Withdrawal #3 (`0.50 USDT`)** | `0.50 USDT` net to operator test wallet `0x9441…cF76` (`logIndex: 944`, `521,062` gas, `09:05:53Z`, +61s) + `0.023127059225342025 USDT` relayer fee (`Nullified: 0x20b28893…d029`) | `142,532,612` | [`0xbb2c20ee…894e0656`](https://bscscan.com/tx/0xbb2c20ee08774d44a8763975a338574797aa099fecac94fbc661ec2e894e0656) |
| **Offline Audit (Scope C)** | Reconciled via `@veilroll/audit` (**`status: PASS`**, **`warnings: []`**, **`problems: []`**, **`difference: 0` wei**, **3/3** BN254 Poseidon4 on-chain UTXO match, **3/3** ERC-20 `Transfer` receipts verified, `0.069381177676026075 USDT` total relayer fees / `~$0.1201 USD` est. net fee incl. gas, `reportHash: 30302f07…74eb`; leaves `#1,556–#1,558` verified inside the unified **1,586-leaf** dual-RPC Poseidon root `0x07eaa17ac441afbf32d96525ee1022675a0fcb4154467b12ebcff7275feba179` at block `142,767,641`) | `142,532,476–142,767,641` | [`private-routing-batch-2026-12-31.json`](packages/audit/test/fixtures/private-routing-batch-2026-12-31.json) & [`mainnetBatchPrivateRoutingBundle.ts`](apps/web/src/data/mainnetBatchPrivateRoutingBundle.ts) |

- **Honest Scope C Note (`txCompletionTime` Bug Fix & Equal-Denomination Privacy Boundary):** Using a fresh single-period `nonce=0` payer (`0x5Fa0…4FBe`) and equal-denomination `0.50 USDT × 3` outputs removes any direct `payer → contractor` ERC-20 transfer link and eliminates per-leg amount differentiation across the 3 payouts. **Transparent bug disclosure:** during our Dec 31 batch run, our code mistakenly passed relative `300` instead of a **Unix timestamp in seconds** (`Math.floor(Date.now()/1000) + 300`) as Hinkal's `txCompletionTime` parameter (mapping to 1970-01-01, which likely caused the `+58s`–`+61s` immediate settlement). All call sites (`hinkalBrowserClient.ts`, `runner.ts`, `run-v6-batch-pr.ts`, `private-routing-mainnet.ts`) now pass `Math.floor(Date.now()/1000) + windowSeconds` behind a strict runtime guard rejecting values `< 1,700,000,000`. Note also that in `@hinkal/common`, `txCompletionTime` is a **completion deadline** (not a guaranteed minimum wait time); for hidden recipients, hidden amounts, or client-enforced minimum delays, use Shielded Pool internal transfers (`Shielded → Shielded`, Scope A below).

### Scope A — 2026-12-18 4-Tx Shielded Payroll Bundle (Local Groth16, Covered by Unified 1,586-Leaf Root)

Executed via `@veilroll/runner` (`VEILROLL_ARMED=1`, `"armed": true`, `generateProofRemotely: false`) from single-period payer `0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8` and embedded in `AuditBundleV2` (`apps/web/src/data/mainnetProofBundle.ts`, `bundleSha256: 0aeb9786…910`):

| Path / Step | Exact Verified Detail | Block | BSC Mainnet Transaction |
|---|---|---:|---|
| **01 · Shield Deposit (`Public → Shielded`)** | `2.00 USDT` into Hinkal pool (`0x7cb6…Cfa4`, local Groth16 `generateProofRemotely: false`) | `140,090,452` | [`0x3e32e6f6…72787`](https://bscscan.com/tx/0x3e32e6f62f07b63559debf98a4fd79684ecdfee12f95bba7a159d9e0ac972787) |
| **02 · Line 1 (`L001`, `Shielded → Shielded`)** | `0.80 USDT` (+ `0.022208592119552979` ≈ `0.022208 USDT` relayer fee); recomputed BN254 Poseidon4 output commitment `0x14216f0d…04e8` matched 1/1 | `140,090,577` | [`0xad37a594…ce3d`](https://bscscan.com/tx/0xad37a5943957863fbc88f1625c0f44b82c4ab6a7259b33127f014f8e5506ce3d) |
| **03 · Line 2 (`L002`, `Shielded → Public`)** | `0.80 USDT` (+ `0.020208592119552979` ≈ `0.020208 USDT` relayer fee); ERC-20 `Transfer` `logIndex: 519` | `140,091,003` | [`0x2a6ec93d…e88`](https://bscscan.com/tx/0x2a6ec93dbdcace5a0779505a1fed59cb3645bc25b54666e07f1173915cd85e88) |
| **03 · Runner Auto-Refund** | `0.306052552995914469 USDT` returned to period wallet (`0.06262578 USDT` total fees, `0.03132167 USDT` dust) | `140,091,093` | [`0x4c725b73…ef20`](https://bscscan.com/tx/0x4c725b731185c169ff57e7711a1051534f13a690a9e913093c08edf0af01ef20) |
| **Offline Audit (Scope A)** | Dual-RPC (`bsc.rpc.blxrbdn.com` + `bsc-dataseed.binance.org`), **0 Hinkal API calls**, **`status: PASS`**, **`warnings: []`**, full **1,363-leaf Merkle root matched** (`0x0927888b767711fe268bdbbdb0e824477f56f3d4517b53bc101c436f24f82232` at block `140,237,525`), **`difference: 0` wei**, `reportHash: 4aed045b…f1c` | `140,090,440–140,237,525` | [`mainnetProofBundle.ts`](apps/web/src/data/mainnetProofBundle.ts) |

### Scope B — 2026-12-24 2-Tx Private Routing Proof (`DepositOnChainUtxos`, Leaf `#1,466` in Unified 1,586-Leaf Root)

Executed via Hinkal Private Routing (`depositAndWithdraw` through `DepositOnChainUtxos` `0x5c67…02B0` + Hinkal relayer-scheduled withdrawal; leaf `#1,466` verified inside our unified **1,586-leaf** dual-RPC Poseidon Merkle root at block `142,767,641`).

- **Honest Privacy Boundary (`Private Routing` vs. `Shielded Pool`):**
  - **Private Routing (`depositAndWithdraw`, 1→N):** Breaks the direct on-chain `payer → contractor` ERC-20 transfer link by routing through `DepositOnChainUtxos` and Hinkal's relayer, **but** the gross deposit amount, each withdrawal recipient address, each single-leg payout amount, payout count (headcount), and timestamps remain publicly visible on BSC. Short-delay or unique-amount runs remain correlatable by timing and amount.
  - **Shielded Pool Internal Transfers (`Shielded → Shielded`):** Recipient stealth identities and internal transfer amounts remain inside Hinkal's shielded pool (hidden from public chain observers; BSC's 25 bps surcharge inside public `flatFee` can be mitigated across multi-payee batches using Veilroll's fixed-denomination auto-splitter, which applies strictly to `private` internal transfer lines and does not split `private_routing` public withdrawal legs).
- **Candid PR-01 Integration Test Disclosure:** The 2026-12-24 PR-01 integration run reused the retired test wallet `0x4611…5Fd8` and paid `1.00 USDT` to our own team test treasury wallet `0xb892…2939` **27 seconds** after depositing `1.024081603456367545 USDT` (`17:54:49Z → 17:55:16Z`, 61 blocks; gross equals `1.00` payout + `0.024081603456367545` fee). Because of that 27-second gap and 1→1 exact amount match, an on-chain observer can correlate the deposit and withdrawal directly. Production batch runs (`packages/runner/src/run-v6-batch-pr.ts`) enforce a fresh single-period payer (`nonce === 0`), distinct new recipients, standard denominations, and a validated Unix-timestamp `txCompletionTime` completion deadline (noting `txCompletionTime` is a completion deadline, not a guaranteed minimum wait time — guaranteed minimum delays require client-side scheduling over Shielded Pool transfers).

| Path / Step | Exact Verified Detail | Block | BSC Mainnet Transaction |
|---|---|---:|---|
| **04 · Private Routing Deposit (`Public → Public`)** | `1.024081603456367545 USDT` gross via `DepositOnChainUtxos` (`0x5c67…02B0`, `1,022,666` gas, `scheduleId: 930c0b1a77e6f411751bd091`, `17:54:49Z`); on-chain UTXO `NewCommitment` `0x27c00140…ac01` (`logIndex: 377`) recomputed 1/1 via BN254 Poseidon4 | `141,260,155` | [`0x5cdbbe5d…609c`](https://bscscan.com/tx/0x5cdbbe5dd5220e93a822c34b3dae8e0b9f7fb47d751a68ea2f157feab11c609c) |
| **04 · Private Routing Withdraw (`Public → Public`)** | `1.00 USDT` net payout to team test wallet `0xb892…2939` (`logIndex: 283`, `503,902` gas, `17:55:16Z` — 27s after deposit) + `0.024081603456367545 USDT` relayer fee (`logIndex: 282`, `flatFee` + `25 bps`; **`$0.0452 USD`** total net fee); `Nullified` `0x043d29ff…4c0b` | `141,260,216` | [`0x21c6f856…df4f`](https://bscscan.com/tx/0x21c6f856b9a38a942afda93b581a255896d77fdcdb2ba6c53d0d0502be1fdf4f) |
| **Offline Audit (Scope B)** | Independently reconciled via `@veilroll/audit` (**`status: PASS`**, **`difference: 0` wei**, 1/1 BN254 Poseidon4 on-chain UTXO match, `reportHash: 956a2008…d208`) and inspectable interactively in the web Auditor | `141,260,155–141,260,216` | [`private-routing-mainnet-2026-12-24.json`](packages/audit/test/fixtures/private-routing-mainnet-2026-12-24.json) & [`mainnetPrivateRoutingBundle.ts`](apps/web/src/data/mainnetPrivateRoutingBundle.ts) |

*Demo recovery disclosure:* Scope A demo principal was swept back to the test treasury wallets (`0xa3f46424…3034` and `0xe2946592…814`) after verification, Scope B PR-01 paid directly to our team test wallet `0xb892…2939`, Scope C's 3 fresh recipient addresses (`0x4528…A065`, `0x952E…f074`, `0x9441…cF76`) were operator-controlled fresh test wallets whose `0.50 USDT × 3` demo principal was subsequently swept back, and Scope D's fresh `/pay` payer (`0xb8af…3Eb9`) and 3 stealth contractor wallets were operator-controlled test wallets whose recovered USDT and leftover BNB were swept back to `0xb892…2939`. In production payroll, contractors retain their funds and each period uses a fresh `nonce === 0` payer wallet.

---

## Architecture & Dual-Boundary Security

| Component | Path | Role |
|---|---|---|
| **Shared Pure Core** | [`packages/core/`](packages/core/) | Zero-Hinkal, zero-Node-builtin pure cryptographic engine shared across CLI, MCP, and browser: BN254 Poseidon4 commitments, strict RFC 4180 CSV & EIP-191 v1 / fixed-capacity `2^8` padded v2 payslips, 3-tier raw-receipt `AuditBundleV2` verifier (supporting both 4-tx Shielded Payroll and `DepositOnChainUtxos` Private Routing), **4-layer `Hinkal-API-Enclave` verifier** (offline Fulcio CA P-384 + Rekor v1 P-256 + Leaf P-256 on the 2026-12-30 snapshot `sha256:a0d915f2…dd751` × live GCP Confidential Space AMD SEV RS256 WebCrypto JWT cross-binding), legacy-note double-spend invariant checks, **closed-loop Fixed-Denomination Auto-Splitter (`exportSplitManifestCsv` + `parentLineId`)**, Corporate Legal Entity EIP-191 Delegation Certificates, zero-key `@hinkal/mcp@0.0.8` Policy Guard, data-backed Privacy Firewall, and lossless exact-wei Accounting CSV exporter. |
| **Offline Auditor Engine** | [`packages/audit/`](packages/audit/README.md) | Dual-RPC BSC log fetcher (supports `NODE_USE_ENV_PROXY=1` + `HTTPS_PROXY`), local note decryption (`nullifyingKey`), BN254 Poseidon4 commitment recomputation, **`parentLineId` split-leg aggregation & conservation checks**, full leaf-0 Merkle root verification (**1,586 leaves** verified against `getRootHash()` / `m_index()` at block `142,767,641`, covering Scopes A–D), wei-exact reconciliation, offline corporate delegation signer, and zero-secret `--export-bundle` output (`test/isolation.test.ts` enforces 0 Hinkal HTTP requests). |
| **Crash-Safe Payroll Runner** | [`packages/runner/`](packages/runner/README.md) | CLI (`plan`, `dry-run`, `live`, `confirm`) plus `src/run-v6-batch-pr.ts` (1→2..5 standard-denomination batch Private Routing with fresh-payer enforcement). Enforces dual-armed live gate (`VEILROLL_ARMED=1` + `"armed": true`), per-line & journal-backed total caps, 6-UTXO guardrail, fsync write-ahead intent journal, and **strict Private Routing settlement verification** (polls `checkScheduledStatus` and verifies ERC-20 `Transfer` receipt before marking paid; never auto-resends on crash). |
| **Zero-Secret Offline MCP Gateway** | [`packages/mcp/`](packages/mcp/README.md) | Purely offline stdio MCP server exposing **5 content-only tools** (`veilroll_verify_bundle`, `veilroll_verify_payslip`, `veilroll_plan_payroll`, `veilroll_guard_hinkal_mcp_call`, `veilroll_verify_attestation_and_delegation`) with 0 file I/O, 0 network, 0 secrets, recursive key/mnemonic hard-rejection, and `untrusted_text` quarantine. |
| **Dual-Boundary Static Web App** | [`apps/web/`](apps/web/) | Multi-entry Vite 6 + React 19 + TypeScript static app hosted on Cloudflare Pages with split CSP (`! Content-Security-Policy` in `_headers`): **`/` & `/pay`** use an explicit allowlist CSP (Hinkal API + public BSC RPCs) and lazy-load `@hinkal/common@0.4.2` for live BSC quotes, MetaMask execution, and Layer 4 AMD SEV JWT checks; **`/offline.html`** enforces strict `connect-src 'none'` in both HTTP `_headers` and HTML `<meta>` with zero `@hinkal/common` code bundled. |

---

## Selective Visibility, Enclave Verification & Research Foundations

Full machine-readable matrix: [`visibility.json`](visibility.json). Full threat analysis: [`THREAT-MODEL.md`](THREAT-MODEL.md). Submitted upstream PR for `Hinkal-Protocol/Hinkal-API-Enclave`: [PR #4](https://github.com/Hinkal-Protocol/Hinkal-API-Enclave/pull/4) (summary in [`docs/UPSTREAM-HINKAL-PR.md`](docs/UPSTREAM-HINKAL-PR.md)).

- **Hidden from the public (Shielded Pool internal transfers):** private contractor stealth addresses, shielded output amounts (mitigated against BSC's 25 bps `flatFee` delta via closed-loop fixed-denomination splitting across multi-payee `private` batches; the splitter does not split `private_routing` public withdrawal legs), full payroll manifests, and peer contractors' payslips (v2 slips pad to a fixed `2^8 = 256`-leaf tree with `paddedDepth >= 8` and no `seq`, so payslips do not leak headcount lower bounds).
- **Selectively disclosed to the auditor:** read-only `nullifyingKey` + `spendingPublicKey` for one single-period wallet + pre-payment EIP-191 signed manifest root. Because `getNullifyingKey()` has no time-range scope, Veilroll enforces **one fresh payer identity wallet per payroll period** (never reused after close).
- **Still public on BSC:** the shielding deposit, every private-to-public withdrawal, **Private Routing (`depositAndWithdraw`) gross deposit totals, per-leg withdrawal amounts, recipient addresses, payout count (headcount), and timestamps** (with short-delay runs like our 27s PR-01 integration test correlatable by timing and amount), public relayer fees (`0.022208 USDT` on L001 vs `0.020208 USDT` baseline on L002), raw `NewCommitment` / `Nullified` counts, and the fact that the payer used Hinkal. Empirical 400k-block BSC measurements ([`scripts/analyze-shallow-pool.mjs`](scripts/analyze-shallow-pool.mjs); `n = 32` spends across 44 txs) power Veilroll's Privacy Firewall (`FEE_REVEALS_AMOUNT`, `PUBLIC_REFUND_LINKS_DEPOSIT`, `PUBLIC_FUNDING_LINK`, `DEPOSIT_TO_FIRST_SPEND_DELAY`, `PUBLIC_PAYOUT_LINKABILITY`).
- **4-Layer Hinkal Enclave Trust Chain:** In `@hinkal/common@0.4.2`, encrypted notes are sealed to both the recipient and Hinkal's enclave key. Veilroll verifies Hinkal's official `Hinkal-Protocol/Hinkal-API-Enclave` production artifacts (`production/digest.txt` + `production/bundle.json`) across **3 offline Sigstore layers** (Fulcio Intermediate CA P-384, Rekor v1 SET P-256, Leaf ECDSA P-256 on the pinned 2026-12-30 snapshot `sha256:a0d915f2…dd751`, commit `9d83069b…457d`, Rekor `logIndex: 4,629,417,938`, workflow `enclave-api-attestation.yml@refs/heads/production-api-v1`) plus **Layer 4 live GCP Confidential Space AMD SEV JWT** (`/attestation?nonce=<uuid>`, WebCrypto RS256 against pinned Google JWKS + `aud` binding to `verificationPublicKey` + dynamic cross-check against upstream `main/production/digest.txt` & `bundle.json` so container rotations verify cleanly without false failures).

### Research and Standards Foundations

Veilroll's architecture builds on established cryptography research and standards:
- **Garman, Green & Miers (FC 2017, `ePrint 2016/061`)** — scoped viewing-key disclosure & corporate delegation certificates.
- **Cecchetti et al. (ACM CCS 2017, Solidus)** & **Wüst et al. (ACM CCS 2022, Platypus)** — regulated/accountable privacy with enforced budget caps and conservation proofs.
- **Zcash ZIP 310 / ZIP 316** — unified viewing key privilege separation.
- **Hinkal July 2026 Legacy-Note Post-Mortem (2026-12-07)** — duplicate-nullifier & `nk`-bound commitment invariants (`legacy-note.ts`, `G5-01`, Tamper Lab Attack #6).
- **Kappos et al. (USENIX Security 2018)**, **`arXiv:2504.20296v2` (2025)**, **`arXiv:2510.09433v3` (2025)**, & **Acharya (`arXiv:2511.15712v1`, 2025)** — empirical shallow-pool timing/denomination defenses and zero-secret agent payment guards.

---

## Verification, Tests & Mutation Audit

All artifacts, red-team remediation records ([`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md) — **23/23 findings fixed**: 13 Gate-3 + 2 Gate-5 + 8 Gate-6), and observed on-chain hashes are indexed in [`evidence.json`](evidence.json).

### Automated Test Suites (299 / 299 Passing)

| Package | Command | Result | Scope |
|---|---|---|---|
| `@veilroll/core` | `npm test -w packages/core` | **25 / 25** (2 files) | Pure-JS SHA-256 & 64-hex padding, strict Unix `txCompletionTime` deadline guard (`>= 1_700_000_000`), BN254 Poseidon4, v1 + v2 `2^8` padded payslips, `private_routing` & `DepositOnChainUtxos` parsing, 3-tier `AuditBundleV2` verifier (with 1-to-1 equal-denomination UTXO tracking), 2026-12-30 4-layer Sigstore × Live GCP AMD SEV WebCrypto RS256 verifier (incl. `aud` ↔ `verificationPublicKey` binding & rotation detection), `exportSplitManifestCsv` + `parentLineId` round-trip, legacy-note double-spend proofs, Corporate EIP-191 Delegation, `@hinkal/mcp@0.0.8` Policy Guard, Privacy Firewall, and lossless accounting CSV |
| `@veilroll/audit` | `npm test -w packages/audit` | **182 / 182** (13 files) | Reconciliation, closed-loop `parentLineId` split-leg reconciliation (incl. `--original-manifest` expected-total verification), 2026-12-24 1→1 & 2026-12-31 1→3 fresh-payer batch Private Routing live receipt reconciliation (100% Poseidon4 match, 0 wei delta), all red-team regressions (`G5-01`, deposit siphon, relayer fee, period replay, double-spend), zero-Hinkal-call & CLI canary redaction isolation, RFC 4180 CSV properties, 1,337-leaf & unified 1,586-leaf Merkle root parity (Scopes A–D) |
| `@veilroll/runner` | `npm test -w packages/runner` | **50 / 50** (4 files) | Exclusive `O_CREAT \| O_EXCL` lockfile, crash recovery, strict Private Routing `checkScheduledStatus` + Unix `txCompletionTime` deadline guard (rejecting relative delays like `300`) + `deposit_failed` + ERC-20 `Transfer` settlement checks (incl. negative tests & pure-PR skip of redundant deposit/refund), `run-v6-batch-pr.ts` mandatory `--recipients` / `nonce === 0` / 1→3 standard equal-denomination `--quote` & merged-tx evidence dedupe / fsync WAL + `--resume` receipt verification, dual-armed gate, caps, fsync journal |
| `@veilroll/mcp` | `npm test -w packages/mcp` | **7 / 7** (1 file) | All 5 offline MCP tools, hard rejection of keys/mnemonics, strict `untrusted_text` quarantine, esbuild dependency-graph isolation, runtime network-block test |
| `@veilroll/web` | `cd apps/web && npm test` | **35 / 35** (1 file) | Executive Overview 3-perspective switcher, Hero live BSC mainnet receipt verifier on Scope D (`/pay` Browser Mode A 1→3 `PASS` + `Tamper 1 wei` → `FAIL`), flagship Scope D & Scope C proof tables + 5 enterprise security benchmarks, Request Shielded Payment `#invoice=` link with SHA-256 integrity/typo checksum + per-invoice salt + local ISO 18004 SVG QR + `/pay` auto-import & duplicate-address conflict alert, Live `/pay` Console with clean runnable 1→3 default + `2^199` `m_index()` leaf decoder (`1,586`) + Unix `txCompletionTime` deadline + mixed-manifest/placeholder guards + `executeLiveHinkalPayout` (`private_routing`, `deposit`, sequential `transfer` + `resetMerkle([56])` sync) & `resumeLivePrivateRoutingCheck` tests, dynamic Layer-4 upstream Enclave rotation checks, Scope D default Auditor preset + Scope A/B/C bundles + all 6 tamper attacks + unified 1,586-leaf Merkle root + BN254 Trust Boundary panel, standalone `/offline.html` air-gapped app (`connect-src 'none'`) + single-file Verified Audit Proof JSON / HTML export, split CSP `_headers` verification, real `L001` v1 & v2 slips, EIP-191 local wallet signing, zero duplicate crypto / zero external CDNs |

### Stryker Mutation Audit (`@veilroll/audit`, 6-Module Baseline)

**94.86% overall mutation score** across **1,706** generated mutants (`1,586` killed + timeout, `79` survived, `7` no coverage, `34` runtime errors; `commitment.ts` 100.00%, `manifest.ts` 97.13%, `reconcile.ts` 96.91%, `txparse.ts` 92.91%, `merkle.ts` 90.80%, `events.ts` 88.89%).

---

## Reproduction Steps

### Prerequisites

- Node.js `>= 22.0.0` and npm `>= 10`
- No API keys or wallet private keys required for testing, offline auditing, live read-only quotes, or static web builds.

### Run Tests, Build & Consistency Checks

```bash
npm install
npm run typecheck
npm test

cd apps/web
npm install
npm run typecheck
npm test
npm run build

cd ../..
npm run verify:consistency
```

### Live Read-Only Quotes & Fresh-Payer Multi-Recipient Batch Private Routing

```bash
# Re-verify full leaf-0 Merkle root against dual public BSC RPCs
npx tsx packages/audit/scripts/verify-root.ts packages/audit/test/fixtures/hinkal-newcommitments-all-1337.jsonl

# Quote a 1->3 standard equal-denomination (0.50 + 0.50 + 0.50 USDT) BSC Mainnet Private Routing batch (read-only, 0 funds)
npm run v6-batch-pr -w packages/runner -- --quote --amounts 0.50,0.50,0.50 --delay-seconds 900

# Execute a fresh-payer multi-recipient Private Routing batch & auto-verify all ERC-20 withdrawal receipts (armed)
VEILROLL_ARMED=1 VEILROLL_KEY_FILE=<fresh-payer-key-file> npm run v6-batch-pr -w packages/runner -- \
  --execute --recipients <0xAddr1>,<0xAddr2> --amounts 0.50,0.50 --delay-seconds 300 --update-evidence
```

---

## Disclosures

- **Simulated / Live Components:** The static web application (`apps/web`, hosted at [https://veilroll.sidecoo.com](https://veilroll.sidecoo.com)) embeds four real BSC Mainnet zero-secret `AuditBundleV2` proof sets — **Scope D** (`2027-01-01-browser-shielded-payroll`, 4 payroll txs executed directly from `/pay` Browser UI + 3 staggered contractor self-withdrawals, default Auditor preset & Hero Live Verify proof, `reportHash: 1db748fa…c042`, leaves `#1,576, #1,578, #1,580, #1,582`), **Scope C** (`2026-12-31-batch-private-routing-proof`, 4 txs, `reportHash: 30302f07…74eb`, leaves `#1,556–#1,558`), **Scope A** (`2026-12-18-mainnet-proof`, 4 txs, `reportHash: 4aed045b…f1c`, L001 leaf `#1,348`), and **Scope B** (`2026-12-24-private-routing-proof`, 2 txs via `DepositOnChainUtxos`, `reportHash: 956a2008…d208`, leaf `#1,466`) — all covered by the unified **1,586-leaf** dual-RPC Poseidon Merkle root at block `142,767,641` (`0x07eaa17ac441afbf32d96525ee1022675a0fcb4154467b12ebcff7275feba179`) and self-attested via committed `packages/audit/scripts/sign-bundle.ts` using a Veilroll team key (not an external CPA). On `/` and `/pay`, `@hinkal/common@0.4.2` is lazy-loaded only on explicit user click under an allowlisted CSP (Hinkal API + public BSC RPCs) for live BSC quotes, live Hero receipt verification, MetaMask execution, and Layer 4 AMD SEV JWT checks; `/offline.html` enforces strict `connect-src 'none'` in both `_headers` and HTML `<meta>` with zero `@hinkal/common` or live RPC code bundled.
- **Shared Components Disclosure:** None — Veilroll is a standalone codebase built specifically for the Hinkal BNB Chain track.
- **Third-Party Packages:** `@hinkal/common@0.4.2`, `@modelcontextprotocol/sdk`, `ethers@6.17.0`, `poseidon-lite`, `react@19`, `vite@6`, `vite-plugin-node-polyfills`, `vitest@3`, `fast-check`, `@stryker-mutator/core`.
- **License:** [MIT](LICENSE).
