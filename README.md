# Veilroll

**Private contractor payroll on BNB Smart Chain (Hinkal shielded pool) with an offline, zero-network auditor workbench that cryptographically verifies private stealth recipients directly against BSC event logs.**

- **Live Workbench:** [https://veilroll.sidecoo.com](https://veilroll.sidecoo.com)
- **Repository:** [https://github.com/sidecoo/veilroll](https://github.com/sidecoo/veilroll)
- **Demo Video (2:03):** [https://youtu.be/StwZE6zUZnw](https://youtu.be/StwZE6zUZnw)
- **License:** [MIT](LICENSE)

Web3 teams and DAOs pay contractors through a fresh, single-period Hinkal shielded identity on BNB Chain mainnet (optionally bound to a long-term corporate treasury via offline EIP-191 Corporate Delegation Certificates). Public observers cannot see who paid whom or exact private payout amounts directly from shielded outputs — and to address the exact BSC mainnet side-channel we self-demonstrated on our own live `L001` tx `0xad37…ce3d` (where Hinkal sets `variableRate = 0` and embeds a 25 bps surcharge inside public `flatFee`, letting `0.022208 - 0.020208 = 0.0020 USDT → 0.800 USDT exact` invert unsplit transfers), Veilroll v3 adds an advisory **Fixed-Denomination Splitter + CSPRNG Randomized Delay Scheduler** (`15m / 30m / 1h / 24h`) that breaks 1:1 single-tx salary inversion into shared standard buckets across multi-payee batches (honest caveat: operators must sign the expanded split-leg manifest for live execution, and single-payee batches remain vulnerable to leg-summation in shallow pools). Each contractor verifies only their own payslip (with a v2 fixed-capacity `2^8 = 256` padded tree enforcing `paddedDepth >= 8` without `seq` to hide headcount lower bounds); an auditor holding the period viewing key (`nullifyingKey`) reconciles every line against public BSC logs — including recomputing BN254 Poseidon output commitments, enforcing duplicate-nullifier & fresh-period conservation invariants, and cryptographically verifying official `Hinkal-API-Enclave` Sigstore/cosign attestations against pinned Fulcio CA (P-384) & Rekor v1 (P-256) keys offline — with **zero calls to `api.hinkal.io` or any enclave**.

---

## Who Uses Veilroll

| User | Today on BSC | Problem Solved by Veilroll |
|---|---|---|
| **DAO / Protocol Treasury** | Sends USDT directly from treasury or public batch-payout contracts | Contractor list, individual compensation, and burn rate are 100% public |
| **Contractors** | Receive USDT to a public wallet linked directly to the employer | Lifetime income and employer relationship are permanently exposed on-chain |
| **Auditors / Accountants** | Rely on spreadsheets exported by the payer | Verify every public withdrawal and private stealth transfer directly from BSC logs and exact wei conservation |

### Empirical Problem Size (BSC Mainnet 2.5-Hour Slice)

Measured directly from public BSC mainnet USDT `Transfer` logs in blocks `140,000,000–140,019,999` (2026-12-18 12:19–14:49 UTC+8; 2,055,139 transfers; sample slice, not a census — see [`THREAT-MODEL.md`](THREAT-MODEL.md) §5):

- **10,052** one-to-many batch payout transactions (`>= 5` distinct recipients from one sender), covering **486** payers and **42,864** recipients (135,308 transfer legs)
- **96** payroll-like batches (heuristic: `>= 80%` of legs in `10–5,000 USDT` and round integers or `>= 4` equal amounts) across **22** payers and **992** recipient addresses
- **150 USDT** median / **2,100 USDT** P90 per recipient — **100%** of recipient addresses, amounts, and payer links publicly visible on-chain

---

## Chains & Contracts

Veilroll deploys **no custom smart contracts** and runs **no backend servers**. It integrates directly with Hinkal's existing BNB Smart Chain mainnet deployment:

| Chain | Component | Address | Explorer | Source Verified |
|---|---|---|---|---|
| BNB Smart Chain Mainnet (`chainId: 56`) | Hinkal Main Shielded Pool | `0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4` | [BscScan](https://bscscan.com/address/0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4) | Hinkal official deployment |
| BNB Smart Chain Mainnet (`chainId: 56`) | Hinkal DepositOnChainUtxos (Private Routing) | `0x5c678009c53b154dE1baE9a0b6daE5eB9cE902B0` | [BscScan](https://bscscan.com/address/0x5c678009c53b154dE1baE9a0b6daE5eB9cE902B0) | Hinkal official deployment (5,626 B bytecode verified) |
| BNB Smart Chain Mainnet (`chainId: 56`) | Hinkal Helper / Relay Registry | `0x22EC8949E47795E01A8e42D60f7681075071fD95` | [BscScan](https://bscscan.com/address/0x22EC8949E47795E01A8e42D60f7681075071fD95) | Hinkal official deployment |
| BNB Smart Chain Mainnet (`chainId: 56`) | Hinkal Governance Timelock Owner | `0x65C649917Df3359FbADdf262adb8Aa8e486897c0` | [BscScan](https://bscscan.com/address/0x65C649917Df3359FbADdf262adb8Aa8e486897c0) | Hinkal official deployment |
| BNB Smart Chain Mainnet (`chainId: 56`) | BSC-USD (USDT, 18 decimals) | `0x55d398326f99059fF775485246999027B3197955` | [BscScan](https://bscscan.com/address/0x55d398326f99059fF775485246999027B3197955) | Verified ERC-20 |

Testnet contracts: **None** (Hinkal on BNB Chain is mainnet-only).

---

## Architecture

| Component | Path | Role |
|---|---|---|
| **Shared Pure Core** | [`packages/core/`](packages/core/) | Zero-Hinkal, zero-Node-builtin pure cryptographic & verification engine shared by CLI, MCP, and browser: BN254 Poseidon4 commitments, strict RFC 4180 CSV & EIP-191 v1 / fixed-capacity `2^8` padded v2 payslips, 3-tier raw-receipt `AuditBundleV2` verifier, **offline Sigstore/cosign & DSSE `Hinkal-API-Enclave` verifier** (pure-JS ECDSA P-256 + ASN.1 DER Fulcio OIDC + Rekor SHA-256), **2026-07 $797K legacy-note double-spend (`py = e * nk`) invariant auditor**, **anti-25 bps `flatFee` Fixed-Denomination Auto-Splitter & Poisson Randomized Scheduler** (`15m / 30m / 1h / 24h`), **Corporate Legal Entity EIP-191 Delegation Certificates**, **zero-key `@hinkal/mcp@0.0.8` Policy Guard**, data-backed BSC shallow-pool Privacy Firewall, and lossless exact-wei Accounting CSV exporter. |
| **Offline Auditor Engine** | [`packages/audit/`](packages/audit/README.md) | Dual-RPC BSC log fetcher (supports optional `NODE_USE_ENV_PROXY=1` + `HTTPS_PROXY`), local note decryption (`nullifyingKey`), BN254 Poseidon commitment recomputation, duplicate-nullifier & post-July-2026 double-spend invariant checks, full leaf-0 Merkle root verification (1,363 leaves verified against `getRootHash()` / `m_index()`), wei-exact reconciliation, offline corporate delegation signer (`sign-delegation.ts`), and zero-secret `--export-bundle` output. Imports **zero** Hinkal provider/enclave/relayer/monitor modules (`test/isolation.test.ts` enforces 0 HTTP requests). |
| **Crash-Safe Payroll Runner** | [`packages/runner/`](packages/runner/README.md) | CLI (`plan`, `dry-run`, `live`, `confirm`) enforcing dual-armed live gate (`VEILROLL_ARMED=1` + `"armed": true`), per-line & journal-backed total caps, 6-UTXO input guardrail, data-backed shallow-pool Privacy Firewall & denomination-split Poisson schedule advisories, fsync write-ahead intent journal, and zero-auto-resend crash recovery across 3 failure points. |
| **Zero-Secret Offline MCP Gateway** | [`packages/mcp/`](packages/mcp/README.md) | Purely offline stdio MCP server exposing **5 content-only tools** (`veilroll_verify_bundle`, `veilroll_verify_payslip`, `veilroll_plan_payroll`, `veilroll_guard_hinkal_mcp_call` for `@hinkal/mcp@0.0.8` policy & 25 bps `flatFee` gating, and `veilroll_verify_attestation_and_delegation`) with zero file I/O, zero network, zero private/viewing keys, recursive secret/mnemonic hard-rejection, and `untrusted_text` quarantine for untrusted manifest/cert fields (verified via esbuild dependency graph + runtime network-block tests). |
| **Role-Based Static Web Workbench** | [`apps/web/`](apps/web/) | Pure static Vite + React + TypeScript application (strict CSP `connect-src 'none'`, zero external CDNs, zero third-party scripts) sharing `@veilroll/core` (zero duplicate browser engine) across 4 role-based tabs: **01 Auditor** (3-tier raw-receipt verifier + **6-Attack Tamper Lab** incl. **Attack #6: 2026-07 Legacy-Note Double-Spend `py = e·nk`**, **Offline `Hinkal-API-Enclave` Sigstore Transparency Verifier** pre-loaded with the official 2026-12-21 snapshot, `.veilroll-audit.json` import, lossless Accounting CSV & printable Reconciliation Report), **02 Contractor** (real BSC mainnet `L001` Proof-of-Payment v1 & v2 `2^8` padded slips with Expected Employer binding + **Corporate Legal Entity EIP-191 Delegation Certificate Verifier**), **03 Payer** (data-backed shallow-pool Privacy Firewall + **Anti-25 bps `flatFee` Denomination Splitter & Poisson Schedule Compiler** across `15m / 30m / 1h / 24h` + caps/crash simulator), and **04 Public & Evidence** (visibility matrix, reproducible empirical shallow-pool linkability table, Stryker & evidence ledger). |

---

## Selective Visibility & Trust Boundaries

Full machine-readable matrix: [`visibility.json`](visibility.json). Full threat analysis: [`THREAT-MODEL.md`](THREAT-MODEL.md).

### What Is Protected vs. What Remains Public

- **Hidden from the public:** private contractor stealth addresses, shielded output amounts (caveat: public relayer `flatFee` embeds a 25 bps surcharge — on our own live `L001` tx `0xad37…ce3d`, subtracting simultaneous baseline `0.020208 USDT` from `0.022208 USDT` recovers `0.800 USDT` exact unless split into fixed denominations), payroll headcount, full payroll manifest (caveat: if leftover surplus is publicly refunded back to the deposit address as in our demo, `deposit - refund` publicly reveals net period spend + fees; keep surplus shielded in production), and peer contractors' payslips (v2 slips pad to a fixed `2^8 = 256`-leaf tree with `paddedDepth >= 8` and no `seq` so even tree depth cannot leak a headcount lower bound).
- **Selectively disclosed to the auditor:** read-only `nullifyingKey` + `spendingPublicKey` for one single-period wallet + pre-payment EIP-191 signed manifest root. Because `getNullifyingKey()` has no time-range scope, Veilroll enforces **one fresh payer identity wallet per payroll period** (never reused after close).
- **Still public on BSC:** the shielding deposit (payer identity address, token, amount, timestamp), every private-to-public withdrawal (recipient, amount, relayer fee, timestamp), public relayer fees on private transfers, raw `NewCommitment` / `Nullified` counts per transaction, and the fact that the payer identity used Hinkal. Empirical 400k-block BSC mainnet Hinkal measurements (reproducible via [`scripts/analyze-shallow-pool.mjs`](scripts/analyze-shallow-pool.mjs); `n = 32` spends across 44 txs: 12 deposits, 32 spends; ~1,363 cumulative commitments, ~9.5 leaves/day over the 1,337-leaf baseline) show that **100%** of spends within 15 min / 1 h had `<= 3` candidate deposits (note: in the 15 min window, `16/32` spends had `0` candidate deposits in-window, meaning their source deposit occurred earlier; **65.6%** at 6 h, **18.8%** at 24 h; **84.4%** occurred within 1 h, min delay 13 blocks ≈ 6 s). Veilroll's Payer Privacy Firewall surfaces these exact empirical risks — and deliberately red-flags our own 2026-12-18 mainnet demo (`FEE_REVEALS_AMOUNT`, `PUBLIC_REFUND_LINKS_DEPOSIT`, `PUBLIC_FUNDING_LINK`, `DEPOSIT_TO_FIRST_SPEND_DELAY`, `PUBLIC_PAYOUT_LINKABILITY`).
- **Candid Hinkal Enclave Disclosure & Offline Sigstore Transparency Verification:** In `@hinkal/common@0.4.2` (`encryptDecryptUtxo`), every encrypted output is sealed to **both** the recipient's public key **and** Hinkal's `ENCLAVE_PUBKEY`. Local proving (`generateProofRemotely: false`) keeps viewing/spending keys off Hinkal servers, and the Veilroll auditor never contacts Hinkal — however, whoever controls Hinkal's enclave key can decrypt note contents. Privacy is enforced toward the public and peer contractors, not toward Hinkal's enclave operator. To make this trust boundary cryptographically inspectable offline, Veilroll v3 embeds and verifies Hinkal's official `Hinkal-Protocol/Hinkal-API-Enclave` production `digest.txt` + `bundle.json` (`sha256:d4ed869e…71dd`, commit `5f83578d…b185`, Rekor `logIndex: 4,439,421,211`) in pure JS across all three Sigstore layers: **Fulcio Intermediate CA ECDSA P-384/SHA-384** over the leaf X.509 cert (blocking self-signed certs), **Rekor v1 ECDSA P-256/SHA-256 SET** over the canonical transparency log entry (blocking forged SETs), and **leaf ECDSA P-256** over `digest.txt` with exact `enclaveApiGcp.yaml` workflow SAN matching — while candidly noting that live Sigstore TUF root rotation, CT/Rekor Merkle inclusion proofs, and live GCP Confidential Space `/attestation?nonce=<uuid>` JWT checks remain outside an air-gapped static browser.

### Cryptographic Foundations & Security Literature

Veilroll's v3 architecture directly implements defenses grounded in peer-reviewed privacy systems and real-world Hinkal security disclosures:

- **Garman, Green & Miers (Financial Cryptography, FC 2017)**, *Accountable Privacy for Decentralized Anonymous Payments* (`ePrint 2016/061`): motivates scoped viewing-key disclosure and Veilroll's `veilroll/v3/corporate-delegation` EIP-191 certificates binding disposable single-period payer EOAs to long-term corporate treasuries without revealing cross-period history.
- **Cecchetti, Zhang, Ji, Kosba, Juels & Shi (ACM CCS 2017)**, *Solidus: Confidential Distributed Ledger Transactions via PVORM*, and **Wüst, Kostiainen, Delius & Čapkun (ACM CCS 2022)**, *Platypus: A Central Bank Digital Currency with Unlinkable Transactions and Privacy-Preserving Regulation*: inform Veilroll's enforced per-line/period budget caps (`runner` & `@veilroll/mcp`) paired with unlinkable shielded contractor transfers and exact-wei conservation proofs.
- **Zcash ZIP 310 / ZIP 316 (Unified Viewing Keys)**: guides Veilroll's strict separation between read-only viewing material (`nullifyingKey` + `spendingPublicKey`), zero-secret MCP verification/guarding, and offline spending authority.
- **Hinkal July 2026 Legacy-Note Double-Spend Post-Mortem (2026-12-07)** & **BlockSec Analysis**: documents the `$797K` legacy-note `py = e * nk` product-invariance double-spend, directly addressed by Veilroll's `legacy-note.ts` invariant checks (`auditDoubleSpendInvariants`), `G5-01` `stealthAddress` ownership verification, and Tamper Lab Attack #6.
- **Kappos, Yousaf, Maller & Meiklejohn (USENIX Security 2018)**, *An Empirical Analysis of Anonymity in Zcash*, **Mariani, Perešíni & Homoliak (`arXiv:2504.20296v2`, 2025)**, *SoK: Cryptocurrency Mixing and Anonymity*, and **Cristodaro, Kraner & Tessone (`arXiv:2510.09433v3` & `arXiv:2510.09443v3`, 2025)**: motivate Veilroll's empirical 400k-block BSC shallow-pool study and the Fixed-Denomination Auto-Splitter + Poisson Randomized Delay Scheduler (`15m / 30m / 1h / 24h`) mitigating single-transaction 25 bps `flatFee` salary inversion (advisory split plan; multi-payee interleaving required against leg summation).
- **Acharya (`arXiv:2511.15712v1`, 2025)**, *Secure Autonomous Agent Payments: Verifying Authenticity and Intent in a Trustless Environment*: reinforces `@veilroll/mcp`'s zero-secret gateway architecture, canonical `approvalTicketSha256` parameter binding, and strict `untrusted_text` quarantine across all payment verbs (including Hinkal `deposit_and_withdraw` / `private_routing`).

### Known Limits, Abuse Risks & Next Milestones

- **Limits:** Public BSC RPCs prune historical logs (~250k blocks) and state (~5k blocks), so full leaf-0 root verification requires an archive-capable log export (included at `packages/audit/test/fixtures/hinkal-newcommitments-all-1337.jsonl`) plus live tail scan.
- **Abuse risks:** Shielded transfers could be misused to obscure illicit payments. Hinkal applies start-up address screening (`/monitor`) at wallet initialization, and Veilroll's auditor view exists specifically to make payroll verifiable and accountable.
- **Completed live mainnet proof (4/4 Hinkal Patterns LIVE — 6 Real Mainnet Txs):** Executed full end-to-end BSC mainnet payroll run (`2026-12-18-mainnet-proof`, 2.00 USDT deposited via local proving, 0.80 USDT private stealth transfer + 0.80 USDT public withdrawal + 0.3061 USDT refund sweep) reconciled offline with `status: PASS`, `difference: 0` wei, `0` warnings (full 1,363-leaf root verified on 2026-12-19 at block `140,237,525`), and `0` Hinkal API calls, **plus** live BSC mainnet Hinkal Private Routing (`depositAndWithdraw` via `DepositOnChainUtxos` `0x5c67…02B0`, `scheduleId: 930c0b1a77e6f411751bd091`: `1.02408160 USDT` deposit at block `141,260,155` → `1.00 USDT` relayed payout at block `141,260,216`, `$0.0452 USD` total net fee, reconciled offline via `@veilroll/audit` with `status: PASS`, `0` wei delta, and 1/1 BN254 Poseidon4 commitment match). Demo principal recovered back to treasury; linkage disclosed transparently below.
- **Next milestones:** Shielded-treasury funding (eliminating the public treasury→period-EOA funding link), multi-token batch payroll (USDC/FDUSD alongside USDT), hardware-wallet signing for the single-period funding tx, live CLI GCP Confidential Space JWT cross-verification alongside our offline Sigstore checker, and optional split-key enclave transparency proofs if Hinkal exposes opt-out or threshold viewing keys.

---

## Verification, Tests & Mutation Audit

All artifacts, red-team remediation records ([`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md) — **23/23 findings fixed**: 13 Gate-3 + 2 Gate-5 `G5-01`/`G5-02` + 8 Gate-6 v2 independent audit fixes), and observed on-chain hashes are indexed in [`evidence.json`](evidence.json).

### Automated Test Suites (269 / 269 Passing)

| Package | Command | Result | Scope |
|---|---|---|---|
| `@veilroll/core` | `npm test -w packages/core` | **22 / 22** (2 files) | Pure-JS SHA-256 & 64-hex padding, BN254 Poseidon4, v1 + v2 `2^8` padded payslips (`paddedDepth >= 8`), `private_routing` manifest & `DepositOnChainUtxos` parsing, 3-tier `AuditBundleV2` verifier, offline `Hinkal-API-Enclave` Sigstore/DSSE ECDSA P-256 verifier, 2026-07 legacy-note `py = e * nk` double-spend proofs & invariants, anti-25 bps `flatFee` denomination splitter + Poisson scheduler, Corporate EIP-191 Delegation Certificates, zero-key `@hinkal/mcp@0.0.8` Policy Guard (incl. `deposit_and_withdraw` / `private_routing`), data-backed Privacy Firewall, and lossless accounting CSV |
| `@veilroll/audit` | `npm test -w packages/audit` | **179 / 179** (12 files) | Reconciliation, Hinkal Private Routing (`depositAndWithdraw` / `DepositOnChainUtxos` `0x5c67…02B0`) live 2026-12-24 BSC mainnet receipt reconciliation (1/1 Poseidon4 match, 0 wei delta) & foreign-funder fail-closed checks, deposit-siphon/relayer-fee/period-replay/BN254/G5-01 stealthAddress-ownership/v3 duplicate-nullifier double-spend red-team regressions, SDK-vs-core Poseidon4 parity, zero-Hinkal-call & behavioral CLI canary redaction isolation (`src/` + `scripts/audit-live.ts`), RFC 4180 CSV & fast-check properties, 1,337-leaf Merkle root parity, real BSC tx ABI parsing |
| `@veilroll/runner` | `npm test -w packages/runner` | **42 / 42** (4 files) | Exclusive `O_CREAT \| O_EXCL` lockfile, verified-tx crash recovery, Hinkal Private Routing (`depositAndWithdraw` with `txCompletionTime` & crash-safe no-auto-resend), dual-armed gate, cumulative `totalMax` & 6-UTXO caps, shallow-pool Privacy Firewall & denomination-split schedule plan integration, fsync schema-validated journal, dual-RPC `eth_chainId` & receipt checks |
| `@veilroll/mcp` | `npm test -w packages/mcp` | **7 / 7** (1 file) | All 5 offline MCP tools (`verify_bundle`, `verify_payslip`, `plan_payroll`, `guard_hinkal_mcp_call` for `@hinkal/mcp@0.0.8` incl. `deposit_and_withdraw`/`private_routing`, `verify_attestation_and_delegation`), hard rejection of private keys/mnemonics, strict `untrusted_text` prompt-injection quarantine, esbuild dependency-graph isolation (0 Hinkal/audit/fs), runtime network-block test |
| `@veilroll/web` | `cd apps/web && npm test` | **19 / 19** (1 file) | First-fold 4/4 LIVE BSC mainnet Hinkal pattern strip (all 6 real mainnet txs), zero-network in-browser EIP-191 signing (`window.ethereum` `personal_sign` + ephemeral demo key with `connect-src 'none'` intact), single `@veilroll/core` engine (zero duplicate `reconcileOffline`), live 3-tier BSC mainnet bundle + 6 real-mainnet tamper attacks (incl. Attack #6 Legacy-Note Double-Spend), offline `Hinkal-API-Enclave` Sigstore verifier, real `L001` v1 & v2 slips with Expected Employer binding + Corporate EIP-191 Delegation verifier, Anti-`flatFee` Denomination Splitter & Poisson scheduler, self-red-flagging Privacy Firewall, 1,363-leaf 64-hex Merkle root alignment, zero duplicate crypto / zero `dangerouslySetInnerHTML` / zero external calls |

### Stryker Mutation Audit (`@veilroll/audit`, 6-Module Baseline)

**94.86% overall mutation score** across **1,706** generated mutants (`1,586` killed + timeout, `79` survived, `7` no coverage, `34` runtime errors — `1,586 + 79 + 7 + 34 = 1,706`; score = `1,586 / 1,672`). Note: this table records the 6-module baseline run; `src/decrypt.ts` has since been added to `packages/audit/stryker.config.json` for subsequent runs.

| File | Mutation Score | Killed + Timeout | Survived | No Coverage | Runtime Errors |
|---|---:|---:|---:|---:|---:|
| `src/commitment.ts` | **100.00%** | 41 | 0 | 0 | 0 |
| `src/manifest.ts` | **97.13%** | 473 | 14 | 0 | 34 |
| `src/reconcile.ts` | **96.91%** | 564 | 18 | 0 | 0 |
| `src/txparse.ts` | **92.91%** | 118 | 8 | 1 | 0 |
| `src/merkle.ts` | **90.80%** | 158 | 16 | 0 | 0 |
| `src/events.ts` | **88.89%** | 232 | 23 | 6 | 0 |
| **Total (6 files)** | **94.86%** | **1,586** | **79** | **7** | **34** |

### Live BSC Mainnet End-to-End Proof — 4/4 Hinkal Patterns LIVE (6 Real Mainnet Txs)

Executed via `@veilroll/runner` (`VEILROLL_ARMED=1`, `"armed": true`, `generateProofRemotely: false`) from single-period payer `0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8` on BNB Smart Chain Mainnet (`chainId: 56`):

| Step | Amount / Detail | Block | BSC Mainnet Transaction |
|---|---|---:|---|
| **01 · Deposit (Public → Shielded)** | `2.00 USDT` into Hinkal pool (`0x7cb6…Cfa4`, local Groth16) | `140,090,452` | [`0x3e32e6f6…72787`](https://bscscan.com/tx/0x3e32e6f62f07b63559debf98a4fd79684ecdfee12f95bba7a159d9e0ac972787) |
| **02 · Line 1 (`L001`, Shielded → Shielded)** | `0.80 USDT` (+ `0.0222 USDT` relayer fee); recomputed BN254 Poseidon output commitment `0x14216f0d…04e8` matched 1/1 | `140,090,577` | [`0xad37a594…ce3d`](https://bscscan.com/tx/0xad37a5943957863fbc88f1625c0f44b82c4ab6a7259b33127f014f8e5506ce3d) |
| **03 · Line 2 (`L002`, Shielded → Public)** | `0.80 USDT` (+ `0.0202 USDT` relayer fee); ERC-20 `Transfer` `logIndex: 519` | `140,091,003` | [`0x2a6ec93d…e88`](https://bscscan.com/tx/0x2a6ec93dbdcace5a0779505a1fed59cb3645bc25b54666e07f1173915cd85e88) |
| **03 · Runner Auto-Refund** | `0.30605255 USDT` returned to single-period payer (`0.0626 USDT` total fees, `0.0313 USDT` unspendable dust) | `140,091,093` | [`0x4c725b73…ef20`](https://bscscan.com/tx/0x4c725b731185c169ff57e7711a1051534f13a690a9e913093c08edf0af01ef20) |
| **04 · Private Routing Deposit (`P→P` · `depositAndWithdraw`)** | `1.024081603456367545 USDT` gross via `DepositOnChainUtxos` (`0x5c67…02B0`, `1,022,666` gas, `scheduleId: 930c0b1a77e6f411751bd091`); on-chain UTXO `NewCommitment` `0x27c00140…ac01` (`logIndex: 377`) recomputed 1/1 via BN254 Poseidon4 | `141,260,155` | [`0x5cdbbe5d…609c`](https://bscscan.com/tx/0x5cdbbe5dd5220e93a822c34b3dae8e0b9f7fb47d751a68ea2f157feab11c609c) |
| **04 · Private Routing Withdraw (`P→P` · Completed)** | `1.00 USDT` net payout to `0xb892…2939` (`logIndex: 283`, `503,902` gas) + `0.024081603456367545 USDT` relayer fee (`logIndex: 282`, `flatFee` + `25 bps`; **`$0.0452 USD`** total net fee); `Nullified` `0x043d29ff…4c0b`; `@veilroll/audit` **`status: PASS`**, **`difference: 0` wei**, `reportHash: 956a2008…d208` | `141,260,216` | [`0x21c6f856…df4f`](https://bscscan.com/tx/0x21c6f856b9a38a942afda93b581a255896d77fdcdb2ba6c53d0d0502be1fdf4f) |
| **Offline `@veilroll/audit` (Full Root-Checked)** | Dual-RPC (`bsc.rpc.blxrbdn.com` + `bsc-dataseed.binance.org`), **0 Hinkal API calls**, **`status: PASS`**, **`warnings: []` (0 warnings)**, full 1,363-leaf root matched (`0x0927888b…2232` at block `140,237,525`), `L001 PASS`, `L002 PASS`, `PR-01 PASS`, `nonPayroll: 0`, **`difference: 0` wei**, `reportHash: 4aed045b…f1c` (initial 2026-12-18 no-root-check run: `8d9055ad…8d1`; 2026-12-24 Private Routing run: `956a2008…d208`) | `140,090,440–141,260,216` | Indexed in [`evidence.json`](evidence.json), [`private-routing-mainnet-2026-12-24.json`](packages/audit/test/fixtures/private-routing-mainnet-2026-12-24.json) & [`mainnetProofBundle.ts`](apps/web/src/data/mainnetProofBundle.ts) |

*Mainnet proof & offline auditor disclosure:* During the initial 2026-12-18 proof run, the payer exported `nullifyingKey` via Hinkal SDK (`prepareEthersHinkal`, whose init hits Hinkal `/monitor`), while the offline `@veilroll/audit` reconciliation itself made **0 Hinkal API calls** and ran without historical leaf-0 Merkle root verification (`reportHash: 8d9055ad…8d1`, recorded as a warning). On 2026-12-19, we archived all 4 raw BSC mainnet tx/receipt/block payloads plus the full tail `NewCommitment` delta through block `140,237,525` and re-ran full root-checked reconciliation (`status: PASS`, `warnings: []`, `difference: 0` wei, `reportHash: 4aed045b…f1c`, **0 Hinkal API calls**) and exported a zero-secret `AuditBundleV2` (`bundleSha256: 0aeb9786…910`) + real offline-signed `L001` contractor Proof-of-Payment slip (`apps/web/src/data/mainnetProofBundle.ts`) directly verifiable in the browser with `connect-src 'none'`. With [`packages/audit/scripts/audit-live.ts`](packages/audit/scripts/audit-live.ts) (`npm run audit:live -w packages/audit`), any independent auditor holding exported read-only viewing keys (`VEILROLL_NULLIFYING_KEY` + `VEILROLL_SPENDING_PUBKEY`) can reproduce this check with strictly **0 Hinkal API calls**, optional `NODE_USE_ENV_PROXY=1` + `HTTPS_PROXY` RPC transport, `--require-root-check`, and `--export-bundle`.

*Demo recovery disclosure:* After completing the offline audit above, the test contractor wallet withdrew `0.76 USDT` (`0xa3f46424…3034`) and the single-period payer swept its `0.3061 USDT` refund (`0xe2946592…814`) back to the demo treasury wallet. In production payroll, contractors keep their shielded funds and never sweep back to the employer's treasury.

### Mainnet Cryptographic Proofs (Read-Only / Unsigned)

- **1,363-Leaf On-Chain Merkle Root Parity (2026-12-19):** Rebuilt all 1,363 leaves (1,337 historical leaves from blocks `112,880,948–139,968,208` + 26 subsequent mainnet leaves including all 4 Veilroll payroll txs) and matched `getRootHash()` = `0x0927888b767711fe268bdbbdb0e824477f56f3d4517b53bc101c436f24f82232` and `m_index()` = `1,363` at block `140,237,525` on both `bsc.rpc.blxrbdn.com` and `bsc-dataseed.binance.org` (earlier 1,339-leaf checkpoint at block `140,053,520`: `0x02e827f4b47104e971486cb02e331adf7fef6b6af521c6955cd5484ef9657eec`).
- **Mainnet Local-Proving Calldata Proof:** `packages/audit/scripts/verify-deposit.ts` and `packages/runner/scripts/dry-run-mainnet.ts` built unsigned 3,364-byte `transact()` deposit calldata (`timeStamp = 1797581218`, `0.1 USDT`, `generateProofRemotely: false`) against BSC mainnet; calldata commitment (`0x2a33e4de…ad900d`) matched decrypted note and recomputed Poseidon commitment 1/1 (`signed: false, sent: false`).

---

## Reproduction Steps

### Prerequisites

- Node.js `>= 22.0.0` and npm `>= 10`
- No API keys or wallet private keys required for testing, offline auditing, or static web build.
- Environment variables used only when running `@veilroll/runner` in live CLI mode (never needed for tests or web):
  - `VEILROLL_ARMED` (must equal `1` alongside `"armed": true` in settings JSON)
  - `VEILROLL_KEY_FILE` (path to a 32-byte hex key file for the single-period payer wallet)

### Run Core Audit & Runner Tests

```bash
npm install
npm run typecheck
npm test
```

### Run & Build the Static Web Workbench

```bash
cd apps/web
npm install
npm run typecheck
npm test
npm run build
```

The static production bundle is emitted to `apps/web/dist/` (includes `public/_headers` for Cloudflare Pages strict CSP & security headers).

### Optional Read-Only Mainnet Verifications & Offline MCP (Zero Funds)

```bash
# Re-verify full leaf-0 Merkle root against dual public BSC RPCs
npx tsx packages/audit/scripts/verify-root.ts packages/audit/test/fixtures/hinkal-newcommitments-all-1337.jsonl

# Run zero-private-key, zero-Hinkal-API offline live auditor (supports --require-root-check, --export-bundle, and NODE_USE_ENV_PROXY=1 HTTPS_PROXY=...)
npm run audit:live -w packages/audit -- --help

# Run zero-secret, zero-network offline MCP server (stdio)
npm run start -w packages/mcp

# Build unsigned local-proving deposit calldata & verify commitment recomputation (downloads ~34 MB zkey)
npm run verify:deposit -w packages/audit

# Execute read-only mainnet dry-run (ephemeral zero-balance wallet; signed: false, sent: false)
npm run dry-run:mainnet -w packages/runner

# Fetch live BSC Mainnet Hinkal Private Routing (depositAndWithdraw) fee quote (read-only)
npm run private-routing:mainnet -w packages/runner -- --quote --amount 1.00
```

---

## Disclosures

- **Simulated / Live Components:** The static web workbench (`apps/web`, hosted at [https://veilroll.sidecoo.com](https://veilroll.sidecoo.com)) embeds the zero-secret `AuditBundleV2` (`apps/web/src/data/mainnetProofBundle.ts`) built from the real 4-transaction BSC mainnet payroll run (`0x3e32e6f6…`, `0xad37a594…`, `0x2a6ec93d…`, `0x4c725b73…`) and verifies it offline through the single `@veilroll/core` engine across 3 explicitly separated trust tiers (**Tier 1**: raw BSC receipt ABI + BN254 Poseidon4 commitment recomputation + post-July-2026 double-spend invariants + EIP-191 manifest & Merkle root; **Tier 2**: self-reported RPC tx/block/commitment anchors for direct BscScan cross-check — no browser MPT proof; **Tier 3**: viewing-key conservation self-attested via committed `packages/audit/scripts/sign-bundle.ts` using a dedicated Veilroll team attestation key, `reportHash: 4aed045b…f1c`, 1,363-leaf root `0x0927888b…2232` at block `140,237,525`, 0 warnings), alongside a **6-Attack Tamper Lab** (including Attack #6 simulating the 2026-07 `py = e * nk` legacy-note double-spend), an offline `Hinkal-API-Enclave` Sigstore transparency verifier pre-loaded with the real 2026-12-21 production snapshot (with explicit offline trust-root boundaries), real offline-signed `L001` v1 & v2 (`2^8` padded) contractor Proof-of-Payment slips with Expected Employer binding, and an explicitly labeled offline demo Corporate Legal Entity EIP-191 Delegation Certificate. Browser planning & denomination-splitting mode never broadcasts transactions or contacts RPCs; optional in-browser EIP-191 manifest & corporate delegation signing uses local `window.ethereum` (`personal_sign` over EIP-1193 IPC) or an explicitly labeled in-memory ephemeral demo key while keeping strict CSP `connect-src 'none'` 100% intact. The exported printable output is an arithmetic **Payroll Reconciliation Report**, not a CPA legal attestation.
- **Shared Components Disclosure:** None — Veilroll is a standalone codebase built specifically for the Hinkal BNB Chain track. It follows the common repository schemas for `evidence.json`, `visibility.json`, and `THREAT-MODEL.md` and shares no runtime smart contracts, relayers, or frontend libraries with other projects.
- **Third-Party Packages:** `@hinkal/common@0.4.2`, `@modelcontextprotocol/sdk`, `ethers@6.17.0`, `poseidon-lite`, `react@19`, `vite@6`, `vitest@3`, `fast-check`, `@stryker-mutator/core`.
- **Demo Video Narration:** Spoken narration in the demo video uses synthesized English voiceover.
- **License:** [MIT](LICENSE).
