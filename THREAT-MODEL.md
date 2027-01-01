# Veilroll — Threat Model

Private contractor payroll on BNB Chain mainnet with Hinkal, plus an auditor view that reconciles against the chain instead of trusting the payer's report. Overview: `README.md`. Visibility data: `visibility.json`. Hinkal SDK and chain facts: `docs/hinkal-findings.md`. Red-team audit & remediation log: `docs/REDTEAM-REPORT.md`.

Scope of every guarantee below: one **payer identity** (a fresh wallet used for exactly one payroll period, never reused), on BNB Chain, from the block it was created to the block the report covers.

## 1. What is protected (Selective Visibility)

Actors: **Public** (anyone reading BSC), **Contractor** (one payee), **Payer**, **Auditor** (holds the period viewing key and the signed manifest), **Hinkal relayer**, **Hinkal enclave** (Hinkal's TEE service and whoever controls its key).

| Fact | Public | Contractor | Payer | Auditor | Hinkal relayer | Hinkal enclave | How |
|---|---|---|---|---|---|---|---|
| That the payer paid this contractor | no direct transfer link (timing/amount correlation possible, especially for short-delay Private Routing such as our 27s PR-01 test `1.0240816… → 1.00` USDT) | own line | yes | yes, verified on-chain | sees the spend tx it relays, not the contractor's identity | yes | Funds move through the shielded pool (or `DepositOnChainUtxos` for Private Routing); the auditor recomputes each payout from chain data |
| Amount paid to a private-address contractor (`Shielded → Shielded`) | approx. / exact via gas baseline (BSC sets `variableRate = 0` and embeds 25 bps inside public `flatFee`; on our live L001 tx `0xad37…ce3d`, subtracting simultaneous baseline `0.020208` from `0.022208` recovers `0.800 USDT` exact unless split into fixed denominations) | own | yes | yes | yes (`adminData` carries plaintext token & amount for fee validation) | yes | Private→private transfer inside Hinkal's shielded pool; note sealed to recipient + enclave, relayer receives `adminData` for fee checks, and public ERC-20 `flatFee` embeds a linear 25 bps surcharge |
| Amount and address of a public-address or Private Routing (`depositAndWithdraw`) contractor | **yes** (gross deposit total, each withdrawal recipient address, per-leg payout amount, payout count, and timestamps are public on BSC) | own | yes | yes | yes | yes | Private→public withdrawal and Private Routing (`depositAndWithdraw`) both emit public ERC-20 transfers from the Hinkal contract |
| Other contractors' lines | no (for `Shielded → Shielded`); yes for public / Private Routing withdrawal legs | no | yes | yes | no | no | A payslip carries one line, its salt and a Merkle proof; public / Private Routing withdrawals appear as on-chain transfers |
| Full payroll manifest | no | no | yes | yes | no | no | Given to the auditor off-chain, signed before payment |
| Payroll total and headcount | **Shielded Pool (`private`)**: no (caveat: if unused surplus is refunded publicly back to the deposit address as in our demo, `deposit - refund` publicly reveals net payroll + fees; keep surplus shielded). **Private Routing (`depositAndWithdraw`)**: **yes** — gross deposit total, per-leg gross/net amounts, and withdrawal leg count (= headcount) are publicly observable in calldata and events | v1: lower bound from Merkle proof depth (`ceil(log2 N)`); v2 padded `2^8` tree (`paddedDepth >= 8`): no | yes | yes | no | no | Shielded internal payouts hide individual amounts & headcount via v2 padded `2^8` slips; Private Routing reveals batch deposit total & payout leg count on-chain |
| Deposit amount (shielded into the pool) | yes | no | yes | yes | no | yes | Shielding is a public ERC-20 transfer |
| Payer identity address | yes (made the deposit) | yes (signs the payslip) | yes | yes | yes | yes (`/monitor` screening at start-up) | One fresh address per period |
| Contents of every note (amount, token, owner's stealth address) | no | own notes | own notes | the payer identity's notes | no | **yes** | The SDK seals every output to the recipient's key **and** to Hinkal's enclave public key |
| Viewing key | no | no | yes | yes | no | not in local-proving mode | Exported with `getNullifyingKey()`; the auditor tool never contacts Hinkal |
| Contractors' later activity | no | yes | no | no | if relayed | yes (via notes) | Private-address contractors withdraw when and how they choose |

**Data sent to Hinkal even with local proving:** the payer address at start-up (`/monitor`); to the relayer, the proof plus commitment-validation data (input and output commitments, nullifiers, timestamp, amounts needed to validate fees) and admin metadata (operation type, token, amount). The enclave can decrypt every note because each output is also sealed to its public key. Local proving keeps the viewing key and spending key material off Hinkal's servers; it does not hide note contents from the enclave.

**Still public:** the deposit (address, token, amount, time); every withdrawal from the pool and every **Private Routing (`depositAndWithdraw`, 1→N)** batch's gross deposit, per-leg gross/net amount, recipient address, payout count (headcount), and timestamps (on our 2026-12-24 PR-01 integration test, `1.024081603456367545 USDT` was deposited and `1.00 USDT` + `0.024081603456367545 USDT` fee was withdrawn to our team wallet `0xb892…2939` 27 seconds later, making that short-delay 1→1 test directly correlatable; on our 2026-12-31 1→3 fresh-payer batch from `nonce=0` wallet `0x5Fa0…4FBe`, `1.569381177676026075 USDT` funded three equal `0.50 USDT` payouts to operator-controlled fresh test wallets, which settled `+58s`–`+61s` later across blocks `142,532,605`–`142,532,612` — note that our Dec 31 script mistakenly passed relative `300` instead of a Unix timestamp deadline `Math.floor(Date.now()/1000) + 300` for `txCompletionTime`, which mapped to 1970-01-01; all call sites are now fixed behind a runtime guard rejecting values `< 1,700,000,000`, and we note candidly that Hinkal's `txCompletionTime` is a completion deadline rather than a guaranteed minimum wait time); every relayer fee (on BSC mainnet `variableRate = 0` and Hinkal embeds a 25 bps surcharge inside public `flatFee`, enabling exact amount inversion against same-period gas baselines — demonstrated on our live L001 tx `0xad37…ce3d`: `0.022208 - 0.020208 = 0.0020 / 0.0025 = 0.800 USDT`, mitigated only for `private` shielded transfers by fixed-denomination splitting; the splitter does not split `private_routing` legs); any public refund sweep (allowing `deposit - refund` net-spend bracketing); the funding tx from corporate treasury to the single-period EOA; the number of `Nullified` and `NewCommitment` events per tx; and that the payer identity used Hinkal. In a 400k-block BSC mainnet Hinkal log study (reproducible via `scripts/analyze-shallow-pool.mjs`; `n = 32` spends across 44 txs: 12 deposits, 32 spends; 1,576 cumulative leaves as of block `142,755,687`, ~9.5 leaves/day over the 1,337-leaf baseline), **100%** of spends within 15 min / 1 h had `<= 3` candidate deposits (note: `16/32` spends in the 15 min window had `0` candidate deposits in-window, meaning their source deposit occurred earlier; **65.6%** at 6 h, **18.8%** at 24 h; **84.4%** occurred within 1 h). See §4 and Veilroll's data-backed Privacy Firewall (`packages/core/src/firewall.ts`).

## 2. Leakage surfaces (BNB privacy whitepaper categories)

| Category | Handled? | How | What remains |
|---|---|---|---|
| Identity | Partly | Private-address payouts hide the contractor; one payer identity per period | Public-address payees and the deposit are visible; Hinkal screens the payer address |
| Assets & balances | Yes towards the public | Shielded notes | Deposit and withdrawal amounts; Hinkal's enclave can read notes |
| Data & credentials | Yes | Viewing key decrypted locally; payslips carry one line; no server of ours stores data | Relayer receives validation data; enclave can read notes |
| Transaction relationships | Mostly towards the public | The pool breaks the on-chain link payer → contractor | Timing/amount correlation on a shallow pool; fee-based hints |
| Intent & execution | N/A | Payroll carries no price exposure | — |

## 3. Trust assumptions

| Trusted party | Sees | Could do | If compromised | Mitigation |
|---|---|---|---|---|
| Hinkal enclave | Every note's contents (sealed to its key); key material only when remote proving is used | Read all payroll relationships and amounts | Full deanonymisation towards whoever controls the enclave key | Stated plainly; local proving keeps keys off its servers; Veilroll verifies the official `Hinkal-Protocol/Hinkal-API-Enclave` 2026-12-30 production snapshot (`sha256:a0d915f2…dd751`, Rekor `logIndex: 4,629,417,938`) offline across pinned Fulcio CA (P-384), Rekor v1 SET (P-256), leaf P-256, and `enclave-api-attestation.yml` SAN (`packages/core/src/sigstore.ts`), plus Layer 4 live GCP Confidential Space AMD SEV RS256 WebCrypto JWT cross-binding on `/` & `/pay` |
| Hinkal relayer | Proof, commitment-validation data, admin metadata, client IP | Censor, delay, charge within the quoted fee | Payouts delayed | Fee quoted before sending; intent journal; no automatic resend |
| Hinkal start-up screening (`/monitor`) | Payer address | Refuse service | Payroll blocked | Error surfaced; fresh address per period |
| Hinkal contracts (owner: timelock `0x65C6…97c0`) | — | Upgrade under its governance | Loss of pooled funds | Mainnet demo exposure capped at 1–2 USDT, swept back immediately after verification |
| BSC RPC | Which txs the auditor reads (and client IP unless proxied) | Omit or alter events; log IP | Wrong report or network metadata leak | Two RPCs must agree; commitment index continuity and on-chain root check; mismatch → "data incomplete"; optional `NODE_USE_ENV_PROXY=1` + `HTTPS_PROXY` supported in `audit-live.ts` |
| Payer | Everything for the period | Report a fake payroll | — | Signed root given to the auditor before payment; report built from chain data |

### 3.1 Cryptographic Trust Assumptions & BN254 Boundary

> **Veilroll recomputes your payroll commitments and balances from openings and receipts, without relying on Groth16 soundness. Hinkal's pool solvency still does.**

- **Deterministic Accounting (Independent of Groth16 Soundness):** Veilroll's offline auditor and browser verifier recompute BN254 Poseidon4 commitments (`poseidon4([amount, token, stealthAddress, timeStamp])`), raw ERC-20 `Transfer` logs, `0 wei` conservation equations, nullifier uniqueness, and unified full-height Merkle root parity (**1,576 leaves** at block `142,755,687`: `0x1eaa737fa81ff0df6aca3acb2a67a6930955299a242a772208b8a05d858c044b`) directly from note openings and BSC receipts. A forged Groth16 proof cannot fabricate payroll delivery or hide an arithmetic discrepancy from Veilroll's auditor.
- **Underlying Pool Solvency (Relies on BN254 Groth16):** Hinkal's shielded pool solvency and zero-knowledge spend soundness remain bound to BN254 Groth16 and its trusted setup.
- **Classical Cryptographic Primitives (Not Post-Quantum):** BabyJubJub stealth addresses, EIP-191 secp256k1 manifest/delegation signatures, Fulcio/Rekor P-256/P-384 Sigstore signatures, and GCP Confidential Space RS256 JWTs rely on classical elliptic-curve and RSA assumptions. Veilroll does **not** claim post-quantum security.

## 4. Attackers and attacks

| Attacker | Capability | Goal | Attack | Defence | Test |
|---|---|---|---|---|---|
| Chain observer | All BSC data | Link payer to contractors, learn pay | Match the deposit to later withdrawals by amount and time; infer amounts from 25 bps `flatFee` delta | Private-address payouts; closed-loop Fixed-Denomination Auto-Splitter (`exportSplitManifestCsv` + `parentLineId` reconciliation in `packages/core/src/scheduler.ts` & `packages/audit/src/reconcile.ts`) + CSPRNG Randomized Delay Scheduler (`15m / 30m / 1h / 24h`) breaking 1:1 single-tx inversion across multi-payee batches (single-payee leg-summation caveat disclosed); keep unused surplus shielded instead of public refund | `packages/core/test/v3.test.ts`, `packages/audit/test/parent-line-reconcile.test.ts`, `docs/hinkal-findings.md` |
| Double-spend / July 2026 `$797K` legacy-note class | Replays nullifiers or abuses legacy product-only `py = e * nk` notes | Re-spend a note via duplicate nullifier or substituted `(e * k^-1, nk * k)` | Drain more value than deposited or forge a second spend | Duplicate-nullifier replay & fresh-period deposit conservation checks (`packages/core/src/legacy-note.ts` + `reconcile.ts`), `G5-01` `nk`-bound `stealthAddress` ownership verification in `@veilroll/audit`, and Tamper Lab Attack #6 (pure shielded nullifier replay + BN254 `py = e * nk` explainer) | `packages/core/test/v3.test.ts`, `packages/audit/test/redteam.regression.test.ts` |
| Compromised AI Agent / prompt injection | Proposes `@hinkal/mcp@0.0.8` calls or injects text in manifests/certs | Exfiltrate keys, exceed caps, swap approved recipient, or trick LLM | Pass private key/BIP-39 mnemonic into MCP tool, override caps, or inject instructions via payee/memo/logID/legalName | Server-owned immutable policy in `@veilroll/mcp` (`packages/core/src/mcp-guard.ts`), BIP-39 + 64-hex secret hard-blocker, recipient+policy+nonce+TTL-bound approval tickets, never auto-signs, and strict `untrusted_text` quarantine | `packages/core/test/v3.test.ts`, `packages/mcp/test/mcp.test.ts` |
| Dishonest payer | Controls the identity | Hide or fake a payment | Edit the manifest after the fact; give a key of another account; skip a line; pay a different private address the same amount; siphon in deposit tx or relayer fee; replay prior-period spends; craft an output with a foreign `stealthAddress` encrypted to the payer's own encryption key | Root signed and handed over before payment (`leafHash` includes `payee`); key must decrypt the deposit note; every own output's `stealthAddress` is verified against `UserKeys.getStealthAddress(H0, nk, spendingPublicKey)` across both sealed and on-chain outputs (mismatches rejected -> `unexplained_private_output`, `FAIL`); private payouts verified by commitment recomputation; deposit shortfalls, fee-structure ceilings, period boundaries, and `relayList` enforced | `packages/audit/test/reconcile.test.ts`, `packages/audit/test/reconcile.exact.test.ts`, `packages/audit/test/redteam.regression.test.ts` |
| Data-source attacker | Controls an RPC | Hide a spend | Drop events or return malformed logs | Index continuity, dual-RPC agreement, `eth_chainId` & on-chain `getRootHash()` / `m_index()` check | `packages/audit/test/events.test.ts`, `packages/audit/test/merkle.test.ts` |
| Curious contractor | Own payslip | Learn colleagues' pay, total, headcount | Inspect the payslip | One line + salt + proof; contractor signature omits total and headcount | `packages/audit/test/manifest.test.ts`, `packages/audit/test/manifest.exact.test.ts` |
| Forged payslip | Anyone | Claim more pay | Edit the fragment or payee label | Payer signature + Merkle proof (including `payee`) + on-chain check of the payment | `packages/audit/test/manifest.test.ts`, `packages/audit/test/redteam.regression.test.ts` |
| Auditor | Has the viewing key & `spendingPublicKey` | Move funds | Spend with the key | Read-only: `nullifyingKey` and `spendingPublicKey` cannot authorise a spend; `packages/audit/scripts/audit-live.ts` never accepts private keys and never calls Hinkal endpoints | `packages/audit/test/isolation.test.ts`, `packages/audit/test/decrypt.test.ts` |
| Crash or concurrent run mid-payroll | — | Double pay or silent skip | Re-run or overlap processes | Exclusive `O_CREAT \| O_EXCL` lockfile; fsync write-ahead intent journal; recovery requires tx recipient/amount verification; no automatic resend | `packages/runner/test/runner.test.ts`, `packages/runner/test/journal.test.ts`, `packages/runner/test/redteam.regression.test.ts` |
| Front-running / sandwich | — | — | Not applicable: payroll transfers carry no price | — | — |

## 5. Problem size from real data

A public batch-payout sample measured externally on BSC mainnet: USDT `Transfer` logs in blocks 140,000,000–140,019,999 (2026-12-18 12:19–14:49 Taipei, about 2.5 hours; 2,055,139 transfers). It is an empirical sample summarized here, not a payroll census (raw 2M-transfer dataset is kept outside this lightweight repo).

| Measure | Value |
|---|---|
| Transactions paying ≥ 5 distinct addresses from one sender | 10,052 |
| …senders / recipients | 486 / 42,864 |
| Batches that look like pay (≥ 80% of legs between 10 and 5,000 USDT and round or equal) | 96 |
| …senders / recipients | 22 / 992 |
| …median / P90 amount per recipient | 150 / 2,100 USDT |
| Recipients and amounts public in those batches | 100% |

The "looks like pay" filter is our heuristic and may include non-payroll transfers.

## 6. Known limits and abuse

- Hinkal's enclave can decrypt every note; privacy is towards the public and other users, not towards Hinkal.
- Public-address payouts reveal recipient and amount; only the link to the payer is hidden, and the shallow pool makes correlation feasible.
- The viewing key reveals the whole payer identity; that is why each period uses a fresh, never-reused identity.
- The demo wallets are swept back to one treasury after the mainnet run, which links them on-chain; that is a cost of the demo, not product behaviour.
- Hinkal screens the payer address and may refuse service.
- Abuse: hiding illicit payments. Hinkal's entry screening applies; the auditor view exists to make payroll accountable.

## 7. Path to mainnet

Hinkal on BNB is mainnet only (no BNB testnet; contracts are not self-deployable). The live end-to-end payroll demonstration uses 1–2 USDT (plus minimal BNB gas) through the dual-armed `veilroll` CLI runner with local proving (`generateProofRemotely: false`), then withdraws and sweeps funds back to the treasury wallet.

## 8. Evidence & Academic References

`evidence.json` indexes observed BSC mainnet Hinkal transaction fixtures, the 1,339-leaf (`0x02e827f4…7eec`), 1,363-leaf (`0x0927888b…2232` at block `140,237,525`), and unified full-height **1,576-leaf** (`0x1eaa737fa81ff0df6aca3acb2a67a6930955299a242a772208b8a05d858c044b` at block `142,755,687`, covering Scope A leaf `#1,348`, Scope B leaf `#1,466`, and Scope C leaves `#1,556–#1,558`) on-chain Merkle root parity proofs, the unsigned local-proving deposit calldata verification, the completed 2026-12-18 live BSC mainnet payroll proof transactions (`0x3e32e6f6…`, `0xad37a594…`, `0x2a6ec93d…`, `0x4c725b73…`), the completed 2026-12-24 live BSC mainnet Private Routing (`depositAndWithdraw`) transactions (`0x5cdbbe5d…` at block `141,260,155` and `0x21c6f856…` at block `141,260,216`, reconciled PASS with `0` wei delta & `reportHash: 956a2008…d208` in `packages/audit/test/fixtures/private-routing-mainnet-2026-12-24.json`), the completed 2026-12-31 live BSC mainnet 1→3 fresh-payer (`nonce=0`, `0x5Fa0…4FBe`) equal-denomination (`0.50 USDT × 3`) batch Private Routing transactions (`0x53b83496…` at block `142,532,476` → `0x27e2637a…`, `0x2bcf7b3a…`, `0xbb2c20ee…` at blocks `142,532,605`–`142,532,612`, reconciled PASS with 3/3 Poseidon4 match, `0` wei delta & `reportHash: 30302f07…74eb` in `packages/audit/test/fixtures/private-routing-batch-2026-12-31.json`), both the initial offline reconciliation report (`8d9055ad…8d1`) and the 2026-12-19 full 1,363-leaf root-checked zero-warning report (`reportHash: 4aed045b…f1c`), the zero-secret browser `AuditBundleV2` (self-attested via committed `packages/audit/scripts/sign-bundle.ts`) + real `L001` v1 & v2 contractor Proof-of-Payment slips (`apps/web/src/data/mainnetProofBundle.ts`), the offline `Hinkal-API-Enclave` Sigstore transparency snapshot & verifier (`packages/core/src/sigstore.ts`), the 2026-07 legacy-note double-spend invariant & Tamper Lab Attack #6 (`packages/core/src/legacy-note.ts`), the anti-25 bps `flatFee` denomination splitter & Poisson scheduler (`packages/core/src/scheduler.ts`), the Corporate Legal Entity EIP-191 delegation cert engine & CLI signer (`packages/core/src/delegation.ts`, `packages/audit/scripts/sign-delegation.ts`), the zero-key `@hinkal/mcp@0.0.8` Policy Guard (`packages/core/src/mcp-guard.ts`), the reproducible shallow-pool linkability script (`scripts/analyze-shallow-pool.mjs`), automated test suites (`@veilroll/core`, `@veilroll/audit`, `@veilroll/runner`, `@veilroll/mcp`, `@veilroll/web`), the Stryker mutation audit baseline, and `docs/REDTEAM-REPORT.md` (23/23 findings fixed: 13 Gate-3 + 2 Gate-5 + 8 Gate-6). With the committed `packages/audit/scripts/audit-live.ts`, an independent auditor holding exported viewing keys (`VEILROLL_NULLIFYING_KEY` + `VEILROLL_SPENDING_PUBKEY`) runs with strictly 0 Hinkal API calls, optional `HTTPS_PROXY` transport, `--require-root-check`, and `--export-bundle`.

### Literature Cited

1. **Christina Garman, Matthew Green & Ian Miers (FC 2017)**, *Accountable Privacy for Decentralized Anonymous Payments* (`ePrint 2016/061`) — scoped selective disclosure and corporate delegation authorization without exposing full history.
2. **Ethan Cecchetti, Fan Zhang, Yan Ji, Ahmed Kosba, Ari Juels & Elaine Shi (ACM CCS 2017)**, *Solidus: Confidential Distributed Ledger Transactions via PVORM* — confidential institutional transaction ledgers.
3. **Karl Wüst, Kari Kostiainen, Noah Delius & Srdjan Čapkun (ACM CCS 2022)**, *Platypus: A Central Bank Digital Currency with Unlinkable Transactions and Privacy-Preserving Regulation* — unlinkable transfers paired with enforced spend caps.
4. **Zcash ZIP 310 / ZIP 316 (Unified Viewing Keys)** — incoming vs. full viewing key privilege isolation.
5. **Hinkal July 2026 Legacy-Note Double-Spend Post-Mortem (2026-12-07)** (`hinkal.io/july-2026-incident`; BlockSec analysis) & **`Hinkal-Protocol/Hinkal-API-Enclave` Sigstore/cosign + GCP AMD SEV Transparency Architecture (2026-12-30)**.
6. **George Kappos, Haaroon Yousaf, Mary Maller & Sarah Meiklejohn (USENIX Security 2018)**, *An Empirical Analysis of Anonymity in Zcash* & **Cross-Chain Tornado Cash Analysis (`arXiv:2510.09433`, 2025)** — empirical basis for shallow-pool denomination and timing defenses.
