# Veilroll — Threat Model

Private contractor payroll on BNB Chain mainnet with Hinkal, plus an auditor view that reconciles against the chain instead of trusting the payer's report. Overview: `README.md`. Visibility data: `visibility.json`. Hinkal SDK and chain facts: `docs/hinkal-findings.md`. Red-team audit & remediation log: `docs/REDTEAM-REPORT.md`.

Scope of every guarantee below: one **payer identity** (a fresh wallet used for exactly one payroll period, never reused), on BNB Chain, from the block it was created to the block the report covers.

## 1. What is protected (Selective Visibility)

Actors: **Public** (anyone reading BSC), **Contractor** (one payee), **Payer**, **Auditor** (holds the period viewing key and the signed manifest), **Hinkal relayer**, **Hinkal enclave** (Hinkal's TEE service and whoever controls its key).

| Fact | Public | Contractor | Payer | Auditor | Hinkal relayer | Hinkal enclave | How |
|---|---|---|---|---|---|---|---|
| That the payer paid this contractor | no (timing/amount correlation possible) | own line | yes | yes, verified on-chain | sees the spend tx it relays, not the contractor's identity | yes | Funds move through the shielded pool; the auditor recomputes each payout from chain data |
| Amount paid to a private-address contractor | no | own | yes | yes | yes (`adminData` carries plaintext token & amount for fee validation) | yes | Private→private transfer; note sealed to recipient + enclave, relayer receives `adminData` for fee checks |
| Amount and address of a public-address contractor | yes (pool → address, amount) | own | yes | yes | yes | yes | Private→public withdrawal is an ERC-20 transfer from the Hinkal contract |
| Other contractors' lines | no | no | yes | yes | no | no | A payslip carries one line, its salt and a Merkle proof |
| Full payroll manifest | no | no | yes | yes | no | no | Given to the auditor off-chain, signed before payment |
| Payroll total and headcount | no | no | yes | yes | no | no | Only in the auditor-version signature |
| Deposit amount (shielded into the pool) | yes | no | yes | yes | no | yes | Shielding is a public ERC-20 transfer |
| Payer identity address | yes (made the deposit) | yes (signs the payslip) | yes | yes | yes | yes (`/monitor` screening at start-up) | One fresh address per period |
| Contents of every note (amount, token, owner's stealth address) | no | own notes | own notes | the payer identity's notes | no | **yes** | The SDK seals every output to the recipient's key **and** to Hinkal's enclave public key |
| Viewing key | no | no | yes | yes | no | not in local-proving mode | Exported with `getNullifyingKey()`; the auditor tool never contacts Hinkal |
| Contractors' later activity | no | yes | no | no | if relayed | yes (via notes) | Private-address contractors withdraw when and how they choose |

**Data sent to Hinkal even with local proving:** the payer address at start-up (`/monitor`); to the relayer, the proof plus commitment-validation data (input and output commitments, nullifiers, timestamp, amounts needed to validate fees) and admin metadata (operation type, token, amount). The enclave can decrypt every note because each output is also sealed to its public key. Local proving keeps the viewing key and spending key material off Hinkal's servers; it does not hide note contents from the enclave.

**Still public:** the deposit (address, token, amount, time); every withdrawal from the pool (recipient, amount, time) and every relayer fee; the number of `Nullified` and `NewCommitment` events per tx; that the payer identity used Hinkal. With about 19 new commitments per day in the BNB pool, an observer can try to link the deposit to the payouts that follow by timing and amount; relayer fees can also hint at amount ranges. See §4.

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
| Hinkal enclave | Every note's contents (sealed to its key); key material only when remote proving is used | Read all payroll relationships and amounts | Full deanonymisation towards whoever controls the enclave key | Stated plainly; local proving keeps keys off its servers; we cannot remove the enclave seal without changing the SDK |
| Hinkal relayer | Proof, commitment-validation data, admin metadata, client IP | Censor, delay, charge within the quoted fee | Payouts delayed | Fee quoted before sending; intent journal; no automatic resend |
| Hinkal start-up screening (`/monitor`) | Payer address | Refuse service | Payroll blocked | Error surfaced; fresh address per period |
| Hinkal contracts (owner: timelock `0x65C6…97c0`) | — | Upgrade under its governance | Loss of pooled funds | Mainnet demo exposure capped at 1–2 USDT, swept back immediately after verification |
| BSC RPC | Which txs the auditor reads | Omit or alter events | Wrong report | Two RPCs must agree; commitment index continuity and on-chain root check; mismatch → "data incomplete" |
| Payer | Everything for the period | Report a fake payroll | — | Signed root given to the auditor before payment; report built from chain data |

## 4. Attackers and attacks

| Attacker | Capability | Goal | Attack | Defence | Test |
|---|---|---|---|---|---|
| Chain observer | All BSC data | Link payer to contractors, learn pay | Match the deposit to later withdrawals by amount and time; infer amounts from fees | Private-address payouts; deposit amount not equal to payroll total; fee hints disclosed | `docs/hinkal-findings.md` (pool depth & fee observations) |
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

## 8. Evidence

`evidence.json` indexes observed BSC mainnet Hinkal transaction fixtures, the 1,339-leaf on-chain Merkle root parity proof, the unsigned local-proving deposit calldata verification, the completed 2026-12-18 live BSC mainnet payroll proof transactions (`0x3e32e6f6…`, `0xad37a594…`, `0x2a6ec93d…`, `0x4c725b73…`) and offline reconciliation report (`reportHash: 8d9055ad…8d1`), automated test suites (`@veilroll/audit`, `@veilroll/runner`, `@veilroll/web`), the Stryker mutation audit baseline, and `docs/REDTEAM-REPORT.md`. During the 2026-12-18 mainnet proof run, the payer exported `nullifyingKey` via Hinkal SDK (`prepareEthersHinkal`, whose init hits Hinkal `/monitor`), while the offline `@veilroll/audit` reconciliation itself made 0 Hinkal API calls and ran without historical leaf-0 Merkle root verification (recorded as a warning because public RPCs prune historical logs); with the committed `packages/audit/scripts/audit-live.ts`, an independent auditor holding exported viewing keys (`VEILROLL_NULLIFYING_KEY` + `VEILROLL_SPENDING_PUBKEY`) runs with strictly 0 Hinkal API calls and optional `--require-root-check`.
