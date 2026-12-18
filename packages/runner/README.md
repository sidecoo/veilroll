# @veilroll/runner

Payroll runner for Hinkal on BNB Chain (spec 3.3). It reads a signed-off payroll manifest (`@veilroll/audit` manifest module), shields the budget with one deposit, pays each line (private `transfer` or public `withdraw`, fee in the same token), and refunds the rest to the payer wallet. This repository only contains the program and its tests; mainnet runs are done elsewhere.

## Modes

```
tsx src/cli.ts plan     --config settings.json
tsx src/cli.ts dry-run  --config settings.json [--ephemeral]
tsx src/cli.ts live     --config settings.json
tsx src/cli.ts confirm  --config settings.json --step line:L7 --decision resend|paid --note "..." [--tx 0x..]
```

| mode | SDK | chain | journal | signs / sends |
|---|---|---|---|---|
| `plan` | not initialised | not touched | not touched | never. Prints totals, estimated fees, headroom and the step list. |
| `dry-run` | initialised (`generateProofRemotely:false`) | read-only | not touched | never. Builds the deposit with `returnTxData:true`, checks destination, token, amount and calldata shape. Transfers and withdrawals cannot be built without sending (the SDK has no `returnTxData` for them), so lines are only checked for address shape. The code path only receives `buildDepositTx` and `payerAddress`. |
| `live` | initialised | reads and sends | read and written | yes, only when armed (below). |

Without `VEILROLL_KEY_FILE`, `dry-run` needs `--ephemeral`: a throw-away zero-balance wallet that lives in memory only. The program never creates or stores a key in `live`.

## ARMED

`live` refuses unless BOTH are true, checked before the key file is read, the SDK is initialised or the journal is touched:

1. environment variable `VEILROLL_ARMED=1`
2. `"armed": true` in the settings file

The key comes from the file named by `VEILROLL_KEY_FILE` (one 32-byte hex key). Tests inject a signer-free fake adapter instead. Loaded private keys and viewing keys (`nullifyingKey`) are redacted from CLI output and error messages (`src/redact.ts`) and are never written to the journal.

## Settings

JSON, unknown keys rejected. Amounts are decimal strings in smallest units.

`chainId, hinkal, token, period, rpcUrls[], limits{perLineMax,totalMax}, armed, depositAmount, feeEstimate{flat,bps}, refundFeeReserve, confirmations, journalPath, manifestPath, startBlock`

Caps are enforced in code: every line <= `perLineMax`; sum of lines (counted from the journal across prior intents, so reruns or edited resends cannot exceed it) <= `totalMax`; `depositAmount` <= `totalMax`; the deposit must cover lines + estimated fees + `refundFeeReserve`; spending steps refuse if more than 6 unspent UTXOs exist (consolidate first). Any violation stops the run before an intent is written.

## Journal and restarts

`journalPath` is an append-only JSONL file, fsync'ed after every record.

1. Before a send: `intent` (step, method, recipient, amount, token, all unspent notes of the account with commitments and nullifiers, balance, attempt).
2. After the transaction is confirmed (`confirmations` blocks) and its effect is visible in the account's notes (spent nullifier / new balance): `result` with tx hash and block.

On every start, each step is classified from the journal plus the chain (events decrypted locally with the account's own key):

- result recorded -> paid;
- intent without result, and one of its input nullifiers is spent on chain (deposit: balance grew) -> paid, the tx is recovered from the chain and a `result` with `recovered:true` is written;
- intent without result and no effect on chain, a failed result, or an unreadable chain -> **unknown**: the run stops before sending anything and prints the steps. Nothing is ever re-sent automatically.

A human decides with `confirm`: `--decision paid` (closes the step, optional `--tx`) or `--decision resend` (allows exactly one more attempt; it applies only to the intent before it). A torn last journal line (crash while writing) is cut off; any other unreadable line stops the run.

## Not covered / open points

- The SDK's `deposit` also handles the ERC-20 allowance internally; that approval transaction is not journaled separately.
- The SDK picks input notes itself; the intent stores all unspent notes as a superset, which is enough because this runner is the account's only spender.
- The chain view re-reads events from `startBlock` on each call (fine for a one-period account).

## Tests

```
npm test -w packages/runner
npm run dry-run:mainnet -w packages/runner   # one real dry-run against the BSC RPC, nothing signed or sent
```
