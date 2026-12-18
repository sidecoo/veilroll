# Hinkal facts this project relies on (checked 2026-12-18)

Labels: **[src]** read in the published package `@hinkal/common` 0.4.2; **[chain]** read from BSC mainnet; **[api]** unauthenticated read-only HTTP call; **[docs]** official docs.

## BNB Chain support

- BNB (chain 56) is built in; main contract `0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4`, helper `0x22EC8949E47795E01A8e42D60f7681075071fD95`. **[src]** `constants/deploy-data/deploy-data-bnbMainnet.json`
- The contract has code, its owner is the timelock `0x65C649917Df3359FbADdf262adb8Aa8e486897c0`, and it has no `paused()` getter. **[chain]**
- Token list comes from Hinkal's server: 51 tokens on chain 56 including USDT `0x55d398326f99059fF775485246999027B3197955` (18 decimals). **[api]**
- The relayer answers `get-idle-relay` for chain 56 with an address that is in the helper's on-chain relay list. **[api]** **[chain]**

## Fees and minimums

- No minimum amount constant in the SDK. Private send and shield variable rate: 25 bps. **[src]** `constants/protocol.constants`
- Observed on mainnet (USDT withdrawals): 0.2 → fee 0.021; 1.0 → 0.0211; 22.99 → 0.0762, i.e. about 0.0205 USDT fixed + 0.25%. **[chain]** e.g. tx `0x984f7279845f82c3563569560aeb9103c2fda045e07254bc2d3b90eb4dc8d095`

## Keys and viewing

- Identity is derived from a wallet signature over a fixed message; `getNullifyingKey()` exports the key that a read-only session (`initUserKeysWithNullifyingKey`) uses to decrypt the account's notes. A read-only session cannot transfer or withdraw. **[src]** `services/Hinkal`; README "Read-only sessions"
- By default (`generateProofRemotely = true`) proofs and balance queries go to Hinkal's enclave server with key material encrypted to the enclave; with `generateProofRemotely: false` the client decrypts locally from public snapshot data. **[src]** `data-structures/Hinkal/Hinkal`, `API/enclaveUtxoCalls`
- Proving keys for local proofs: 34 MB (1x2x1) to 77 MB (1x6x1) zkeys. **[api]**

## Payments

- `transfer` (private → private) takes one recipient private address (6-part format from `getRecipientInfo()`; no registration needed). `withdraw` (private → public) takes one recipient address. `depositAndWithdraw` pays several public addresses through relayer-scheduled withdrawals. **[src]**
- At start-up the SDK sends the connected wallet address to Hinkal's `/monitor` endpoint for compliance screening. **[src]** `internal/monitorConnectedAddress`

## What the chain shows

- The contract emits `NewCommitment(uint256 commitment, int256 index, bytes encryptedOutput)` and `Nullified(uint256 nullifier)`. **[src]** ABI in the package
- A relayed withdrawal carries, in one transaction, the `Nullified` event, a USDT `Transfer` from the Hinkal contract to the recipient and a USDT `Transfer` to the relayer (fee). **[chain]** tx above
- About 50 hours ending at block 140,022,914: 44 transactions on the Hinkal contract. The pool held 1,337 commitments, 19 added in the last 24 h. **[chain]**

## Local proving in Node (ran 2026-12-18)

- With `generateProofRemotely: false`, a deposit proof was generated locally in Node for a fresh, unfunded wallet using `deposit(..., preEstimateGas = false, returnTxData = true)`, which returns the unsigned transaction without sending it: 12.1 s to initialise, 36.3 s to prove and build the transaction (including the first zkey download), about 350 MB RSS, 3,364 bytes of calldata to the Hinkal contract. **[ran]**
- The package's ESM entry fails under Node (`import { chunk } from "lodash"` from a CommonJS module); the CommonJS entry (`require`) works. **[ran]**

## Who can decrypt notes

- When the SDK builds an encrypted output, it seals it to the recipient's encryption key **and** to `ENCLAVE_PUBKEY`, Hinkal's enclave key. Whoever controls the enclave key can decrypt every note, whatever proving mode is used. **[src]** `data-structures/crypto-keys/encryptDecryptUtxo`
- A private transfer's output note uses the first segment of the recipient's private address as its stealth address, and the same timestamp as the change note; its commitment is Poseidon(amount, token, stealthAddress, timeStamp). **[src]** `functions/pre-transaction/outputUtxoProcessing`, `data-structures/utxo/Utxo`
- The relayer request carries the proof, commitment-validation data and admin metadata (operation type, token, amount). **[src]** `API/transactCallRelayer`, `functions/pre-transaction/constructAdminData`
