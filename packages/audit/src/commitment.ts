import { getAddress } from "ethers";
import { BN254_FIELD_PRIME, canonicalPrivateAddress, parsePrivateAddress, recomputeCommitmentPoseidon, type PrivateAddress } from "@veilroll/core/src/commitment.js";
import { Utxo, initCrypto } from "./sdk.js";

export { BN254_FIELD_PRIME, canonicalPrivateAddress, parsePrivateAddress, recomputeCommitmentPoseidon, type PrivateAddress };

/**
 * Commitment of the output note a private transfer creates for `recipientPrivateAddress`:
 * Poseidon(amount, token, stealthAddress, timeStamp), built with the SDK's own `Utxo`, exactly as
 * `outputUtxoProcessing` does (first segment of the private address = stealth address).
 */
export async function recomputeOutputCommitment(args: {
  amount: bigint;
  token: string;
  recipientPrivateAddress: string;
  timeStamp: bigint | string | number;
}): Promise<bigint> {
  await initCrypto();
  const a = parsePrivateAddress(args.recipientPrivateAddress);
  const utxo = new Utxo({
    amount: args.amount,
    erc20TokenAddress: getAddress(args.token.toLowerCase()),
    H0: a.H0,
    stealthAddress: a.stealthAddress,
    encryptionKey: a.encryptionKey,
    timeStamp: BigInt(args.timeStamp).toString(),
  });
  return BigInt(utxo.getCommitment());
}
