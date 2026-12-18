import { Interface, getAddress, ZeroAddress, id } from "ethers";
import { sameAddr } from "./util.js";

/** Hinkal contract on BNB Chain (chain 56). */
export const HINKAL_BSC = "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4";

// Fragments copied verbatim from the `hinkalABI` string in @hinkal/common 0.4.2
// (constants/deploy-data/shared-deploy-data-evm.json.mjs). The tests compare them with the SDK's copy.
export const HINKAL_ABI_FRAGMENTS: string[] = [
  "event NewCommitment(uint256 commitment, int256 index, bytes encryptedOutput)",
  "event Nullified(uint256 nullifier)",
  "function transact(uint256[2] a, uint256[2][2] b, uint256[2] c, tuple(uint16 tokenNumber, uint16 nullifierAmount, uint16 outputAmount) dimensions, tuple(uint256 rootHashHinkal, uint256 rootHashHinkalIndex, address[] erc20TokenAddresses, int256[] amountChanges, uint256[][] inputNullifiers, uint256[][] outCommitments, bytes[][] encryptedOutputs, bytes onChainEncryptedOutput, bool[] onChainCreation, int256[] slippageValues, tuple(address feeToken, uint256 flatFee, uint256 variableRate) feeStructure, tuple(uint256 H0x, uint256 H0y, uint256 H1x, uint256 H1y, uint256 stealthAddress) stealthAddressStructure, uint256 timeStamp, uint256 calldataHash, uint256 emporiumMessage, uint16 publicSignalCount, address relay, tuple(address externalAddress, uint256 externalActionId, bytes externalActionMetadata) externalActionData, tuple(address preHookContract, address postHookContract, bytes preHookMetadata, bytes postHookMetadata) hookData, address originalSender, bytes extraData) circomData) payable",
];
const iface = new Interface(HINKAL_ABI_FRAGMENTS);
export const TOPIC_NEW_COMMITMENT = id("NewCommitment(uint256,int256,bytes)");
export const TOPIC_NULLIFIED = id("Nullified(uint256)");
export const TOPIC_TRANSFER = id("Transfer(address,address,uint256)");

export interface RpcTx {
  hash?: string;
  from: string;
  to: string | null;
  input: string;
}
export interface RpcLog {
  address: string;
  topics: string[];
  data: string;
  blockNumber?: string;
  logIndex?: string;
  transactionHash?: string;
}
export interface RpcReceipt {
  status: string;
  transactionHash?: string;
  blockNumber?: string;
  from?: string;
  to?: string | null;
  logs: RpcLog[];
}

export interface Erc20Transfer {
  token: string;
  from: string;
  to: string;
  amount: bigint;
  logIndex: number;
}
export interface CalldataOutput {
  commitment: bigint;
  encryptedOutput: string;
  tokenIndex: number;
  /** true when the receipt carries a NewCommitment event with this commitment. */
  emitted: boolean;
}
export interface CircomView {
  tokens: string[];
  amountChanges: bigint[];
  /** All input nullifiers in calldata, flattened (padding inputs included). */
  inputNullifiers: bigint[];
  outputs: CalldataOutput[];
  timeStamp: bigint;
  relay: string;
  feeToken: string;
  flatFee: bigint;
  variableRate: bigint;
  onChainCreation: boolean[];
  originalSender: string;
  dimensions: { tokenNumber: number; nullifierAmount: number; outputAmount: number };
}
export interface ParsedHinkalTx {
  txHash: string;
  blockNumber: number | undefined;
  /** Receipt status === 1. */
  success: boolean;
  from: string;
  to: string | null;
  /** `to` is the Hinkal contract that was asked for. */
  toHinkal: boolean;
  kind: "transact" | "unsupported";
  /** Only for kind "transact". */
  circom: CircomView | undefined;
  /** Every ERC-20 Transfer log of the receipt. */
  transfers: Erc20Transfer[];
  /** Transfers paid by the Hinkal contract and not to the relay (payouts to recipients). */
  payouts: Erc20Transfer[];
  /** Transfer(Hinkal -> relay): relayer fee. */
  relayerFees: Erc20Transfer[];
  /** Transfers into the Hinkal contract (deposits). */
  depositsIn: Erc20Transfer[];
  nullified: bigint[];
  newCommitments: { commitment: bigint; index: bigint; encryptedOutput: string; logIndex: number }[];
  problems: string[];
}

const num = (h: string | undefined): number | undefined => (h === undefined ? undefined : Number(BigInt(h)));

/** Decodes one Hinkal transaction from its RPC transaction object and receipt. Uses ABI decoding only. */
export function parseHinkalTx(tx: RpcTx, receipt: RpcReceipt, hinkal: string = HINKAL_BSC): ParsedHinkalTx {
  const problems: string[] = [];
  const txHash = (tx.hash ?? receipt.transactionHash ?? "").toLowerCase();
  let success = false;
  try {
    success = BigInt(receipt.status) === 1n;
  } catch {
    problems.push("receipt status is malformed");
  }
  if (!success && problems.length === 0) problems.push("receipt status is not success");
  const toHinkal = tx.to !== null && sameAddr(tx.to, hinkal);
  if (!toHinkal) problems.push("transaction is not addressed to the Hinkal contract");

  const transfers: Erc20Transfer[] = [];
  const nullified: bigint[] = [];
  const newCommitments: ParsedHinkalTx["newCommitments"] = [];
  for (const l of receipt.logs) {
    const topic0 = l.topics[0];
    let logIndex = -1;
    try {
      logIndex = num(l.logIndex) ?? -1;
    } catch {
      problems.push("malformed logIndex in receipt log");
    }
    try {
      if (topic0 === TOPIC_TRANSFER && l.topics.length === 3) {
        if (!/^0x[0-9a-fA-F]{1,64}$/.test(l.data)) throw new Error("malformed Transfer amount");
        transfers.push({
          token: getAddress(l.address.toLowerCase()),
          from: getAddress("0x" + l.topics[1]!.slice(26)),
          to: getAddress("0x" + l.topics[2]!.slice(26)),
          amount: BigInt(l.data),
          logIndex,
        });
      } else if (sameAddr(l.address, hinkal) && topic0 === TOPIC_NULLIFIED) {
        if (!/^0x[0-9a-fA-F]{1,64}$/.test(l.data)) throw new Error("malformed Nullified data");
        nullified.push(BigInt(l.data));
      } else if (sameAddr(l.address, hinkal) && topic0 === TOPIC_NEW_COMMITMENT) {
        const p = iface.parseLog({ topics: l.topics, data: l.data });
        if (p) {
          newCommitments.push({
            commitment: p.args[0] as bigint,
            index: p.args[1] as bigint,
            encryptedOutput: p.args[2] as string,
            logIndex,
          });
        }
      }
    } catch (e) {
      problems.push(`malformed receipt log ${logIndex}: ${(e as Error).message}`);
    }
  }

  let kind: ParsedHinkalTx["kind"] = "unsupported";
  let circom: CircomView | undefined;
  try {
    const p = iface.parseTransaction({ data: tx.input });
    if (p && p.name === "transact") {
      const dims = p.args[3];
      const c = p.args[4];
      const emittedCounts = new Map<bigint, number>();
      for (const n of newCommitments) emittedCounts.set(n.commitment, (emittedCounts.get(n.commitment) ?? 0) + 1);
      const outputs: CalldataOutput[] = [];
      (c.outCommitments as bigint[][]).forEach((row, t) => {
        row.forEach((commitment, j) => {
          const left = emittedCounts.get(commitment) ?? 0;
          const isEmitted = left > 0;
          if (isEmitted) emittedCounts.set(commitment, left - 1);
          outputs.push({
            commitment,
            encryptedOutput: (c.encryptedOutputs as string[][])[t]?.[j] ?? "0x",
            tokenIndex: t,
            emitted: isEmitted,
          });
        });
      });
      circom = {
        tokens: (c.erc20TokenAddresses as string[]).map((a) => getAddress(a)),
        amountChanges: [...(c.amountChanges as bigint[])],
        inputNullifiers: (c.inputNullifiers as bigint[][]).flat(),
        outputs,
        timeStamp: c.timeStamp as bigint,
        relay: getAddress(c.relay as string),
        feeToken: getAddress(c.feeStructure.feeToken as string),
        flatFee: c.feeStructure.flatFee as bigint,
        variableRate: c.feeStructure.variableRate as bigint,
        onChainCreation: [...(c.onChainCreation as boolean[])],
        originalSender: getAddress(c.originalSender as string),
        dimensions: {
          tokenNumber: Number(dims.tokenNumber),
          nullifierAmount: Number(dims.nullifierAmount),
          outputAmount: Number(dims.outputAmount),
        },
      };
      kind = "transact";
      const inCalldata = new Set(circom.inputNullifiers);
      for (const n of nullified) if (!inCalldata.has(n)) problems.push("Nullified event not present in calldata nullifiers");
    } else {
      problems.push("selector is not transact()");
    }
  } catch (e) {
    problems.push(`calldata could not be ABI-decoded: ${(e as Error).message}`);
  }

  const relay = circom && circom.relay !== ZeroAddress ? circom.relay : undefined;
  const feeToken = circom?.feeToken;
  const fromHinkal = transfers.filter((t) => sameAddr(t.from, hinkal));
  // Only transfers to the declared relay in the declared feeToken qualify as relayerFees; any other token to relay is a payout.
  const relayerFees = relay && feeToken ? fromHinkal.filter((t) => sameAddr(t.to, relay) && sameAddr(t.token, feeToken)) : [];
  const payouts = fromHinkal.filter((t) => !relayerFees.includes(t));
  const depositsIn = transfers.filter((t) => sameAddr(t.to, hinkal));

  return {
    txHash,
    blockNumber: num(receipt.blockNumber),
    success,
    from: getAddress(tx.from.toLowerCase()),
    to: tx.to ? getAddress(tx.to.toLowerCase()) : null,
    toHinkal,
    kind,
    circom,
    transfers,
    payouts,
    relayerFees,
    depositsIn,
    nullified,
    newCommitments,
    problems,
  };
}
