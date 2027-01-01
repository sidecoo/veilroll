#!/usr/bin/env node
/**
 * BSC Mainnet Hinkal Private Routing (public-to-public via depositAndWithdraw) quote & armed execution script.
 *
 * Default mode is read-only `--quote` (fetches live fee quote + gas price + optional wallet balance check).
 * Live broadcast requires ALL of:
 *   - `--execute`
 *   - `VEILROLL_ARMED=1`
 *   - `VEILROLL_KEY_FILE=<path>`
 *   - `--recipient <0x...>`
 *   - `--amount <decimal USDT, default 1.00>`
 *   - Total net fee (Hinkal fee + estimated gas) <= `--max-net-fee-usd` (default 1.00 USD)
 */
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { Contract, JsonRpcProvider, Wallet, formatEther, formatUnits, getAddress, isAddress, parseUnits } from "ethers";
import { DEPOSIT_ON_CHAIN_UTXOS_BSC, HINKAL_BSC, USDT_BSC } from "@veilroll/core/src/txparse.js";
import { computeTxCompletionTimestamp } from "@veilroll/core/src/util.js";

const req = createRequire(import.meta.url);
const args = process.argv.slice(2);

function opt(name: string): string | undefined {
  const flag = `--${name}`;
  const idx = args.indexOf(flag);
  if (idx < 0) return undefined;
  const val = args[idx + 1];
  if (val === undefined || val.startsWith("--")) throw new Error(`flag ${flag} requires a value`);
  return val;
}

async function main(): Promise<void> {
  const execute = args.includes("--execute");
  const rpcUrl = opt("rpc") ?? "https://bsc-rpc.publicnode.com";
  const amountStr = opt("amount") ?? "1.00";
  const maxNetFeeUsd = Number(opt("max-net-fee-usd") ?? "1.00");
  const delaySec = opt("delay-seconds") ? Number(opt("delay-seconds")) : undefined;
  const bnbUsdEstimate = Number(opt("bnb-usd") ?? "650");
  const amountWei = parseUnits(amountStr, 18);

  const { Hinkal, ExternalActionId } = req("@hinkal/common") as {
    Hinkal: new () => {
      getFeeStructure: (
        chainId: number,
        feeToken: string,
        erc20Addresses: string[],
        externalActionId: string,
        inputUtxos?: unknown[],
        variableRateBps?: bigint,
      ) => Promise<{ feeToken: string; flatFee: bigint; variableRate: bigint }>;
    };
    ExternalActionId: { Transact: string };
  };

  const ceilDiv = (a: bigint, b: bigint): bigint => (a % b === 0n ? a / b : a / b + 1n);
  const hinkalClient = new Hinkal();
  const provider = new JsonRpcProvider(rpcUrl, 56);
  const [feeStructure, feeData] = await Promise.all([
    hinkalClient.getFeeStructure(56, USDT_BSC, [USDT_BSC], ExternalActionId.Transact, [], 25n),
    provider.getFeeData(),
  ]);
  const varFeeWei =
    feeStructure.variableRate > 0n
      ? ceilDiv(amountWei * feeStructure.variableRate, 10_000n - feeStructure.variableRate)
      : 0n;
  const grossAmountWei = amountWei + varFeeWei + feeStructure.flatFee;
  const hinkalFeeWei = grossAmountWei - amountWei;
  const gasPriceWei = feeData.gasPrice ?? 100_000_000n;
  const estimatedGasUnits = 650_000n; // ERC-20 approve + Hinkal DepositOnChainUtxos transact()
  const estimatedGasBnbWei = estimatedGasUnits * gasPriceWei;
  const hinkalFeeUsd = Number(formatUnits(hinkalFeeWei, 18));
  const estimatedGasUsd = Number(formatEther(estimatedGasBnbWei)) * bnbUsdEstimate;
  const totalNetFeeUsd = Number((hinkalFeeUsd + estimatedGasUsd).toFixed(6));

  const quoteReport = {
    mode: execute ? "execute" : "quote",
    chainId: 56,
    hinkalContract: HINKAL_BSC,
    depositOnChainUtxosContract: DEPOSIT_ON_CHAIN_UTXOS_BSC,
    token: USDT_BSC,
    netPayoutUsdt: formatUnits(amountWei, 18),
    grossDepositUsdt: formatUnits(grossAmountWei!, 18),
    hinkalFeeUsdt: formatUnits(hinkalFeeWei, 18),
    flatFeeUsdt: formatUnits(feeStructure.flatFee, 18),
    variableRateBps: Number(feeStructure.variableRate),
    gasPriceGwei: formatUnits(gasPriceWei, "gwei"),
    estimatedGasBnb: formatEther(estimatedGasBnbWei),
    estimatedGasUsd: Number(estimatedGasUsd.toFixed(6)),
    totalNetFeeUsd,
    withinMaxNetFeeUsd: totalNetFeeUsd <= maxNetFeeUsd,
    maxNetFeeUsd,
  };

  if (!execute) {
    console.log(JSON.stringify(quoteReport, null, 2));
    return;
  }

  if (process.env.VEILROLL_ARMED !== "1") {
    throw new Error("Refusing live broadcast: set VEILROLL_ARMED=1 alongside --execute");
  }
  if (totalNetFeeUsd > maxNetFeeUsd) {
    throw new Error(`Refusing live broadcast: quoted total net fee $${totalNetFeeUsd} exceeds cap $${maxNetFeeUsd}`);
  }
  const keyFile = process.env.VEILROLL_KEY_FILE;
  if (!keyFile) throw new Error("VEILROLL_KEY_FILE is required for --execute");
  const rawKey = readFileSync(keyFile, "utf8").trim();
  const wallet = new Wallet(rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`, provider);
  const recipientRaw = opt("recipient") ?? wallet.address;
  if (!isAddress(recipientRaw)) throw new Error("invalid --recipient address");
  const recipient = getAddress(recipientRaw.toLowerCase());

  const usdt = new Contract(USDT_BSC, ["function balanceOf(address) view returns (uint256)"], provider);
  const [bnbBal, usdtBal] = await Promise.all([
    provider.getBalance(wallet.address),
    usdt.getFunction("balanceOf")(wallet.address) as Promise<bigint>,
  ]);
  if (usdtBal < grossAmountWei!) {
    throw new Error(
      `Insufficient USDT on ${wallet.address}: have ${formatUnits(usdtBal, 18)} USDT, need ${formatUnits(grossAmountWei!, 18)} USDT`,
    );
  }
  if (bnbBal < estimatedGasBnbWei * 2n) {
    throw new Error(
      `Insufficient BNB gas on ${wallet.address}: have ${formatEther(bnbBal)} BNB, need >= ${formatEther(estimatedGasBnbWei * 2n)} BNB`,
    );
  }

  const { prepareEthersHinkal } = req("@hinkal/common/providers/prepareEthersHinkal") as {
    prepareEthersHinkal: (
      signer: Wallet,
      cfg: { generateProofRemotely: boolean; useFileCache: boolean },
    ) => Promise<{
      depositAndWithdraw: (
        chainId: number,
        erc20Address: string,
        recipientAmounts: bigint[],
        recipientAddresses: string[],
        txCompletionTime?: number,
        feeStructureOverride?: { feeToken: string; flatFee: bigint; variableRate: bigint },
      ) => Promise<{ depositTxHash: string; scheduleId: string }>;
      checkSendTransactionStatus: (scheduleId: string) => Promise<{ transactions?: { status?: string; txHash?: string }[] }>;
    }>;
  };

  const hinkal = await prepareEthersHinkal(wallet, { generateProofRemotely: false, useFileCache: false });
  const txCompletionTime = delaySec !== undefined ? computeTxCompletionTimestamp(delaySec) : undefined;
  const res = await hinkal.depositAndWithdraw(56, USDT_BSC, [amountWei], [recipient], txCompletionTime, feeStructure);

  let withdrawTxHash: string | undefined;
  let scheduleStatus = "pending";
  for (let i = 0; i < 45; i++) {
    const st = await hinkal.checkSendTransactionStatus(res.scheduleId);
    const first = st.transactions?.[0];
    if (first?.status) scheduleStatus = first.status;
    if (first?.txHash) {
      withdrawTxHash = first.txHash;
      break;
    }
    await new Promise((r) => setTimeout(r, 4000));
  }

  console.log(
    JSON.stringify(
      {
        ...quoteReport,
        payer: wallet.address,
        recipient,
        depositTxHash: res.depositTxHash,
        scheduleId: res.scheduleId,
        scheduleStatus,
        withdrawTxHash: withdrawTxHash ?? null,
      },
      null,
      2,
    ),
  );
}

main().catch((err) => {
  console.error((err as Error).message);
  process.exit(1);
});
