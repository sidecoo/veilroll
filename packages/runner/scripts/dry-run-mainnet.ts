// One real dry-run against BSC mainnet RPC: fresh zero-balance random wallet (memory only), SDK with local proofs,
// deposit built with returnTxData:true. Nothing is signed or sent. The SDK initialisation sends the random address
// to Hinkal /monitor (known, accepted). The SDK cache directory is deleted at the end.
import { existsSync } from "node:fs";
import { JsonRpcProvider, Wallet, getAddress } from "ethers";
import { dryRun } from "../src/runner.js";
import { createSdkAdapter } from "../src/sdk-adapter.js";
import type { RunnerConfig } from "../src/types.js";
import { line } from "../test/world.js";

const U = 10n ** 18n;
const cfg: RunnerConfig = {
  chainId: 56,
  hinkal: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4",
  token: "0x55d398326f99059fF775485246999027B3197955",
  period: "dry-run-test",
  rpcUrls: ["https://bsc-rpc.publicnode.com", "https://bsc-dataseed.binance.org"],
  limits: { perLineMax: U, totalMax: 2n * U },
  armed: false,
  depositAmount: U / 2n,
  feeEstimate: { flat: U / 20n, bps: 25 },
  refundFeeReserve: U / 20n,
  confirmations: 3,
  journalPath: "unused",
  manifestPath: "unused",
  startBlock: 0,
};
const provider = new JsonRpcProvider(cfg.rpcUrls[0], 56);
const wallet = Wallet.createRandom().connect(provider);
const h = await createSdkAdapter(wallet, cfg);
try {
  const { buildDepositTx, payerAddress } = h.adapter;
  const report = await dryRun(cfg, [line(1, "T1", getAddress("0x" + "a1".repeat(20)), U / 10n)], { buildDepositTx, payerAddress });
  console.log(JSON.stringify(report, null, 2));
} finally {
  h.dispose();
}
console.log("sdk cache removed:", !existsSync(h.cacheDir));
process.exit(0);
