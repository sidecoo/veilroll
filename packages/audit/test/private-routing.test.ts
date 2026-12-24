import { describe, expect, it } from "vitest";
import { AbiCoder, Interface } from "ethers";
import {
  DEPOSIT_ON_CHAIN_UTXOS_BSC,
  HINKAL_ABI_FRAGMENTS,
  HINKAL_BSC,
  TOPIC_NEW_COMMITMENT,
  TOPIC_NULLIFIED,
  TOPIC_TRANSFER,
  USDT_BSC,
  parseHinkalTx,
} from "../src/txparse.js";
import { parseManifestCsv, buildTree } from "../src/manifest.js";
import { reconcile } from "../src/reconcile.js";
import type { AccountNote } from "../src/decrypt.js";

const iface = new Interface(HINKAL_ABI_FRAGMENTS);
const coder = AbiCoder.defaultAbiCoder();
const PAYER = "0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8";
const RECIPIENT = "0x020A191d34d12A676d0f911199887c9CBaB88491";
const RELAY = "0x389098F4296A42A23D61A58594A543B4177A0643";
const FOREIGN = "0x9999999999999999999999999999999999999999";

const padAddr = (a: string): string => "0x" + a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
const u256Hex = (v: bigint): string => "0x" + v.toString(16).padStart(64, "0");

function makeDepositOnChainUtxosTx(opts: {
  txHash: string;
  blockNumber: number;
  grossAmount: bigint;
  commitment: bigint;
  funder?: string;
  originalSender?: string;
}) {
  const funder = opts.funder ?? PAYER;
  const originalSender = opts.originalSender ?? PAYER;
  const metadata = coder.encode(["uint256[][]"], [[[opts.grossAmount]]]);
  const calldata = iface.encodeFunctionData("transact", [
    [1n, 2n],
    [
      [1n, 2n],
      [3n, 4n],
    ],
    [5n, 6n],
    { tokenNumber: 1, nullifierAmount: 0, outputAmount: 1 },
    {
      rootHashHinkal: 1n,
      rootHashHinkalIndex: 0n,
      erc20TokenAddresses: [USDT_BSC],
      amountChanges: [0n],
      inputNullifiers: [[]],
      outCommitments: [[opts.commitment]],
      encryptedOutputs: [["0x1234"]],
      onChainEncryptedOutput: "0x1234",
      onChainCreation: [true],
      slippageValues: [0n],
      feeStructure: { feeToken: "0x0000000000000000000000000000000000000000", flatFee: 0n, variableRate: 0n },
      stealthAddressStructure: { H0x: 1n, H0y: 2n, H1x: 3n, H1y: 4n, stealthAddress: 5n },
      timeStamp: 1798000100n,
      calldataHash: 0n,
      emporiumMessage: 0n,
      publicSignalCount: 1,
      relay: "0x0000000000000000000000000000000000000000",
      externalActionData: {
        externalAddress: DEPOSIT_ON_CHAIN_UTXOS_BSC,
        externalActionId: 5n,
        externalActionMetadata: metadata,
      },
      hookData: {
        preHookContract: "0x0000000000000000000000000000000000000000",
        postHookContract: "0x0000000000000000000000000000000000000000",
        preHookMetadata: "0x",
        postHookMetadata: "0x",
      },
      originalSender,
      extraData: "0x",
    },
  ]);

  const ncData = coder.encode(["uint256", "int256", "bytes"], [opts.commitment, 1364n, "0x1234"]);
  return parseHinkalTx(
    {
      hash: opts.txHash,
      from: funder,
      to: HINKAL_BSC,
      input: calldata,
      blockNumber: "0x" + opts.blockNumber.toString(16),
    },
    {
      status: "0x1",
      transactionHash: opts.txHash,
      blockNumber: "0x" + opts.blockNumber.toString(16),
      logs: [
        // Payer -> DepositOnChainUtxos -> Hinkal
        {
          address: USDT_BSC,
          topics: [TOPIC_TRANSFER, padAddr(funder), padAddr(DEPOSIT_ON_CHAIN_UTXOS_BSC)],
          data: u256Hex(opts.grossAmount),
          logIndex: "0x1",
        },
        {
          address: USDT_BSC,
          topics: [TOPIC_TRANSFER, padAddr(DEPOSIT_ON_CHAIN_UTXOS_BSC), padAddr(HINKAL_BSC)],
          data: u256Hex(opts.grossAmount),
          logIndex: "0x2",
        },
        {
          address: HINKAL_BSC,
          topics: [TOPIC_NEW_COMMITMENT],
          data: ncData,
          logIndex: "0x3",
        },
      ],
    },
    HINKAL_BSC,
  );
}

function makeRelayedWithdrawTx(opts: {
  txHash: string;
  blockNumber: number;
  nullifier: bigint;
  recipient: string;
  payoutAmount: bigint;
  relayerFee: bigint;
}) {
  const calldata = iface.encodeFunctionData("transact", [
    [1n, 2n],
    [
      [1n, 2n],
      [3n, 4n],
    ],
    [5n, 6n],
    { tokenNumber: 1, nullifierAmount: 1, outputAmount: 0 },
    {
      rootHashHinkal: 1n,
      rootHashHinkalIndex: 0n,
      erc20TokenAddresses: [USDT_BSC],
      amountChanges: [-(opts.payoutAmount + opts.relayerFee)],
      inputNullifiers: [[opts.nullifier]],
      outCommitments: [[]],
      encryptedOutputs: [[]],
      onChainEncryptedOutput: "0x",
      onChainCreation: [false],
      slippageValues: [0n],
      feeStructure: { feeToken: USDT_BSC, flatFee: opts.relayerFee, variableRate: 25n },
      stealthAddressStructure: { H0x: 0n, H0y: 0n, H1x: 0n, H1y: 0n, stealthAddress: 0n },
      timeStamp: 1798000200n,
      calldataHash: 0n,
      emporiumMessage: 0n,
      publicSignalCount: 1,
      relay: RELAY,
      externalActionData: {
        externalAddress: opts.recipient,
        externalActionId: 0n,
        externalActionMetadata: "0x",
      },
      hookData: {
        preHookContract: "0x0000000000000000000000000000000000000000",
        postHookContract: "0x0000000000000000000000000000000000000000",
        preHookMetadata: "0x",
        postHookMetadata: "0x",
      },
      originalSender: RELAY,
      extraData: "0x",
    },
  ]);

  return parseHinkalTx(
    {
      hash: opts.txHash,
      from: RELAY,
      to: HINKAL_BSC,
      input: calldata,
      blockNumber: "0x" + opts.blockNumber.toString(16),
    },
    {
      status: "0x1",
      transactionHash: opts.txHash,
      blockNumber: "0x" + opts.blockNumber.toString(16),
      logs: [
        {
          address: HINKAL_BSC,
          topics: [TOPIC_NULLIFIED],
          data: u256Hex(opts.nullifier),
          logIndex: "0x1",
        },
        {
          address: USDT_BSC,
          topics: [TOPIC_TRANSFER, padAddr(HINKAL_BSC), padAddr(opts.recipient)],
          data: u256Hex(opts.payoutAmount),
          logIndex: "0x2",
        },
        {
          address: USDT_BSC,
          topics: [TOPIC_TRANSFER, padAddr(HINKAL_BSC), padAddr(RELAY)],
          data: u256Hex(opts.relayerFee),
          logIndex: "0x3",
        },
      ],
    },
    HINKAL_BSC,
  );
}

describe("Hinkal Private Routing (depositAndWithdraw) parsing & offline audit reconciliation", () => {
  const payoutAmt = 1_000_000_000_000_000_000n; // 1.00 USDT
  const feeAmt = 24_101_010_742_110_782n; // live quoted BSC fee
  const grossAmt = payoutAmt + feeAmt;
  const commitment = 12345678901234567890n;
  const nullifier = 98765432109876543210n;
  const depHash = "0x" + "aa".repeat(32);
  const wdHash = "0x" + "bb".repeat(32);

  const csv = [
    "seq,lineId,payee,method,address,token,amount,memo,salt",
    `1,PR-01,External Design Studio,private_routing,${RECIPIENT},${USDT_BSC},1.00,private-routing-payout,0x${"11".repeat(32)}`,
  ].join("\n");

  it("parses private_routing manifest lines and decodes DepositOnChainUtxos metadata", () => {
    const lines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    expect(lines).toHaveLength(1);
    expect(lines[0]!.method).toBe("private_routing");
    expect(lines[0]!.address).toBe(RECIPIENT);
    expect(buildTree(lines).root).toMatch(/^0x[0-9a-f]{64}$/);

    const depTx = makeDepositOnChainUtxosTx({
      txHash: depHash,
      blockNumber: 141256900,
      grossAmount: grossAmt,
      commitment,
    });
    expect(depTx.kind).toBe("transact");
    expect(depTx.depositOnChainUtxos).toBeDefined();
    expect(depTx.depositOnChainUtxos!.actionContract).toBe(DEPOSIT_ON_CHAIN_UTXOS_BSC);
    expect(depTx.depositOnChainUtxos!.grossAmounts).toEqual([[grossAmt]]);
  });

  it("reconciles an authentic 2-tx BSC Private Routing pair with PASS and 0 wei conservation delta", async () => {
    const lines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const depTx = makeDepositOnChainUtxosTx({
      txHash: depHash,
      blockNumber: 141256900,
      grossAmount: grossAmt,
      commitment,
    });
    const wdTx = makeRelayedWithdrawTx({
      txHash: wdHash,
      blockNumber: 141256940,
      nullifier,
      recipient: RECIPIENT,
      payoutAmount: payoutAmt,
      relayerFee: feeAmt,
    });
    const notes: AccountNote[] = [
      {
        commitment,
        nullifier,
        amount: grossAmt,
        token: USDT_BSC,
        timeStamp: 1798000100n,
        stealthAddress: "0x05",
        H0: [1n, 2n],
        leafIndex: 1364n,
        kind: "onchain",
        stealthVerified: true,
        createdTx: depHash,
        createdBlock: 141256900,
        spentTx: wdHash,
        spentBlock: 141256940,
      },
    ];

    const report = await reconcile({
      lines,
      notes,
      txs: [depTx, wdTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      hinkal: HINKAL_BSC,
      relayList: [RELAY],
      rootCheck: { ok: true, problems: [], blockNumber: 141256950 },
      preconditions: { signatureOk: true, rootOk: true },
      coverage: { fromBlock: 141256890, toBlock: 141256950 },
    });

    expect(report.reasons).toEqual([]);
    expect(report.status).toBe("PASS");
    expect(report.nonPayroll).toEqual([]);
    expect(report.lines[0]!.verdict).toBe("PASS");
    expect(report.lines[0]!.txHash).toBe(wdHash);
    expect(report.conservation[0]!.inflows).toBe(grossAmt);
    expect(report.conservation[0]!.linePaid).toBe(payoutAmt);
    expect(report.conservation[0]!.fees).toBe(feeAmt);
    expect(report.conservation[0]!.difference).toBe(0n);
  });

  it("fails closed on foreign-funded DepositOnChainUtxos deposit", async () => {
    const lines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const foreignDepTx = makeDepositOnChainUtxosTx({
      txHash: depHash,
      blockNumber: 141256900,
      grossAmount: grossAmt,
      commitment,
      funder: FOREIGN,
      originalSender: PAYER,
    });
    const wdTx = makeRelayedWithdrawTx({
      txHash: wdHash,
      blockNumber: 141256940,
      nullifier,
      recipient: RECIPIENT,
      payoutAmount: payoutAmt,
      relayerFee: feeAmt,
    });
    const notes: AccountNote[] = [
      {
        commitment,
        nullifier,
        amount: grossAmt,
        token: USDT_BSC,
        timeStamp: 1798000100n,
        stealthAddress: "0x05",
        H0: [1n, 2n],
        leafIndex: 1364n,
        kind: "onchain",
        stealthVerified: true,
        createdTx: depHash,
        createdBlock: 141256900,
        spentTx: wdHash,
        spentBlock: 141256940,
      },
    ];

    const report = await reconcile({
      lines,
      notes,
      txs: [foreignDepTx, wdTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      hinkal: HINKAL_BSC,
      relayList: [RELAY],
      rootCheck: { ok: true, problems: [], blockNumber: 141256950 },
      preconditions: { signatureOk: true, rootOk: true },
      coverage: { fromBlock: 141256890, toBlock: 141256950 },
    });

    expect(report.status).toBe("FAIL");
    expect(report.nonPayroll.some((np) => np.kind === "foreign_deposit")).toBe(true);
  });
});
