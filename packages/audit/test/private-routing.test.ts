import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { AbiCoder, Interface, getAddress } from "ethers";
import { poseidon4 } from "poseidon-lite";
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
import { splitIndex, type AccountNote } from "../src/decrypt.js";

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

  it("parses and reconciles the real 2026-12-24 BSC mainnet Private Routing receipts with PASS, 0 wei delta, and 1/1 Poseidon4 match", async () => {
    const fixturePath = path.resolve(__dirname, "fixtures/private-routing-mainnet-2026-12-24.json");
    const fx = JSON.parse(fs.readFileSync(fixturePath, "utf8"));

    const depTx = parseHinkalTx(fx.deposit.tx, fx.deposit.receipt, HINKAL_BSC);
    const wdTx = parseHinkalTx(fx.withdraw.tx, fx.withdraw.receipt, HINKAL_BSC);

    expect(depTx.success).toBe(true);
    expect(depTx.problems).toEqual([]);
    expect(depTx.blockNumber).toBe(141_260_155);
    expect(depTx.depositOnChainUtxos?.actionContract).toBe(DEPOSIT_ON_CHAIN_UTXOS_BSC);
    expect(depTx.depositOnChainUtxos?.originalSender).toBe(PAYER);
    expect(depTx.depositOnChainUtxos?.grossAmounts).toEqual([[1_024_081_603_456_367_545n]]);
    expect(depTx.depositsIn).toHaveLength(1);
    expect(depTx.depositsIn[0]!.amount).toBe(1_024_081_603_456_367_545n);

    // Decode the public on-chain UTXO payload from NewCommitment and verify BN254 Poseidon4 commitment 1/1
    expect(depTx.newCommitments).toHaveLength(1);
    const nc = depTx.newCommitments[0]!;
    expect(nc.logIndex).toBe(377);
    const { leaf, isPositive } = splitIndex(nc.index);
    expect(isPositive).toBe(false);
    expect(leaf).toBeGreaterThan(1_363n);
    const [onChainTuple] = coder.decode(
      ["tuple(uint256,address,tuple(uint256,uint256,uint256,uint256,uint256),uint256)", "bytes"],
      nc.encryptedOutput,
    ) as unknown as [[bigint, string, [bigint, bigint, bigint, bigint, bigint], bigint]];
    const [utxoAmount, utxoToken, utxoStealth, utxoTs] = onChainTuple;
    expect(utxoAmount).toBe(1_024_081_603_456_367_545n);
    expect(getAddress(utxoToken)).toBe(USDT_BSC);
    const recomputedCommitment = poseidon4([utxoAmount, BigInt(utxoToken), utxoStealth[4], utxoTs]);
    expect(recomputedCommitment).toBe(nc.commitment);
    expect("0x" + nc.commitment.toString(16).padStart(64, "0")).toBe(
      "0x27c0014081811e7e47b6ed3d153fa4e583538ed7d27ccc37a9cf927f96daac01",
    );

    // Verify relayed withdrawal receipt
    expect(wdTx.success).toBe(true);
    expect(wdTx.problems).toEqual([]);
    expect(wdTx.blockNumber).toBe(141_260_216);
    expect(wdTx.circom?.variableRate).toBe(25n);
    expect(wdTx.circom?.flatFee).toBe(21_575_337_792_207_143n);
    expect(wdTx.payouts).toHaveLength(1);
    expect(wdTx.payouts[0]!.to).toBe("0xb892BaBCccf960df10f84830060B5287416e2939");
    expect(wdTx.payouts[0]!.amount).toBe(1_000_000_000_000_000_000n);
    expect(wdTx.payouts[0]!.logIndex).toBe(283);
    expect(wdTx.relayerFees).toHaveLength(1);
    expect(wdTx.relayerFees[0]!.amount).toBe(24_081_603_456_367_545n);
    expect(wdTx.relayerFees[0]!.logIndex).toBe(282);
    expect(wdTx.nullified).toHaveLength(1);

    const liveCsv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,PR-01,Private Routing Recipient,private_routing,0xb892BaBCccf960df10f84830060B5287416e2939,${USDT_BSC},1.00,bsc-mainnet-private-routing,0x${"24".repeat(32)}`,
    ].join("\n");
    const liveLines = parseManifestCsv(liveCsv, { [USDT_BSC]: 18 });
    const liveNotes: AccountNote[] = [
      {
        commitment: nc.commitment,
        nullifier: wdTx.nullified[0]!,
        amount: utxoAmount,
        token: USDT_BSC,
        timeStamp: utxoTs,
        stealthAddress: "0x" + utxoStealth[4].toString(16).padStart(64, "0"),
        H0: [utxoStealth[0], utxoStealth[1]],
        leafIndex: leaf,
        kind: "onchain",
        stealthVerified: true,
        createdTx: depTx.txHash,
        createdBlock: depTx.blockNumber!,
        spentTx: wdTx.txHash,
        spentBlock: wdTx.blockNumber!,
      },
    ];

    const report = await reconcile({
      lines: liveLines,
      notes: liveNotes,
      txs: [depTx, wdTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      hinkal: HINKAL_BSC,
      relayList: [wdTx.circom!.relay],
      rootCheck: { ok: true, problems: [], blockNumber: wdTx.blockNumber! },
      preconditions: { signatureOk: true, rootOk: true },
      coverage: { fromBlock: depTx.blockNumber! - 10, toBlock: wdTx.blockNumber! },
    });

    expect(report.reasons).toEqual([]);
    expect(report.warnings).toEqual([]);
    expect(report.status).toBe("PASS");
    expect(report.nonPayroll).toEqual([]);
    expect(report.lines[0]!.verdict).toBe("PASS");
    expect(report.lines[0]!.txHash).toBe("0x21c6f856b9a38a942afda93b581a255896d77fdcdb2ba6c53d0d0502be1fdf4f");
    expect(report.lines[0]!.event).toEqual({ kind: "transfer", logIndex: 283 });
    expect(report.conservation[0]!.inflows).toBe(1_024_081_603_456_367_545n);
    expect(report.conservation[0]!.linePaid).toBe(1_000_000_000_000_000_000n);
    expect(report.conservation[0]!.fees).toBe(24_081_603_456_367_545n);
    expect(report.conservation[0]!.difference).toBe(0n);
    expect(report.reportHash).toBe("956a2008c6555133f98fa169b60deab65522e6680eb523aa6c0fb2d86dbfd208");
  });

  it("parses and reconciles the real 2026-12-31 BSC mainnet 1->3 fresh-payer equal-denomination batch Private Routing receipts with PASS, 0 wei delta, and 3/3 Poseidon4 match", async () => {
    const fixturePath = path.resolve(__dirname, "fixtures/private-routing-batch-2026-12-31.json");
    const fx = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
    const freshPayer = "0x5Fa06A15290d32cd803B4229bD742B80bDFd4FBe";

    const depTx = parseHinkalTx(fx.deposit.tx, fx.deposit.receipt, HINKAL_BSC);
    const wdTxs = (fx.withdrawals as Array<{ tx: unknown; receipt: unknown }>).map((w) =>
      parseHinkalTx(w.tx as never, w.receipt as never, HINKAL_BSC),
    );

    expect(depTx.success).toBe(true);
    expect(depTx.problems).toEqual([]);
    expect(depTx.blockNumber).toBe(142_532_476);
    expect(depTx.depositOnChainUtxos?.actionContract).toBe(DEPOSIT_ON_CHAIN_UTXOS_BSC);
    expect(depTx.depositOnChainUtxos?.originalSender).toBe(freshPayer);
    expect(depTx.depositOnChainUtxos?.grossAmounts).toEqual([
      [523_127_059_225_342_025n, 523_127_059_225_342_025n, 523_127_059_225_342_025n],
    ]);
    expect(depTx.depositsIn).toHaveLength(1);
    expect(depTx.depositsIn[0]!.amount).toBe(1_569_381_177_676_026_075n);
    expect(depTx.newCommitments).toHaveLength(3);
    expect(wdTxs).toHaveLength(3);

    // Verify all 3 on-chain UTXO NewCommitment payloads against BN254 Poseidon4
    const liveNotes: AccountNote[] = [];
    for (let i = 0; i < 3; i++) {
      const nc = depTx.newCommitments[i]!;
      const wdTx = wdTxs[i]!;
      expect(wdTx.success).toBe(true);
      expect(wdTx.problems).toEqual([]);
      expect(wdTx.payouts).toHaveLength(1);
      expect(wdTx.payouts[0]!.amount).toBe(500_000_000_000_000_000n);
      expect(wdTx.relayerFees).toHaveLength(1);
      expect(wdTx.relayerFees[0]!.amount).toBe(23_127_059_225_342_025n);
      expect(wdTx.nullified).toHaveLength(1);

      const { leaf, isPositive } = splitIndex(nc.index);
      expect(isPositive).toBe(false);
      const [onChainTuple] = coder.decode(
        ["tuple(uint256,address,tuple(uint256,uint256,uint256,uint256,uint256),uint256)", "bytes"],
        nc.encryptedOutput,
      ) as unknown as [[bigint, string, [bigint, bigint, bigint, bigint, bigint], bigint]];
      const [utxoAmount, utxoToken, utxoStealth, utxoTs] = onChainTuple;
      expect(utxoAmount).toBe(523_127_059_225_342_025n);
      expect(getAddress(utxoToken)).toBe(USDT_BSC);
      const recomputed = poseidon4([utxoAmount, BigInt(utxoToken), utxoStealth[4], utxoTs]);
      expect(recomputed).toBe(nc.commitment);

      liveNotes.push({
        commitment: nc.commitment,
        nullifier: wdTx.nullified[0]!,
        amount: utxoAmount,
        token: USDT_BSC,
        timeStamp: utxoTs,
        stealthAddress: "0x" + utxoStealth[4].toString(16).padStart(64, "0"),
        H0: [utxoStealth[0], utxoStealth[1]],
        leafIndex: leaf,
        kind: "onchain",
        stealthVerified: true,
        createdTx: depTx.txHash,
        createdBlock: depTx.blockNumber!,
        spentTx: wdTx.txHash,
        spentBlock: wdTx.blockNumber!,
      });
    }

    const batchCsv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,PRB-01,Batch Contractor 1,private_routing,0x4528B241D927c51BeB9A5aaf570C28C7a5C0A065,${USDT_BSC},0.50,v6-batch-pr-2026-12-31,0x${"31".repeat(32)}`,
      `2,PRB-02,Batch Contractor 2,private_routing,0x952E9a777a713dB643EdA2Cb0210162A904Ff074,${USDT_BSC},0.50,v6-batch-pr-2026-12-31,0x${"32".repeat(32)}`,
      `3,PRB-03,Batch Contractor 3,private_routing,0x9441b91eC5AcF40dDb5B42b9518B12e278BbcF76,${USDT_BSC},0.50,v6-batch-pr-2026-12-31,0x${"33".repeat(32)}`,
    ].join("\n");
    const batchLines = parseManifestCsv(batchCsv, { [USDT_BSC]: 18 });
    const relays = [...new Set(wdTxs.map((w) => w.circom!.relay))];
    const maxBlock = Math.max(...wdTxs.map((w) => w.blockNumber!));

    const report = await reconcile({
      lines: batchLines,
      notes: liveNotes,
      txs: [depTx, ...wdTxs],
      completeness: { complete: true, problems: [] },
      payerAddress: freshPayer,
      hinkal: HINKAL_BSC,
      relayList: relays,
      rootCheck: { ok: true, problems: [], blockNumber: maxBlock },
      preconditions: { signatureOk: true, rootOk: true },
      coverage: { fromBlock: depTx.blockNumber! - 10, toBlock: maxBlock },
    });

    expect(report.reasons).toEqual([]);
    expect(report.warnings).toEqual([]);
    expect(report.status).toBe("PASS");
    expect(report.nonPayroll).toEqual([]);
    expect(report.lines.map((l) => l.verdict)).toEqual(["PASS", "PASS", "PASS"]);
    expect(report.lines.map((l) => l.txHash)).toEqual([
      "0x27e2637a68b3659a7ce4b0b4d6db8e8ab728b25776840e56e3a3e335af03d428",
      "0x2bcf7b3a3965a6f00a0b4de9d8484b12819727d66f12b15ab30d319d995a5d6d",
      "0xbb2c20ee08774d44a8763975a338574797aa099fecac94fbc661ec2e894e0656",
    ]);
    expect(report.conservation[0]!.inflows).toBe(1_569_381_177_676_026_075n);
    expect(report.conservation[0]!.linePaid).toBe(1_500_000_000_000_000_000n);
    expect(report.conservation[0]!.fees).toBe(69_381_177_676_026_075n);
    expect(report.conservation[0]!.difference).toBe(0n);
    expect(report.reportHash).toBe("30302f07552f345e9ca1cf13514641e572a2b04ab2b6890ac3f9ff8dc4d574eb");
  });
});
