// Regression tests for Gate 3 red-team findings VR-01, VR-02, VR-03, VR-06, VR-07, VR-10, VR-11, VR-13.5.
// Each finding is covered by both the original PoC and variant cases. TEST ONLY data.
import { beforeAll, describe, expect, it } from "vitest";
import { AbiCoder, Wallet, getAddress, hexlify } from "ethers";
import { BN254_FIELD_PRIME, parsePrivateAddress, recomputeOutputCommitment } from "../src/commitment.js";
import { buildAccountNotes, TREE_OFFSET, type SpendingPublicKey } from "../src/decrypt.js";
import { fetchHinkalEvents, type RpcCall } from "../src/events.js";
import {
  ManifestError,
  buildAuditMessage,
  buildProof,
  buildSlipMessage,
  buildTree,
  canonicalPrivateAddress,
  parseAmount,
  parseManifestCsv,
  totalsByToken,
  verifyAuditEnvelope,
  verifySlip,
  type AuditFields,
} from "../src/manifest.js";
import { reconcile, type ReconcileInput } from "../src/reconcile.js";
import { HINKAL_BSC, TOPIC_NEW_COMMITMENT, TOPIC_NULLIFIED, TOPIC_TRANSFER, parseHinkalTx } from "../src/txparse.js";
import { UserKeys, Utxo, encryptUtxo, initCrypto } from "../src/sdk.js";
import { PAYER, RELAY, USDC, USDT, baseTx, circomStub, fixture, mkLine, ownNote, privateAddressFor, testKey } from "./helpers.js";

const key = testKey("redteam-payer");
const ATTACKER = getAddress("0x" + "88".repeat(20));
const ALICE = getAddress("0x" + "a1".repeat(20));
const T = 1797000000n;
const tr = (to: string, amount: number | bigint, logIndex: number, token = USDT) => ({
  token: getAddress(token),
  from: HINKAL_BSC,
  to: getAddress(to),
  amount: BigInt(amount),
  logIndex,
});

beforeAll(async () => {
  await initCrypto();
});

describe("VR-01: Deposit-transaction siphon blindspot", () => {
  it("PoC: deposit of 1000 USDT creating 400 own note + 600 attacker payout & foreign commitment FAILS", async () => {
    const depTx = baseTx({
      blockNumber: 10,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 1000n, logIndex: 1 }],
      payouts: [tr(ATTACKER, 600, 2)],
      circom: circomStub(T, [{ commitment: 999n, emitted: true }], RELAY, 1000n),
    });
    const N0 = await ownNote(key, 400n, USDT, T, { createdTx: depTx.txHash });
    const payTx = baseTx({
      blockNumber: 11,
      circom: circomStub(T + 1n, []),
      payouts: [tr(ALICE, 400, 3)],
      relayerFees: [],
    });
    N0.spentTx = payTx.txHash;
    const r = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 400n })],
      notes: [N0],
      txs: [depTx, payTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(r.status).toBe("FAIL");
    expect(r.nonPayroll.some((x) => x.kind === "public_payout" && x.amount === 600n && x.to === ATTACKER)).toBe(true);
    expect(r.conservation[0]!.inflows).toBe(1000n);
    expect(r.conservation[0]!.nonPayroll).toBe(600n);
    expect(r.conservation[0]!.difference).toBe(0n);
  });

  it("Variant: hinkalDepositForOther (1000 deposited, 400 own note, 600 to unlisted private output) FAILS", async () => {
    const depTx = baseTx({
      blockNumber: 10,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 1000n, logIndex: 1 }],
      circom: circomStub(T, [{ commitment: 777777n, emitted: true }], RELAY, 1000n),
    });
    const N0 = await ownNote(key, 400n, USDT, T, { createdTx: depTx.txHash });
    const payTx = baseTx({
      blockNumber: 11,
      circom: circomStub(T + 1n, []),
      payouts: [tr(ALICE, 400, 3)],
      relayerFees: [],
    });
    N0.spentTx = payTx.txHash;
    const r = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 400n })],
      notes: [N0],
      txs: [depTx, payTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(r.status).toBe("FAIL");
    expect(r.nonPayroll.some((x) => x.kind === "unexplained_private_output" && x.amount === 600n)).toBe(true);
    expect(r.conservation[0]!.inflows).toBe(1000n);
    expect(r.conservation[0]!.nonPayroll).toBe(600n);
    expect(r.conservation[0]!.difference).toBe(0n);
  });
});

describe("VR-02: Unbounded relayer-fee siphon & mandatory relayList", () => {
  it("PoC: 5000 USDT transferred to whitelisted relay when feeToken=USDC or flatFee=1, variableRate=25 FAILS", async () => {
    const depTx = baseTx({
      blockNumber: 10,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 6000n, logIndex: 1 }],
      circom: circomStub(T, [], RELAY, 6000n),
    });
    const N0 = await ownNote(key, 6000n, USDT, T, { createdTx: depTx.txHash });
    const spendCircom = {
      ...circomStub(T + 1n, []),
      feeToken: getAddress(USDC),
      flatFee: 1n,
      variableRate: 25n,
    };
    const spendTx = baseTx({
      blockNumber: 11,
      circom: spendCircom,
      payouts: [tr(ALICE, 1000, 2)],
      relayerFees: [tr(RELAY, 5000, 3)],
    });
    N0.spentTx = spendTx.txHash;
    const r = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 1000n })],
      notes: [N0],
      txs: [depTx, spendTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(r.status).toBe("FAIL");
    expect(r.nonPayroll.some((x) => x.kind === "excess_relayer_fee" && x.amount === 5000n)).toBe(true);
    expect(r.reasons.join(" ")).toMatch(/feeToken/);
  });

  it("Variant A: same feeToken (USDT) but relayer fee exceeds flatFee + variableRate ceiling FAILS with excess booked as nonPayroll", async () => {
    const depTx = baseTx({
      blockNumber: 10,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 6000n, logIndex: 1 }],
      circom: circomStub(T, [], RELAY, 6000n),
    });
    const N0 = await ownNote(key, 6000n, USDT, T, { createdTx: depTx.txHash });
    const spendTx = baseTx({
      blockNumber: 11,
      circom: { ...circomStub(T + 1n, []), feeToken: getAddress(USDT), flatFee: 1n, variableRate: 25n },
      payouts: [tr(ALICE, 1000, 2)],
      relayerFees: [tr(RELAY, 5000, 3)],
    });
    N0.spentTx = spendTx.txHash;
    const r = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 1000n })],
      notes: [N0],
      txs: [depTx, spendTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(r.status).toBe("FAIL");
    expect(r.nonPayroll.some((x) => x.kind === "excess_relayer_fee" && x.amount > 4900n)).toBe(true);
    expect(r.conservation[0]!.difference).toBe(0n);
  });

  it("Variant B: omitting relayList when a relayed tx is present FAILS (never silent PASS); txparse excludes non-feeToken transfers from relayerFees", async () => {
    const depTx = baseTx({
      blockNumber: 10,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 1050n, logIndex: 1 }],
      circom: circomStub(T, [], RELAY, 1050n),
    });
    const N0 = await ownNote(key, 1050n, USDT, T, { createdTx: depTx.txHash });
    const spendTx = baseTx({
      blockNumber: 11,
      circom: circomStub(T + 1n, []),
      payouts: [tr(ALICE, 1000, 2)],
      relayerFees: [tr(RELAY, 50, 3)],
    });
    N0.spentTx = spendTx.txHash;
    const r = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 1000n })],
      notes: [N0],
      txs: [depTx, spendTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(r.status).toBe("FAIL");
    expect(r.reasons.join(" ")).toMatch(/relayList was not provided/);

    // txparse check: transfer to relay in USDC when circom.feeToken is USDT goes to payouts, not relayerFees
    const realTx = fixture("tx-0x984f727984.json");
    const realRc = fixture("receipt-0x984f727984.json");
    const relayHex = "0x" + "e6bdf21ecd55358af595d3f5eea912a8e82eca5e".padStart(64, "0");
    const hinkalHex = "0x" + HINKAL_BSC.slice(2).toLowerCase().padStart(64, "0");
    const p = parseHinkalTx(realTx, {
      ...realRc,
      logs: [
        ...realRc.logs,
        { address: USDC, topics: [TOPIC_TRANSFER, hinkalHex, relayHex], data: "0x" + (5000n).toString(16).padStart(64, "0"), logIndex: "0xfe" },
      ],
    });
    expect(p.relayerFees.every((f) => f.token.toLowerCase() === USDT.toLowerCase())).toBe(true);
    expect(p.payouts.some((f) => f.token.toLowerCase() === USDC.toLowerCase() && f.amount === 5000n)).toBe(true);
  });
});

describe("VR-03: Cross-period spend replay & unenforced boundaries/hinkal/preconditions", () => {
  it("PoC: Period-1 spend (block 100) replayed into Period-2 (periodStartBlock=200, coverage 200..300) FAILS; stale rootCheck is INCOMPLETE", async () => {
    const depTx = baseTx({
      blockNumber: 50,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 1000n, logIndex: 1 }],
      circom: circomStub(T, [], RELAY, 1000n),
    });
    const N0 = await ownNote(key, 1000n, USDT, T, { createdTx: depTx.txHash });
    const oldSpend = baseTx({
      blockNumber: 100,
      circom: circomStub(T + 1n, []),
      payouts: [tr(ALICE, 1000, 2)],
      relayerFees: [],
    });
    N0.spentTx = oldSpend.txHash;
    const base: ReconcileInput = {
      lines: [mkLine({ seq: 1, address: ALICE, amount: 1000n })],
      notes: [N0],
      txs: [depTx, oldSpend],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      periodStartBlock: 200,
      coverage: { fromBlock: 200, toBlock: 300 },
      preconditions: { signatureOk: true, rootOk: true },
    };
    const r = await reconcile(base);
    expect(r.status).toBe("FAIL");
    expect(r.lines[0]!.verdict).toBe("FAIL");
    expect(r.reasons.join(" ")).toMatch(/predates periodStartBlock 200/);

    // Stale rootCheck.blockNumber = 10 < tx block 100 & coverage.toBlock 300 -> INCOMPLETE
    const stale = await reconcile({ ...base, rootCheck: { ok: true, problems: [], blockNumber: 10 } });
    expect(stale.status).toBe("INCOMPLETE");
    expect(stale.reasons.join(" ")).toMatch(/rootCheck block 10/);
  });

  it("Variant: wrong input.hinkal or omitted preconditions FAIL closed (never silent PASS)", async () => {
    const depTx = baseTx({
      blockNumber: 200,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 1000n, logIndex: 1 }],
      circom: circomStub(T, [], RELAY, 1000n),
    });
    const N0 = await ownNote(key, 1000n, USDT, T, { createdTx: depTx.txHash });
    const spendTx = baseTx({
      blockNumber: 210,
      circom: circomStub(T + 1n, []),
      payouts: [tr(ALICE, 1000, 2)],
      relayerFees: [],
    });
    N0.spentTx = spendTx.txHash;
    const good: ReconcileInput = {
      lines: [mkLine({ seq: 1, address: ALICE, amount: 1000n })],
      notes: [N0],
      txs: [depTx, spendTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      hinkal: HINKAL_BSC,
      periodStartBlock: 200,
      coverage: { fromBlock: 200, toBlock: 300 },
      rootCheck: { ok: true, problems: [], blockNumber: 300 },
      preconditions: { signatureOk: true, rootOk: true },
    };
    expect((await reconcile(good)).status).toBe("PASS");

    const badHinkal = await reconcile({ ...good, hinkal: "0x000000000000000000000000000000000000dEaD" });
    expect(badHinkal.status).toBe("FAIL");
    expect(badHinkal.reasons.join(" ")).toMatch(/configured Hinkal contract/);

    const noPre = await reconcile({ ...good, preconditions: undefined });
    expect(noPre.status).toBe("FAIL");
    expect(noPre.reasons.join(" ")).toMatch(/audit signature was not verified/);
    expect(noPre.reasons.join(" ")).toMatch(/manifest root was not verified/);
  });
});

describe("VR-06: leafHash covers payee & verifyAuditEnvelope rejects mixed-case duplicate keys", () => {
  it("PoC: mutating payee changes manifest root and fails verifyAuditEnvelope & verifySlip", async () => {
    const w = Wallet.createRandom();
    const lines = [mkLine({ seq: 1, payee: "Attacker Shell Co", address: ALICE, amount: 1000n })];
    const tree = buildTree(lines);
    const fields: AuditFields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      period: "2026-12",
      payerAddress: w.address,
      root: tree.root,
      total: totalsByToken(lines),
      lineCount: 1,
      depositPlan: totalsByToken(lines),
    };
    const sig = await w.signMessage(buildAuditMessage(fields));
    const tampered = [{ ...lines[0]!, payee: "Honest Alice (Auditor Verified)" }];
    expect(buildTree(tampered).root).not.toBe(tree.root);
    expect(verifyAuditEnvelope({ lines: tampered, fields, signature: sig }).ok).toBe(false);

    const sf = { chainId: 56, period: "2026-12", payerAddress: w.address, root: tree.root };
    const slipSig = await w.signMessage(buildSlipMessage(sf));
    expect(verifySlip({ line: tampered[0]!, proof: buildProof(tree, 0), fields: sf, signature: slipSig }).ok).toBe(false);
    expect(verifySlip({ line: lines[0]!, proof: buildProof(tree, 0), fields: sf, signature: slipSig, expectedPayerAddress: ATTACKER }).ok).toBe(false);
  });

  it("PoC & Variant: mixed-case duplicate token keys in total or depositPlan are rejected", async () => {
    const w = Wallet.createRandom();
    const lines = [mkLine({ seq: 1, address: ALICE, amount: 1000n })];
    const tree = buildTree(lines);
    const smuggledFields: AuditFields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      period: "2026-12",
      payerAddress: w.address,
      root: tree.root,
      total: { [USDT.toLowerCase()]: 1000n, [USDT.toUpperCase().replace("0X", "0x")]: 999999999n },
      lineCount: 1,
      depositPlan: { [USDT.toLowerCase()]: 1000n, [USDT.toUpperCase().replace("0X", "0x")]: 0n },
    };
    expect(() => buildAuditMessage(smuggledFields)).toThrow(ManifestError);
    const ver = verifyAuditEnvelope({ lines, fields: smuggledFields, signature: "0x12" });
    expect(ver.ok).toBe(false);
    expect(ver.problems.join(" ")).toMatch(/duplicate token key .* in total/);
    expect(ver.problems.join(" ")).toMatch(/duplicate token key .* in depositPlan/);
  });
});

describe("VR-07: Duplicate private recipient bypass & BN254 prime aliasing & amount overflow", () => {
  const HEAD = "seq,lineId,payee,method,address,token,amount,memo,salt\n";
  const DEC = { [USDT]: 18 };
  const salt = (n: number) => "0x" + n.toString(16).padStart(64, "0");

  it("PoC: leading-zero stealth padding and altered H0/H1/encKey for the same stealth are rejected as duplicates", async () => {
    const base = await privateAddressFor("vr07");
    const parts = base.split(",");
    const padded = ["0x00" + parts[0]!.slice(2), parts[1], parts[2], parts[3], parts[4], parts[5]].join(",");
    const diffMeta = [parts[0], "1", "2", "3", "4", "0x" + "ef".repeat(32)].join(",");
    const csv1 =
      HEAD +
      `1,L1,p1,private,"${base}",${USDT},10,,${salt(1)}\n` +
      `2,L2,p2,private,"${padded}",${USDT},10,,${salt(2)}\n`;
    expect(() => parseManifestCsv(csv1, DEC)).toThrow(/duplicate address/);
    const csv2 =
      HEAD +
      `1,L1,p1,private,"${base}",${USDT},10,,${salt(1)}\n` +
      `2,L2,p2,private,"${diffMeta}",${USDT},10,,${salt(2)}\n`;
    expect(() => parseManifestCsv(csv2, DEC)).toThrow(/duplicate address/);
    expect(canonicalPrivateAddress(padded)).toBe(canonicalPrivateAddress(base));
  });

  it("Variant: stealth >= BN254_FIELD_PRIME (stealth + p aliasing), zero stealth, and amount >= BN254_FIELD_PRIME are rejected", async () => {
    const base = await privateAddressFor("vr07-alias");
    const parts = base.split(",");
    const aliased = "0x" + (BigInt(parts[0]!) + BN254_FIELD_PRIME).toString(16);
    const aliasedAddr = [aliased, parts[1], parts[2], parts[3], parts[4], parts[5]].join(",");
    expect(() => parsePrivateAddress(aliasedAddr)).toThrow(/BN254_FIELD_PRIME/);
    const zeroAddr = ["0x0", parts[1], parts[2], parts[3], parts[4], parts[5]].join(",");
    expect(() => parsePrivateAddress(zeroAddr)).toThrow(/BN254_FIELD_PRIME/);
    const hugeCoord = [parts[0], BN254_FIELD_PRIME.toString(), parts[2], parts[3], parts[4], parts[5]].join(",");
    expect(() => parsePrivateAddress(hugeCoord)).toThrow(/BN254_FIELD_PRIME/);
    expect(() => parseAmount(BN254_FIELD_PRIME.toString(), 0)).toThrow(ManifestError);
  });
});

describe("VR-10: Non-vacuous fromPayer check when depositsIn is empty", () => {
  it("PoC: foreign-funded deposit with empty depositsIn (t.from = ATTACKER) FAILS", async () => {
    const depTx = baseTx({
      blockNumber: 10,
      from: ATTACKER,
      depositsIn: [],
      circom: circomStub(T, [], RELAY, 1000n),
    });
    const N0 = await ownNote(key, 1000n, USDT, T, { createdTx: depTx.txHash });
    const payTx = baseTx({
      blockNumber: 11,
      circom: circomStub(T + 1n, []),
      payouts: [tr(ALICE, 1000, 2)],
      relayerFees: [],
    });
    N0.spentTx = payTx.txHash;
    const r = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 1000n })],
      notes: [N0],
      txs: [depTx, payTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(r.status).toBe("FAIL");
    expect(r.nonPayroll.some((x) => x.kind === "foreign_deposit")).toBe(true);
  });
});

describe("VR-11 & VR-13.5: Malformed RPC log safety, expectFirstLeaf on empty range, and leaf-based note dedup", () => {
  it("malformed log data in fetchHinkalEvents and parseHinkalTx downgrades cleanly instead of throwing", async () => {
    const badLog = {
      address: HINKAL_BSC,
      topics: [TOPIC_NULLIFIED],
      data: "0x",
      blockNumber: "0x10",
      transactionHash: "0x" + "ab".repeat(32),
      logIndex: "0x1",
    };
    const rpc: RpcCall = async () => [badLog];
    const ev = await fetchHinkalEvents({ rpcUrls: ["http://a.invalid", "http://b.invalid"], fromBlock: 16, toBlock: 16, chunk: 1, rpc });
    expect(ev.status).toBe("incomplete");
    expect(ev.problems.join(" ")).toMatch(/malformed log/);

    const tx = fixture("tx-0x984f727984.json");
    const parsed = parseHinkalTx(tx, { status: "0x1", logs: [badLog] });
    expect(parsed.problems.join(" ")).toMatch(/malformed receipt log/);
  });

  it("buildAccountNotes deduplicates by leafIndex rather than collapsing distinct leaves with identical commitments", async () => {
    const k0 = testKey("vr13-dedup");
    const u = new Utxo({ amount: 5n, erc20TokenAddress: USDT, nullifyingKey: k0, spendingPublicKey: [1n, 2n], timeStamp: "1" });
    const enc = hexlify(encryptUtxo(u));
    const comm = BigInt(u.getCommitment());
    const res = await buildAccountNotes(
      k0,
      [
        { commitment: comm, index: TREE_OFFSET + 1n, encryptedOutput: enc, blockNumber: 1, txHash: "0x1", logIndex: 0 },
        { commitment: comm, index: TREE_OFFSET + 2n, encryptedOutput: enc, blockNumber: 2, txHash: "0x2", logIndex: 0 },
      ],
      [],
      { spendingPublicKey: [1n, 2n] },
    );
    expect(res.notes).toHaveLength(2);
    expect(res.notes.map((n) => n.leafIndex)).toEqual([1n, 2n]);
  });
});

describe("G5-01: Forged stealthAddress encrypted to payer encryptionKey (sealed & on-chain)", () => {
  const PAYER_NK = testKey("g5-01-payer");
  const PAYER_SPK: SpendingPublicKey = [11n, 22n];
  const FOREIGN_NK = testKey("g5-01-foreign");
  const FOREIGN_SPK: SpendingPublicKey = [33n, 44n];

  it("PoC (sealed): payer deposits 100, pays contractor 60, crafts 40 sealed output to foreign stealthAddress encrypted to payer encryptionKey -> rejected & FAIL (unexplained_private_output)", async () => {
    // Legitimate deposit note (100 USDT) owned by payer's (PAYER_NK, PAYER_SPK)
    const depUtxo = new Utxo({
      amount: 100n,
      erc20TokenAddress: USDT,
      nullifyingKey: PAYER_NK,
      spendingPublicKey: PAYER_SPK,
      timeStamp: T.toString(),
    });
    const depEnc = hexlify(encryptUtxo(depUtxo));
    const depComm = BigInt(depUtxo.getCommitment());
    const depNull = BigInt(depUtxo.getNullifier());

    // Foreign wallet's stealthAddress (payer cannot spend it; foreign wallet owns it)
    const foreignOwnerUtxo = new Utxo({
      amount: 40n,
      erc20TokenAddress: USDT,
      nullifyingKey: FOREIGN_NK,
      spendingPublicKey: FOREIGN_SPK,
      timeStamp: (T + 1n).toString(),
    });
    const foreignStealth = foreignOwnerUtxo.getStealthAddress();

    // Dishonest payer crafts a 40 USDT sealed output with foreignStealth but encrypted to PAYER_NK's encryptionKey
    const payerEncPubKey = UserKeys.getEncryptionKeyPair(PAYER_NK).publicKey;
    const forgedUtxo = new Utxo({
      amount: 40n,
      erc20TokenAddress: USDT,
      H0: depUtxo.H0!,
      stealthAddress: foreignStealth,
      encryptionKey: payerEncPubKey,
      timeStamp: (T + 1n).toString(),
    });
    const forgedEnc = hexlify(encryptUtxo(forgedUtxo));
    const forgedComm = BigInt(forgedUtxo.getCommitment());

    const depTx = baseTx({
      blockNumber: 10,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 100n, logIndex: 1 }],
      circom: circomStub(T, [{ commitment: depComm, emitted: true }], RELAY, 100n),
    });
    const spendTx = baseTx({
      blockNumber: 11,
      circom: circomStub(T + 1n, [{ commitment: forgedComm, emitted: true }]),
      payouts: [tr(ALICE, 60, 2)],
      relayerFees: [],
    });

    const rebuilt = await buildAccountNotes(
      PAYER_NK,
      [
        { commitment: depComm, index: TREE_OFFSET + 1n, encryptedOutput: depEnc, blockNumber: 10, txHash: depTx.txHash, logIndex: 1 },
        { commitment: forgedComm, index: TREE_OFFSET + 2n, encryptedOutput: forgedEnc, blockNumber: 11, txHash: spendTx.txHash, logIndex: 2 },
      ],
      [{ nullifier: depNull, blockNumber: 11, txHash: spendTx.txHash, logIndex: 0 }],
      { spendingPublicKey: PAYER_SPK },
    );

    // Crafted sealed note MUST be rejected, NOT counted as own/closing
    expect(rebuilt.notes).toHaveLength(1);
    expect(rebuilt.notes[0]!.amount).toBe(100n);
    expect(rebuilt.rejected).toHaveLength(1);
    expect(rebuilt.rejected[0]!.reason).toMatch(/stealthAddress/);

    const report = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 60n })],
      notes: rebuilt.notes,
      txs: [depTx, spendTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(report.status).toBe("FAIL");
    expect(report.nonPayroll.some((x) => x.kind === "unexplained_private_output" && x.amount === 40n)).toBe(true);
    expect(report.conservation[0]!.closing).toBe(0n);
    expect(report.conservation[0]!.nonPayroll).toBe(40n);
    expect(report.conservation[0]!.difference).toBe(0n);
  });

  it("Variant (on-chain): payer deposits 100, pays contractor 60, crafts 40 negative-index on-chain output with valid (H0,H1) for payer but foreign stealthAddress -> rejected & FAIL (unexplained_private_output)", async () => {
    const depUtxo = new Utxo({
      amount: 100n,
      erc20TokenAddress: USDT,
      nullifyingKey: PAYER_NK,
      spendingPublicKey: PAYER_SPK,
      timeStamp: T.toString(),
    });
    const depEnc = hexlify(encryptUtxo(depUtxo));
    const depComm = BigInt(depUtxo.getCommitment());
    const depNull = BigInt(depUtxo.getNullifier());

    const foreignOwnerUtxo = new Utxo({
      amount: 40n,
      erc20TokenAddress: USDT,
      nullifyingKey: FOREIGN_NK,
      spendingPublicKey: FOREIGN_SPK,
      timeStamp: (T + 1n).toString(),
    });
    const foreignStealth = BigInt(foreignOwnerUtxo.getStealthAddress());

    // Valid (H0, H1) stealth pair for PAYER_NK so UserKeys.verifyStealthPair passes, paired with foreignStealth!
    const h0 = depUtxo.H0!;
    const h1 = UserKeys.getH1FromH0(h0, PAYER_NK);
    const forgedOnChain = AbiCoder.defaultAbiCoder().encode(
      ["tuple(uint256,address,tuple(uint256,uint256,uint256,uint256,uint256),uint256)", "bytes"],
      [[40n, USDT, [h0[0], h0[1], h1[0], h1[1], foreignStealth], T + 1n], "0x"],
    );
    const forgedComm = BigInt(
      new Utxo({
        amount: 40n,
        erc20TokenAddress: USDT,
        H0: h0,
        stealthAddress: "0x" + foreignStealth.toString(16),
        timeStamp: (T + 1n).toString(),
      }).getCommitment(),
    );

    const depTx = baseTx({
      blockNumber: 10,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 100n, logIndex: 1 }],
      circom: circomStub(T, [{ commitment: depComm, emitted: true }], RELAY, 100n),
    });
    const spendTx = baseTx({
      blockNumber: 11,
      circom: circomStub(T + 1n, [{ commitment: forgedComm, emitted: true }]),
      payouts: [tr(ALICE, 60, 2)],
      relayerFees: [],
    });

    const rebuilt = await buildAccountNotes(
      PAYER_NK,
      [
        { commitment: depComm, index: TREE_OFFSET + 1n, encryptedOutput: depEnc, blockNumber: 10, txHash: depTx.txHash, logIndex: 1 },
        { commitment: forgedComm, index: -(TREE_OFFSET + 2n), encryptedOutput: forgedOnChain, blockNumber: 11, txHash: spendTx.txHash, logIndex: 2 },
      ],
      [{ nullifier: depNull, blockNumber: 11, txHash: spendTx.txHash, logIndex: 0 }],
      { spendingPublicKey: PAYER_SPK },
    );

    expect(rebuilt.notes).toHaveLength(1);
    expect(rebuilt.rejected).toHaveLength(1);
    expect(rebuilt.rejected[0]!.reason).toMatch(/stealthAddress/);

    const report = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 60n })],
      notes: rebuilt.notes,
      txs: [depTx, spendTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(report.status).toBe("FAIL");
    expect(report.nonPayroll.some((x) => x.kind === "unexplained_private_output" && x.amount === 40n)).toBe(true);
    expect(report.conservation[0]!.closing).toBe(0n);
    expect(report.conservation[0]!.nonPayroll).toBe(40n);
    expect(report.conservation[0]!.difference).toBe(0n);
  });

  it("Fail-closed defense-in-depth: reconcile() FAILS if notes lack stealthVerified (spendingPublicKey omitted) OR if forged stealth is passed directly alongside spendingPublicKey", async () => {
    const depUtxo = new Utxo({
      amount: 100n,
      erc20TokenAddress: USDT,
      nullifyingKey: PAYER_NK,
      spendingPublicKey: PAYER_SPK,
      timeStamp: T.toString(),
    });
    const depEnc = hexlify(encryptUtxo(depUtxo));
    const depComm = BigInt(depUtxo.getCommitment());
    const depNull = BigInt(depUtxo.getNullifier());

    const foreignOwnerUtxo = new Utxo({
      amount: 40n,
      erc20TokenAddress: USDT,
      nullifyingKey: FOREIGN_NK,
      spendingPublicKey: FOREIGN_SPK,
      timeStamp: (T + 1n).toString(),
    });
    const forgedUtxo = new Utxo({
      amount: 40n,
      erc20TokenAddress: USDT,
      H0: depUtxo.H0!,
      stealthAddress: foreignOwnerUtxo.getStealthAddress(),
      encryptionKey: UserKeys.getEncryptionKeyPair(PAYER_NK).publicKey,
      timeStamp: (T + 1n).toString(),
    });
    const forgedEnc = hexlify(encryptUtxo(forgedUtxo));
    const forgedComm = BigInt(forgedUtxo.getCommitment());

    const depTx = baseTx({
      blockNumber: 10,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 100n, logIndex: 1 }],
      circom: circomStub(T, [{ commitment: depComm, emitted: true }], RELAY, 100n),
    });
    const spendTx = baseTx({
      blockNumber: 11,
      circom: circomStub(T + 1n, [{ commitment: forgedComm, emitted: true }]),
      payouts: [tr(ALICE, 60, 2)],
      relayerFees: [],
    });

    // Case A: caller forgot spendingPublicKey in buildAccountNotes -> stealthVerified is false -> reconcile() FAILS closed
    const unverified = await buildAccountNotes(
      PAYER_NK,
      [
        { commitment: depComm, index: TREE_OFFSET + 1n, encryptedOutput: depEnc, blockNumber: 10, txHash: depTx.txHash, logIndex: 1 },
        { commitment: forgedComm, index: TREE_OFFSET + 2n, encryptedOutput: forgedEnc, blockNumber: 11, txHash: spendTx.txHash, logIndex: 2 },
      ],
      [{ nullifier: depNull, blockNumber: 11, txHash: spendTx.txHash, logIndex: 0 }],
    );
    expect(unverified.notes.every((n) => !n.stealthVerified)).toBe(true);
    const rUnverified = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 60n })],
      notes: unverified.notes,
      txs: [depTx, spendTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(rUnverified.status).toBe("FAIL");
    expect(rUnverified.reasons.join(" ")).toMatch(/spendingPublicKey/);

    // Case B: caller supplies nullifyingKey + spendingPublicKey to reconcile() -> forged note is stripped from own/closing even if pre-flagged
    const spoofed = unverified.notes.map((n) => ({ ...n, stealthVerified: true }));
    const rChecked = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 60n })],
      notes: spoofed,
      txs: [depTx, spendTx],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
      nullifyingKey: PAYER_NK,
      spendingPublicKey: PAYER_SPK,
    });
    expect(rChecked.status).toBe("FAIL");
    expect(rChecked.nonPayroll.some((x) => x.kind === "unexplained_private_output" && x.amount === 40n)).toBe(true);
    expect(rChecked.conservation[0]!.closing).toBe(0n);
  });
});

describe("v3 H1: July-2026 Legacy-Note Double-Spend & Duplicate Nullifier Replay Regression", () => {
  it("reconcile() FAILS closed when two spend transactions replay the same nullifier (DOUBLE_SPEND_NULLIFIER_REPLAY)", async () => {
    const depTx = baseTx({
      blockNumber: 10,
      from: PAYER,
      depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 100n, logIndex: 1 }],
      circom: circomStub(T, [{ commitment: 1000n, emitted: true }], RELAY, 100n),
    });
    const spend1 = baseTx({
      txHash: "0x" + "1a".repeat(32),
      blockNumber: 11,
      nullified: [5555n],
      circom: { ...circomStub(T + 1n, []), inputNullifiers: [5555n] },
      payouts: [tr(ALICE, 100, 2)],
      relayerFees: [],
    });
    const spend2 = baseTx({
      txHash: "0x" + "2b".repeat(32),
      blockNumber: 12,
      nullified: [5555n],
      circom: { ...circomStub(T + 2n, []), inputNullifiers: [5555n] },
      payouts: [tr("0x000000000000000000000000000000000000b0b0", 100, 3)],
      relayerFees: [],
    });
    const depNote = {
      amount: 100n,
      token: getAddress(USDT),
      stealthAddress: "0x" + "11".repeat(32),
      timeStamp: T,
      H0: [1n, 2n] as [bigint, bigint],
      commitment: 1000n,
      nullifier: 5555n,
      kind: "sealed" as const,
      stealthVerified: true,
      createdTx: depTx.txHash,
      createdBlock: 10,
      leafIndex: 1n,
      spentTx: spend1.txHash,
      spentBlock: 11,
    };
    const report = await reconcile({
      lines: [mkLine({ seq: 1, address: ALICE, amount: 100n })],
      notes: [depNote],
      txs: [depTx, spend1, spend2],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    });
    expect(report.status).toBe("FAIL");
    expect(report.reasons.join(" ")).toContain("DOUBLE_SPEND_NULLIFIER_REPLAY");
  });
});
void TOPIC_NEW_COMMITMENT;
