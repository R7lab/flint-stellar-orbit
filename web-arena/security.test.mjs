import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  computeSpecHashHex,
  createJsonlQueue,
  createSlidingWindowLimiter,
  extractClientIp,
  isHex64,
  parseXlmToStroops,
  verifyCreateEscrowTransaction,
} from "./security.mjs";

const { Address, StrKey, nativeToScVal, scValToNative, xdr } = await import(
  "../agent-demo/node_modules/@stellar/stellar-sdk/lib/esm/index.js"
);

const VAULT_ID = "CDTARBO4Y2UFZMACR7ARLQ6YZWOHCZBMEBEYP2PYB263DQA4UPX6T6YW";
const OTHER_CONTRACT = "CB6CJ3QP2UZUD3NBHNWHNQTM4CXJBIXONNRDVSGH6QME2MW6MER6EBMC";
const PAYEE = "GCFOMDSSEK7BC34COJ2HMHZJ2TOQ62QE6FWN6W4VANMKSPFQMQTON2W7";
const TASK_HEX = "2d54b6de52162cd7f4b966cca2c591f9da27f6573e1d5ba398ddce3fc61e5e70";
const OTHER_TASK_HEX = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RESOURCE = "/orbit/api/pqc-paid?host=stellar.org";
const AMOUNT = 500_000n;
const SPEC_HEX = computeSpecHashHex(RESOURCE, PAYEE, AMOUNT);
const SDK = { Address, StrKey, scValToNative, xdr };

function makeTxInfo({
  status = "SUCCESS",
  contractId = VAULT_ID,
  fnName = "create_escrow",
  taskHex = TASK_HEX,
  payTo = PAYEE,
  amount = AMOUNT,
  specHex = SPEC_HEX,
  feeBump = false,
  includeEvent = true,
  eventContractId = contractId,
  eventTaskHex = taskHex,
  eventAmount = amount,
  eventSpecHex = specHex,
  eventName = "escrow_created",
} = {}) {
  const op = {
    body: {
      type: "invokeHostFunction",
      invokeHostFunctionOp: {
        hostFunction: {
          type: "hostFunctionTypeInvokeContract",
          invokeContract: {
            contractAddress: Address.fromString(contractId).toScAddress(),
            functionName: fnName,
            args: [
              nativeToScVal(Buffer.from(taskHex, "hex"), { type: "bytes" }),
              Address.fromString(payTo).toScVal(),
              nativeToScVal(amount, { type: "i128" }),
              nativeToScVal(1800000000n, { type: "u64" }),
              nativeToScVal(Buffer.from(specHex, "hex"), { type: "bytes" }),
            ],
          },
        },
      },
    },
  };

  const envelopeXdr = feeBump
    ? { type: "envelopeTypeTxFeeBump", feeBump: { tx: { innerTx: { v1: { tx: { operations: [op] } } } } } }
    : { type: "envelopeTypeTx", v1: { tx: { operations: [op] } } };

  const events = includeEvent
    ? {
        contractEventsXdr: [
          [
            {
              contractId: { value: StrKey.decodeContract(eventContractId) },
              body: {
                v0: {
                  topics: [
                    nativeToScVal(eventName, { type: "symbol" }),
                    nativeToScVal(Buffer.from(eventTaskHex, "hex"), { type: "bytes" }),
                    Address.fromString(payTo).toScVal(),
                  ],
                  data: nativeToScVal(
                    {
                      amount: eventAmount,
                      deadline_ts: 1800000000n,
                      spec_hash: Buffer.from(eventSpecHex, "hex"),
                    },
                    { type: "map" }
                  ),
                },
              },
            },
          ],
        ],
      }
    : undefined;

  return { status, ledger: 6502851, envelopeXdr, events };
}

test("MEDIUM-01: accepts valid create_escrow tx (v1 and feeBump) bound to taskIdHex & terms", () => {
  const res1 = verifyCreateEscrowTransaction(
    makeTxInfo(),
    { vaultContractId: VAULT_ID, taskIdHex: TASK_HEX, expectedPayTo: PAYEE, expectedAmountStroops: AMOUNT, expectedSpecHash: SPEC_HEX },
    SDK
  );
  assert.equal(res1.ok, true);
  assert.equal(res1.matchedEnvelope, true);
  assert.equal(res1.matchedEvent, true);
  assert.equal(res1.verifiedLedger, 6502851);

  const res2 = verifyCreateEscrowTransaction(
    makeTxInfo({ feeBump: true }),
    { vaultContractId: VAULT_ID, taskIdHex: TASK_HEX, expectedPayTo: PAYEE, expectedAmountStroops: AMOUNT, expectedSpecHash: SPEC_HEX },
    SDK
  );
  assert.equal(res2.ok, true);
});

test("MEDIUM-01: rejects non-SUCCESS, wrong contract, wrong fn, wrong taskIdHex, wrong amount/spec, or mismatched event", () => {
  const expected = { vaultContractId: VAULT_ID, taskIdHex: TASK_HEX, expectedPayTo: PAYEE, expectedAmountStroops: AMOUNT, expectedSpecHash: SPEC_HEX };

  assert.equal(verifyCreateEscrowTransaction(makeTxInfo({ status: "FAILED" }), expected, SDK).reason, "tx_failed");
  assert.equal(verifyCreateEscrowTransaction(makeTxInfo({ status: "NOT_FOUND" }), expected, SDK).reason, "tx_not_found");
  assert.equal(verifyCreateEscrowTransaction(makeTxInfo({ status: "PENDING" }), expected, SDK).reason, "tx_not_success");
  assert.equal(verifyCreateEscrowTransaction(makeTxInfo({ contractId: OTHER_CONTRACT }), expected, SDK).reason, "tx_escrow_mismatch");
  assert.equal(verifyCreateEscrowTransaction(makeTxInfo({ fnName: "release_escrow" }), expected, SDK).reason, "tx_escrow_mismatch");
  assert.equal(verifyCreateEscrowTransaction(makeTxInfo({ taskHex: OTHER_TASK_HEX }), expected, SDK).reason, "tx_escrow_mismatch");
  assert.equal(verifyCreateEscrowTransaction(makeTxInfo({ amount: 499_999n }), expected, SDK).reason, "tx_escrow_mismatch");
  assert.equal(verifyCreateEscrowTransaction(makeTxInfo({ specHex: OTHER_TASK_HEX }), expected, SDK).reason, "tx_escrow_mismatch");
  assert.equal(
    verifyCreateEscrowTransaction(makeTxInfo({ eventTaskHex: OTHER_TASK_HEX }), expected, SDK).reason,
    "tx_event_mismatch"
  );
});

test("MEDIUM-02: durable JSONL queue awaits disk write and propagates errors when throwOnError=true", async () => {
  const dir = await mkdtemp(join(tmpdir(), "orbit-sec-test-"));
  try {
    const q = createJsonlQueue();
    const okFile = join(dir, "consumed.jsonl");
    await q.append(okFile, { taskIdHex: TASK_HEX, ok: true }, { throwOnError: true });
    const raw = await readFile(okFile, "utf8");
    const parsed = JSON.parse(raw.trim());
    assert.equal(parsed.taskIdHex, TASK_HEX);

    // Writing into a directory path triggers EISDIR -> must reject when throwOnError=true
    const badPath = join(dir, "is-a-dir");
    await writeFile(badPath, "blocker");
    const impossible = join(badPath, "nested.jsonl");
    await assert.rejects(() => q.append(impossible, { taskIdHex: TASK_HEX }, { throwOnError: true }));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("MEDIUM-03: extractClientIp uses rightmost hop only from trusted proxy and ignores spoofed XFF from untrusted peers", () => {
  // Behind loopback Caddy: attacker spoofs leftmost XFF, Caddy appends real IP on right
  const behindProxy = {
    socket: { remoteAddress: "::ffff:127.0.0.1" },
    headers: { "x-forwarded-for": "1.2.3.4, 198.51.100.42" },
  };
  assert.equal(extractClientIp(behindProxy), "198.51.100.42");

  // Direct untrusted peer: completely ignore spoofed XFF and X-Real-IP
  const untrusted = {
    socket: { remoteAddress: "203.0.113.9" },
    headers: { "x-forwarded-for": "8.8.8.8, 1.1.1.1", "x-real-ip": "9.9.9.9" },
  };
  assert.equal(extractClientIp(untrusted), "203.0.113.9");

  // Loopback proxy with X-Real-IP fallback when no XFF
  const realIpOnly = {
    socket: { remoteAddress: "::1" },
    headers: { "x-real-ip": "::ffff:198.51.100.77" },
  };
  assert.equal(extractClientIp(realIpOnly), "198.51.100.77");
});

test("MEDIUM-04: global sliding-window limiter caps /api/live-x402 hourly invocations cleanly", () => {
  const lim = createSlidingWindowLimiter({ windowMs: 3_600_000, maxCount: 2 });
  const t0 = 1_700_000_000_000;
  assert.equal(lim.peek("global", t0).remaining, 2);
  assert.equal(lim.check("global", t0).allowed, true);
  assert.equal(lim.check("global", t0 + 1000).allowed, true);
  const blocked = lim.check("global", t0 + 2000);
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.remaining, 0);
  assert.ok(blocked.retryAfterSec > 0);
  // Window expiry frees slots
  assert.equal(lim.check("global", t0 + 3_600_001).allowed, true);
});

test("LOW-05 & hex validation: exact decimal XLM->stroops conversion without float drift", () => {
  assert.equal(parseXlmToStroops("0.05"), 500_000n);
  assert.equal(parseXlmToStroops("0.14"), 1_400_000n);
  assert.equal(parseXlmToStroops("999999999.1234567"), 9_999_999_991_234_567n);
  assert.equal(parseXlmToStroops("-0.5"), -5_000_000n);
  assert.equal(parseXlmToStroops(50), 500_000_000n);
  assert.throws(() => parseXlmToStroops("0.12345678"));
  assert.throws(() => parseXlmToStroops("abc"));
  assert.throws(() => parseXlmToStroops("1000000001"));
  assert.equal(isHex64(TASK_HEX), true);
  assert.equal(isHex64("not-hex"), false);
  assert.equal(isHex64(TASK_HEX.slice(0, 62)), false);
});
