import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import {
  Address,
  StrKey,
  nativeToScVal,
} from "@stellar/stellar-sdk";
import { createX402Server } from "./server.js";

const VAULT_ID = "CDTARBO4Y2UFZMACR7ARLQ6YZWOHCZBMEBEYP2PYB263DQA4UPX6T6YW";
const OTHER_CONTRACT = "CB6CJ3QP2UZUD3NBHNWHNQTM4CXJBIXONNRDVSGH6QME2MW6MER6EBMC";
const PAYEE = "GCFOMDSSEK7BC34COJ2HMHZJ2TOQ62QE6FWN6W4VANMKSPFQMQTON2W7";
const PRICE = 1_000_000n;
const RESOURCE = "/api/oracle/risk-score";
const SPEC_HEX = createHash("sha256")
  .update(`${RESOURCE}:${PAYEE}:${PRICE.toString()}`)
  .digest("hex");
const TASK_HEX = "1111111111111111111111111111111111111111111111111111111111111111";
const TX_HEX = "2222222222222222222222222222222222222222222222222222222222222222";
const OTHER_HEX = "3333333333333333333333333333333333333333333333333333333333333333";

function makeFakeRpc(opts: {
  txStatus?: string;
  txContractId?: string;
  txTaskHex?: string;
  txAmount?: bigint;
  txSpecHex?: string;
  escrowStatus?: string;
  escrowPayee?: string;
  escrowAmount?: bigint;
  escrowDeadline?: bigint;
  escrowSpecHex?: string;
}) {
  const txTaskHex = opts.txTaskHex ?? TASK_HEX;
  const txContractId = opts.txContractId ?? VAULT_ID;
  const txAmount = opts.txAmount ?? PRICE;
  const txSpecHex = opts.txSpecHex ?? SPEC_HEX;

  return {
    async getAccount() {
      return { accountId: () => PAYEE, sequenceNumber: () => "1", incrementSequenceNumber: () => {} } as any;
    },
    async getTransaction() {
      return {
        status: opts.txStatus ?? "SUCCESS",
        ledger: 6500000,
        envelopeXdr: {
          type: "envelopeTypeTx",
          v1: {
            tx: {
              operations: [
                {
                  body: {
                    type: "invokeHostFunction",
                    invokeHostFunctionOp: {
                      hostFunction: {
                        type: "hostFunctionTypeInvokeContract",
                        invokeContract: {
                          contractAddress: Address.fromString(txContractId).toScAddress(),
                          functionName: "create_escrow",
                          args: [
                            nativeToScVal(Buffer.from(txTaskHex, "hex"), { type: "bytes" }),
                            Address.fromString(PAYEE).toScVal(),
                            nativeToScVal(txAmount, { type: "i128" }),
                            nativeToScVal(1800000000n, { type: "u64" }),
                            nativeToScVal(Buffer.from(txSpecHex, "hex"), { type: "bytes" }),
                          ],
                        },
                      },
                    },
                  },
                },
              ],
            },
          },
        },
        events: {
          contractEventsXdr: [
            [
              {
                contractId: { value: StrKey.decodeContract(txContractId) },
                body: {
                  v0: {
                    topics: [
                      nativeToScVal("escrow_created", { type: "symbol" }),
                      nativeToScVal(Buffer.from(txTaskHex, "hex"), { type: "bytes" }),
                      Address.fromString(PAYEE).toScVal(),
                    ],
                    data: nativeToScVal({
                      amount: txAmount,
                      deadline_ts: 1800000000n,
                      spec_hash: Buffer.from(txSpecHex, "hex"),
                    }),
                  },
                },
              },
            ],
          ],
        },
      } as any;
    },
    async simulateTransaction() {
      return {
        result: {
          retval: nativeToScVal({
            payee: opts.escrowPayee ?? PAYEE,
            amount: opts.escrowAmount ?? PRICE,
            created_ts: 1700000000n,
            deadline_ts: opts.escrowDeadline ?? 1800000000n,
            spec_hash: Buffer.from(opts.escrowSpecHex ?? SPEC_HEX, "hex"),
            status: opts.escrowStatus ?? "Open",
          }),
        },
      } as any;
    },
  };
}

function encodeProof(taskIdHex: string, txHash: string, vaultContractId = VAULT_ID): string {
  return Buffer.from(JSON.stringify({ taskIdHex, txHash, vaultContractId })).toString("base64");
}

async function withServer(opts: Parameters<typeof createX402Server>[0], fn: (url: string) => Promise<void>) {
  const srv = createX402Server(opts);
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const addr = srv.address() as AddressInfo;
  try {
    await fn(`http://127.0.0.1:${addr.port}${RESOURCE}`);
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
}

test("HIGH-01 + INFO-03: accepts valid Open escrow once, marks fixture data, rejects replay across restarts", async () => {
  const dir = await mkdtemp(join(tmpdir(), "orbit-demo-test-"));
  const consumedFile = join(dir, "consumed.jsonl");
  const rpc = makeFakeRpc({});

  try {
    await withServer(
      {
        vaultContractId: VAULT_ID,
        payeePublicKey: PAYEE,
        priceStroops: PRICE,
        consumedProofsFile: consumedFile,
        rpcServer: rpc,
        nowSec: () => 1700000100,
      },
      async (url) => {
        // First request without proof -> 402
        const r0 = await fetch(url);
        assert.equal(r0.status, 402);

        // First valid proof -> 200 with demo-fixture disclosure
        const r1 = await fetch(url, {
          headers: { "x-payment-proof": encodeProof(TASK_HEX, TX_HEX) },
        });
        assert.equal(r1.status, 200);
        const body = (await r1.json()) as any;
        assert.equal(body.ok, true);
        assert.equal(body.payload.dataSource, "demo-fixture");
        assert.equal(body.payload.isLiveMarketData, false);

        // Same proof replayed -> 403
        const r2 = await fetch(url, {
          headers: { "x-payment-proof": encodeProof(TASK_HEX, TX_HEX) },
        });
        assert.equal(r2.status, 403);
      }
    );

    // Restart server backed by the same persisted consumedFile -> still 403!
    await withServer(
      {
        vaultContractId: VAULT_ID,
        payeePublicKey: PAYEE,
        priceStroops: PRICE,
        consumedProofsFile: consumedFile,
        rpcServer: rpc,
        nowSec: () => 1700000100,
      },
      async (url) => {
        const r3 = await fetch(url, {
          headers: { "x-payment-proof": encodeProof(TASK_HEX, TX_HEX) },
        });
        assert.equal(r3.status, 403);
      }
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("HIGH-01: rejects Released escrow, expired deadline, spec_hash/amount mismatch, unbound txHash, and bad hex", async () => {
  const cases: Array<{ name: string; proof: string; rpc: any; expectedStatus: number }> = [
    {
      name: "Released escrow rejected",
      proof: encodeProof(TASK_HEX, TX_HEX),
      rpc: makeFakeRpc({ escrowStatus: "Released" }),
      expectedStatus: 402,
    },
    {
      name: "Expired deadline rejected",
      proof: encodeProof(TASK_HEX, TX_HEX),
      rpc: makeFakeRpc({ escrowDeadline: 1700000100n }), // deadline <= now
      expectedStatus: 402,
    },
    {
      name: "spec_hash mismatch rejected",
      proof: encodeProof(TASK_HEX, TX_HEX),
      rpc: makeFakeRpc({ escrowSpecHex: OTHER_HEX }),
      expectedStatus: 402,
    },
    {
      name: "amount mismatch rejected",
      proof: encodeProof(TASK_HEX, TX_HEX),
      rpc: makeFakeRpc({ escrowAmount: PRICE + 1n }),
      expectedStatus: 402,
    },
    {
      name: "txHash for wrong contract rejected",
      proof: encodeProof(TASK_HEX, TX_HEX),
      rpc: makeFakeRpc({ txContractId: OTHER_CONTRACT }),
      expectedStatus: 403,
    },
    {
      name: "txHash for wrong taskIdHex rejected",
      proof: encodeProof(TASK_HEX, TX_HEX),
      rpc: makeFakeRpc({ txTaskHex: OTHER_HEX }),
      expectedStatus: 403,
    },
    {
      name: "non-hex taskIdHex rejected",
      proof: encodeProof("zz" + TASK_HEX.slice(2), TX_HEX),
      rpc: makeFakeRpc({}),
      expectedStatus: 402,
    },
    {
      name: "short txHash rejected",
      proof: encodeProof(TASK_HEX, "abcd"),
      rpc: makeFakeRpc({}),
      expectedStatus: 402,
    },
  ];

  for (const c of cases) {
    await withServer(
      {
        vaultContractId: VAULT_ID,
        payeePublicKey: PAYEE,
        priceStroops: PRICE,
        consumedProofsFile: null,
        rpcServer: c.rpc,
        nowSec: () => 1700000100,
      },
      async (url) => {
        const res = await fetch(url, { headers: { "x-payment-proof": c.proof } });
        assert.equal(res.status, c.expectedStatus, `${c.name}: expected ${c.expectedStatus}, got ${res.status}`);
      }
    );
  }
});
