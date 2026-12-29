import http from "node:http";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { appendFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import {
  Address,
  StrKey,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { CONFIG, loadDeployment, txExplorerUrl } from "./config.js";
import { makeRpcServer, bytesNToScVal, simulateRead } from "./stellar.js";

export interface X402Requirement {
  x402Version: 2;
  scheme: "soroban-escrow";
  network: "stellar:testnet";
  networkPassphrase: string;
  asset: string;
  assetSymbol: string;
  amountStroops: string;
  payTo: string;
  vaultContractId: string;
  resource: string;
  description: string;
}

export interface EscrowProofHeader {
  taskIdHex: string;
  txHash: string;
  vaultContractId: string;
}

interface EscrowOnChain {
  payee: string;
  amount: bigint;
  created_ts: bigint;
  deadline_ts: bigint;
  spec_hash: Buffer;
  status: string | [string];
}

const HEX_64_RE = /^[0-9a-f]{64}$/i;

function normalizeStatus(status: unknown): string {
  if (typeof status === "string") return status;
  if (Array.isArray(status) && status.length > 0) return String(status[0]);
  if (status && typeof status === "object" && "tag" in status) {
    return String((status as { tag: unknown }).tag);
  }
  return String(status);
}

function bytesLikeToHex(val: unknown): string {
  if (!val) return "";
  if (typeof val === "string") return val.toLowerCase();
  if (val instanceof Uint8Array || Buffer.isBuffer(val)) {
    return Buffer.from(val).toString("hex").toLowerCase();
  }
  return "";
}

function getEnvelopeOperations(envelopeXdr: unknown): unknown[] {
  if (!envelopeXdr) return [];
  let env: any = envelopeXdr;
  if (typeof env === "string") {
    env = xdr.TransactionEnvelope.fromXDR(env, "base64");
  }
  if (!env || typeof env !== "object") return [];
  if (typeof env.switch === "function") {
    const sw = env.switch().name;
    if (sw === "envelopeTypeTxFeeBump") return env.feeBump().tx().innerTx().v1().tx().operations() || [];
    if (sw === "envelopeTypeTx") return env.v1().tx().operations() || [];
    if (sw === "envelopeTypeTxV0") return env.v0().tx().operations() || [];
    return [];
  }
  if (env.type === "envelopeTypeTxFeeBump") return env.feeBump?.tx?.innerTx?.v1?.tx?.operations || [];
  if (env.type === "envelopeTypeTx" || env.v1) return env.v1?.tx?.operations || [];
  if (env.type === "envelopeTypeTxV0" || env.v0) return env.v0?.tx?.operations || [];
  return [];
}

function verifyTxBindsCreateEscrow(
  txStatus: any,
  expected: {
    vaultContractId: string;
    taskIdHex: string;
    payTo: string;
    amountStroops: bigint;
    specHashHex: string;
  }
): { ok: boolean; reason?: string; detail?: string } {
  if (!txStatus || txStatus.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    return {
      ok: false,
      reason: "tx_not_success",
      detail: `Transaction status is ${String(txStatus?.status || "UNKNOWN")} (expected SUCCESS)`,
    };
  }

  const targetTask = expected.taskIdHex.toLowerCase();
  const targetSpec = expected.specHashHex.toLowerCase();
  let matchedEnvelope = false;

  const ops = getEnvelopeOperations(txStatus.envelopeXdr);
  for (const op of ops) {
    const opAny = op as any;
    const body = typeof opAny?.body === "function" ? opAny.body() : opAny?.body;
    const bodyType = typeof body?.switch === "function" ? body.switch().name : body?.type;
    if (bodyType !== "invokeHostFunction") continue;
    const ihfOp = typeof body.invokeHostFunctionOp === "function" ? body.invokeHostFunctionOp() : body.invokeHostFunctionOp;
    const hf = typeof ihfOp?.hostFunction === "function" ? ihfOp.hostFunction() : ihfOp?.hostFunction;
    const hfType = typeof hf?.switch === "function" ? hf.switch().name : hf?.type;
    if (hfType !== "hostFunctionTypeInvokeContract") continue;
    const ic = typeof hf.invokeContract === "function" ? hf.invokeContract() : hf.invokeContract;
    const rawAddr = typeof ic?.contractAddress === "function" ? ic.contractAddress() : ic?.contractAddress;
    const rawFn = typeof ic?.functionName === "function" ? ic.functionName() : ic?.functionName;
    const rawArgs = (typeof ic?.args === "function" ? ic.args() : ic?.args) || [];

    const cid = Address.fromScAddress(rawAddr).toString();
    const fnName = Buffer.isBuffer(rawFn) || rawFn instanceof Uint8Array
      ? Buffer.from(rawFn).toString("utf8")
      : String(rawFn || "");
    if (cid !== expected.vaultContractId || fnName !== "create_escrow" || rawArgs.length < 5) continue;

    const taskHex = bytesLikeToHex(scValToNative(rawArgs[0]));
    const payee = String(scValToNative(rawArgs[1]) || "");
    const amount = BigInt(scValToNative(rawArgs[2]));
    const specHex = bytesLikeToHex(scValToNative(rawArgs[4]));
    if (taskHex === targetTask && payee === expected.payTo && amount === expected.amountStroops && specHex === targetSpec) {
      matchedEnvelope = true;
      break;
    }
  }

  const ceRaw = txStatus?.events?.contractEventsXdr;
  const flatEvents: any[] = [];
  if (Array.isArray(ceRaw)) {
    for (const group of ceRaw) {
      if (Array.isArray(group)) {
        for (const sub of group) {
          if (Array.isArray(sub)) flatEvents.push(...sub);
          else if (sub) flatEvents.push(sub);
        }
      } else if (group) {
        flatEvents.push(group);
      }
    }
  }

  const matchedEvent =
    flatEvents.length > 0 &&
    flatEvents.some((ev) => {
      try {
        const rawCid = ev?.contractId?.value ?? ev?.contractId;
        const cid = typeof rawCid === "string" ? rawCid : StrKey.encodeContract(rawCid);
        if (cid !== expected.vaultContractId) return false;
        const v0 = typeof ev?.body === "function" ? ev.body()?.v0?.() : ev?.body?.v0;
        const rawTopics = typeof v0?.topics === "function" ? v0.topics() : v0?.topics;
        const rawData = typeof v0?.data === "function" ? v0.data() : v0?.data;
        if (!Array.isArray(rawTopics) || rawTopics.length < 3) return false;
        const topics = rawTopics.map((t: any) => scValToNative(t));
        const data = scValToNative(rawData) as Record<string, unknown>;
        return (
          String(topics[0]) === "escrow_created" &&
          bytesLikeToHex(topics[1]) === targetTask &&
          String(topics[2]) === expected.payTo &&
          BigInt(data?.amount as bigint | string | number) === expected.amountStroops &&
          bytesLikeToHex(data?.spec_hash) === targetSpec
        );
      } catch {
        return false;
      }
    });

  if (ops.length > 0 && !matchedEnvelope) {
    return {
      ok: false,
      reason: "tx_escrow_mismatch",
      detail: `Transaction did not invoke create_escrow(${targetTask.slice(0, 12)}…) on ${expected.vaultContractId} with matching terms`,
    };
  }
  if (!matchedEnvelope && !matchedEvent) {
    return {
      ok: false,
      reason: "tx_escrow_mismatch",
      detail: `Transaction did not invoke create_escrow(${targetTask.slice(0, 12)}…) on ${expected.vaultContractId} with matching terms`,
    };
  }
  if (flatEvents.length > 0 && !matchedEvent) {
    return {
      ok: false,
      reason: "tx_event_mismatch",
      detail: `Transaction did not emit matching escrow_created event for ${targetTask.slice(0, 12)}…`,
    };
  }
  return { ok: true };
}

function loadConsumedProofs(filePath: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!filePath || !existsSync(filePath)) return map;
  for (const line of readFileSync(filePath, "utf8").split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const rec = JSON.parse(line);
      if (rec?.taskIdHex && HEX_64_RE.test(rec.taskIdHex)) {
        map.set(String(rec.taskIdHex).toLowerCase(), String(rec.consumedAt || ""));
      }
    } catch {
      // skip malformed line
    }
  }
  return map;
}

export interface X402ServerOptions {
  port?: number;
  vaultContractId?: string;
  payeePublicKey?: string;
  priceStroops?: bigint;
  /** Optional path to JSONL replay log (defaults to `.local/x402_demo_consumed_proofs.jsonl`). Pass `null` to keep in-memory only (tests). */
  consumedProofsFile?: string | null;
  /** Optional RPC client override for deterministic unit testing. */
  rpcServer?: Pick<rpc.Server, "getAccount" | "simulateTransaction" | "getTransaction">;
  /** Optional clock override in epoch seconds for deterministic unit testing. */
  nowSec?: () => number;
}

export function createX402Server(opts: X402ServerOptions = {}): http.Server {
  const deployment = loadDeployment();
  const vaultContractId =
    opts.vaultContractId ||
    process.env.VAULT_CONTRACT_ID ||
    deployment?.vaultContractId;
  const payeePublicKey =
    opts.payeePublicKey ||
    process.env.PAYEE_PUBLIC_KEY ||
    deployment?.payeePublicKey;
  const priceStroops = opts.priceStroops ?? CONFIG.priceStroops;

  if (!vaultContractId || !payeePublicKey) {
    throw new Error(
      "Missing VAULT_CONTRACT_ID / PAYEE_PUBLIC_KEY (set env vars or generate deployments/testnet.json)"
    );
  }

  const rpcServer = opts.rpcServer ?? makeRpcServer();
  const consumedProofsFile =
    opts.consumedProofsFile !== undefined
      ? opts.consumedProofsFile
      : process.env.CONSUMED_PROOFS_FILE || resolve(".local/x402_demo_consumed_proofs.jsonl");
  const nowSec = opts.nowSec ?? (() => Math.floor(Date.now() / 1000));
  const consumedProofs = loadConsumedProofs(consumedProofsFile);
  const pendingProofClaims = new Set<string>();
  let persistQueue = Promise.resolve();

  function persistConsumedProof(record: Record<string, unknown>): Promise<void> {
    if (!consumedProofsFile) return Promise.resolve();
    const line = JSON.stringify(record) + "\n";
    let writeErr: unknown = null;
    persistQueue = persistQueue
      .catch(() => {})
      .then(async () => {
        try {
          mkdirSync(dirname(consumedProofsFile), { recursive: true, mode: 0o700 });
          await appendFile(consumedProofsFile, line, { mode: 0o600 });
        } catch (err) {
          writeErr = err;
        }
      });
    return persistQueue.then(() => {
      if (writeErr) throw writeErr;
    });
  }

  return http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);

    if (url.pathname === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          network: "stellar:testnet",
          vaultContractId,
          payeePublicKey,
          priceStroops: priceStroops.toString(),
        })
      );
      return;
    }

    if (url.pathname !== "/api/oracle/risk-score") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
      return;
    }

    const proofRaw = req.headers["x-payment-proof"];
    if (!proofRaw || typeof proofRaw !== "string") {
      const requirement: X402Requirement = {
        x402Version: 2,
        scheme: "soroban-escrow",
        network: "stellar:testnet",
        networkPassphrase: CONFIG.networkPassphrase,
        asset: CONFIG.tokenContractId,
        assetSymbol: "XLM",
        amountStroops: priceStroops.toString(),
        payTo: payeePublicKey,
        vaultContractId,
        resource: url.pathname,
        description:
          "Autonomous agent risk-score & Protocol 30 settlement quote backed by Flint Orbit AgentVault escrow",
      };

      const encoded = Buffer.from(JSON.stringify(requirement)).toString("base64");
      res.writeHead(402, {
        "Content-Type": "application/json",
        "PAYMENT-REQUIRED": encoded,
      });
      res.end(JSON.stringify({ error: "Payment Required", accepts: [requirement] }));
      return;
    }

    try {
      const proof = JSON.parse(
        Buffer.from(proofRaw, "base64").toString("utf8")
      ) as EscrowProofHeader;

      if (proof.vaultContractId !== vaultContractId) {
        throw new Error("Proof vaultContractId does not match server requirement");
      }
      if (!HEX_64_RE.test(proof.taskIdHex || "")) {
        throw new Error("Invalid taskIdHex format (expected 64 hex characters)");
      }
      if (!HEX_64_RE.test(proof.txHash || "")) {
        throw new Error("Invalid txHash format (expected 64 hex characters)");
      }

      const taskIdHex = proof.taskIdHex.toLowerCase();
      const txHash = proof.txHash.toLowerCase();

      // Fail-closed replay protection (persisted + concurrent in-flight lock).
      if (consumedProofs.has(taskIdHex)) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error: "Payment proof replay rejected",
            reason: "proof_already_consumed",
            taskIdHex,
            consumedAt: consumedProofs.get(taskIdHex) || null,
          })
        );
        return;
      }
      if (pendingProofClaims.has(taskIdHex)) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error: "Payment proof replay rejected",
            reason: "proof_in_flight",
            taskIdHex,
          })
        );
        return;
      }

      pendingProofClaims.add(taskIdHex);
      try {
        const expectedSpecHashHex = createHash("sha256")
          .update(`${url.pathname}:${payeePublicKey}:${priceStroops.toString()}`)
          .digest("hex");

        // 1. Verify txHash succeeded on-chain AND invoked create_escrow(taskIdHex) with exact terms.
        const txStatus = await rpcServer.getTransaction(txHash);
        const txBind = verifyTxBindsCreateEscrow(txStatus, {
          vaultContractId,
          taskIdHex,
          payTo: payeePublicKey,
          amountStroops: priceStroops,
          specHashHex: expectedSpecHashHex,
        });
        if (!txBind.ok) {
          const isMismatch = txBind.reason === "tx_escrow_mismatch" || txBind.reason === "tx_event_mismatch";
          res.writeHead(isMismatch ? 403 : 402, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "Payment proof verification failed",
              reason: txBind.reason,
              detail: txBind.detail,
            })
          );
          return;
        }

        // 2. Independently verify live on-chain escrow state (must be Open, unexpired, exact payee/amount/spec_hash).
        const taskIdBytes = Buffer.from(taskIdHex, "hex");
        const record = await simulateRead<EscrowOnChain>(
          rpcServer as rpc.Server,
          payeePublicKey,
          vaultContractId,
          "get_escrow",
          [bytesNToScVal(taskIdBytes)]
        );

        const status = normalizeStatus(record.status);
        const actualSpecHashHex = bytesLikeToHex(record.spec_hash);
        const currentSec = BigInt(nowSec());

        if (record.payee !== payeePublicKey) {
          throw new Error(`Escrow payee mismatch: got ${record.payee}`);
        }
        if (BigInt(record.amount) !== priceStroops) {
          throw new Error(
            `Escrow amount mismatch: got ${record.amount}, expected ${priceStroops}`
          );
        }
        if (actualSpecHashHex !== expectedSpecHashHex) {
          throw new Error("Escrow spec_hash does not match requested resource terms");
        }
        if (status !== "Open") {
          throw new Error(`Escrow status must be Open for delivery (got ${status})`);
        }
        if (BigInt(record.deadline_ts) <= currentSec) {
          throw new Error(`Escrow expired (deadline_ts=${record.deadline_ts}, now=${currentSec})`);
        }

        // 3. Persist replay marker BEFORE returning HTTP 200 (fail closed on persistence failure).
        const consumedAt = new Date().toISOString();
        const consumedRecord = {
          taskIdHex,
          txHash,
          vaultContractId,
          resource: url.pathname,
          specHashHex: expectedSpecHashHex,
          amountStroops: priceStroops.toString(),
          consumedAt,
        };
        await persistConsumedProof(consumedRecord);
        consumedProofs.set(taskIdHex, consumedAt);

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            paidVia: "flint-orbit-agent-vault-x402",
            network: "stellar:testnet",
            verifiedEscrow: {
              vaultContractId,
              taskIdHex,
              txHash,
              explorerUrl: txExplorerUrl(txHash),
              amountStroops: BigInt(record.amount).toString(),
              specHashHex: actualSpecHashHex,
              deadlineTs: BigInt(record.deadline_ts).toString(),
              status,
            },
            payload: {
              dataSource: "demo-fixture",
              isLiveMarketData: false,
              pair: "XLM/USDC",
              riskScore: 14,
              signal: "LOW_COUNTERPARTY_RISK",
              protocol: "Stellar Protocol 30 (Bell)",
              generatedAt: consumedAt,
            },
          })
        );
      } finally {
        pendingProofClaims.delete(taskIdHex);
      }
    } catch (err) {
      res.writeHead(402, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: "Payment proof verification failed",
          detail: err instanceof Error ? err.message : String(err),
        })
      );
    }
  });
}

const isMain =
  process.argv[1] && process.argv[1].endsWith("server.ts");
if (isMain) {
  const port = CONFIG.serverPort;
  const server = createX402Server({ port });
  server.listen(port, () => {
    console.log(
      `[x402-server] Listening on http://127.0.0.1:${port}/api/oracle/risk-score`
    );
  });
}
