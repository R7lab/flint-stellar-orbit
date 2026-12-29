/**
 * Pure, side-effect-free security helpers for Flint Orbit v2.2.2.
 * Imported by `web-arena/server.mjs` and unit-tested directly by `web-arena/security.test.mjs`.
 */
import { createHash } from "node:crypto";
import { appendFile, rename, stat } from "node:fs/promises";

export const HEX_64_RE = /^[0-9a-f]{64}$/i;
export const DEFAULT_TRUSTED_PROXIES = new Set(["127.0.0.1", "::1"]);
export const DEFAULT_MAX_LOG_BYTES = 10 * 1024 * 1024;

export function isHex64(value) {
  return typeof value === "string" && HEX_64_RE.test(value);
}

export function normalizeIp(raw) {
  if (typeof raw !== "string") return "";
  let ip = raw.trim();
  if (!ip) return "";
  // Strip IPv6 brackets if present
  if (ip.startsWith("[") && ip.endsWith("]")) {
    ip = ip.slice(1, -1);
  }
  // Normalize IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 -> 127.0.0.1)
  if (ip.toLowerCase().startsWith("::ffff:")) {
    const v4 = ip.slice(7);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v4)) return v4;
  }
  return ip;
}

/**
 * Hardened client IP extraction (MEDIUM-03).
 * Only trusts `X-Forwarded-For` when the immediate socket peer is in `trustedProxyIps`
 * (loopback by default). Takes the RIGHTMOST non-empty hop (appended by the trusted
 * reverse proxy), preventing clients from spoofing leftmost hops to bypass rate limits.
 */
export function extractClientIp(req, trustedProxyIps = DEFAULT_TRUSTED_PROXIES) {
  const peer = normalizeIp(req?.socket?.remoteAddress || "");
  if (peer && trustedProxyIps.has(peer)) {
    const xff = req?.headers?.["x-forwarded-for"];
    if (typeof xff === "string" && xff.trim()) {
      const hops = xff
        .split(",")
        .map((h) => normalizeIp(h))
        .filter(Boolean);
      if (hops.length > 0) {
        return hops[hops.length - 1];
      }
    }
    const realIp = normalizeIp(
      typeof req?.headers?.["x-real-ip"] === "string" ? req.headers["x-real-ip"] : ""
    );
    if (realIp) return realIp;
  }
  return peer || "unknown";
}

/**
 * Exact decimal-string XLM -> integer stroops conversion (LOW-05).
 * Avoids IEEE-754 float rounding artifacts and precision loss on large values.
 */
export function parseXlmToStroops(input, { minXlm = -1_000_000n, maxXlm = 1_000_000_000n } = {}) {
  let text;
  if (typeof input === "number") {
    if (!Number.isFinite(input)) {
      throw Object.assign(new Error("amountXlm must be a finite number"), { status: 400 });
    }
    text = input.toString();
    // Avoid scientific notation for valid finite decimals when possible
    if (/e/i.test(text)) {
      text = input.toFixed(7);
    }
  } else if (typeof input === "string") {
    text = input.trim();
  } else {
    throw Object.assign(new Error("amountXlm must be a number or decimal string"), { status: 400 });
  }

  const m = text.match(/^([+-])?(\d+)(?:\.(\d+))?$/);
  if (!m) {
    throw Object.assign(new Error("Invalid XLM decimal format"), { status: 400 });
  }

  const sign = m[1] === "-" ? -1n : 1n;
  const whole = BigInt(m[2]);
  const fracRaw = m[3] || "";
  if (fracRaw.length > 7) {
    throw Object.assign(new Error("XLM supports at most 7 decimal places (stroops)"), { status: 400 });
  }
  const frac = BigInt(fracRaw.padEnd(7, "0"));
  const stroops = sign * (whole * 10_000_000n + frac);

  if (stroops < minXlm * 10_000_000n || stroops > maxXlm * 10_000_000n) {
    throw Object.assign(
      new Error(`amountXlm must be between ${minXlm} and ${maxXlm}`),
      { status: 400 }
    );
  }
  return stroops;
}

export function bytesLikeToHex(val) {
  if (!val) return "";
  if (typeof val === "string") return val.toLowerCase();
  if (val instanceof Uint8Array || Buffer.isBuffer(val)) {
    return Buffer.from(val).toString("hex").toLowerCase();
  }
  if (val && typeof val === "object" && val.bytes) {
    return bytesLikeToHex(val.bytes);
  }
  return "";
}

export function computeSpecHashHex(resource, payTo, amountStroops) {
  return createHash("sha256")
    .update(`${resource}:${payTo}:${String(amountStroops)}`)
    .digest("hex");
}

function getEnvelopeOperations(envelopeXdr, xdrModule) {
  if (!envelopeXdr) return [];
  let env = envelopeXdr;
  if (typeof env === "string" && xdrModule?.TransactionEnvelope?.fromXDR) {
    env = xdrModule.TransactionEnvelope.fromXDR(env, "base64");
  }
  if (!env || typeof env !== "object") return [];

  // Legacy XDR class API (has .switch() method)
  if (typeof env.switch === "function") {
    const sw = env.switch().name;
    if (sw === "envelopeTypeTxFeeBump") {
      return env.feeBump().tx().innerTx().v1().tx().operations() || [];
    }
    if (sw === "envelopeTypeTx") {
      return env.v1().tx().operations() || [];
    }
    if (sw === "envelopeTypeTxV0") {
      return env.v0().tx().operations() || [];
    }
    return [];
  }

  // @stellar/stellar-sdk v17+ JS XDR union object API
  if (env.type === "envelopeTypeTxFeeBump") {
    return env.feeBump?.tx?.innerTx?.v1?.tx?.operations || [];
  }
  if (env.type === "envelopeTypeTx" || env.v1) {
    return env.v1?.tx?.operations || [];
  }
  if (env.type === "envelopeTypeTxV0" || env.v0) {
    return env.v0?.tx?.operations || [];
  }
  return [];
}

function extractInvokeContractFromOp(op, { Address, scValToNative }) {
  const body = typeof op?.body === "function" ? op.body() : op?.body;
  if (!body) return null;
  const bodyType = typeof body.switch === "function" ? body.switch().name : body.type;
  if (bodyType !== "invokeHostFunction") return null;

  const ihfOp = typeof body.invokeHostFunctionOp === "function" ? body.invokeHostFunctionOp() : body.invokeHostFunctionOp;
  const hf = typeof ihfOp?.hostFunction === "function" ? ihfOp.hostFunction() : ihfOp?.hostFunction;
  if (!hf) return null;
  const hfType = typeof hf.switch === "function" ? hf.switch().name : hf.type;
  if (hfType !== "hostFunctionTypeInvokeContract") return null;

  const ic = typeof hf.invokeContract === "function" ? hf.invokeContract() : hf.invokeContract;
  if (!ic) return null;
  const rawAddr = typeof ic.contractAddress === "function" ? ic.contractAddress() : ic.contractAddress;
  const rawFn = typeof ic.functionName === "function" ? ic.functionName() : ic.functionName;
  const rawArgs = (typeof ic.args === "function" ? ic.args() : ic.args) || [];

  const contractId = Address?.fromScAddress ? Address.fromScAddress(rawAddr).toString() : String(rawAddr || "");
  const fnName = Buffer.isBuffer(rawFn) || rawFn instanceof Uint8Array
    ? Buffer.from(rawFn).toString("utf8")
    : String(rawFn || "");
  const decodedArgs = rawArgs.map((a) => {
    if (scValToNative) {
      try {
        return scValToNative(a);
      } catch {
        return a;
      }
    }
    return a;
  });

  return { contractId, fnName, args: decodedArgs };
}

function flattenContractEvents(txInfo) {
  const ce = txInfo?.events?.contractEventsXdr;
  if (!Array.isArray(ce)) return [];
  const out = [];
  for (const item of ce) {
    if (Array.isArray(item)) {
      for (const sub of item) {
        if (Array.isArray(sub)) out.push(...sub);
        else if (sub) out.push(sub);
      }
    } else if (item) {
      out.push(item);
    }
  }
  return out;
}

function matchesEscrowCreatedEvent(ev, expected, { StrKey, scValToNative }) {
  try {
    const rawCid = ev?.contractId?.value ?? ev?.contractId;
    let contractId = "";
    if (typeof rawCid === "string") contractId = rawCid;
    else if (rawCid instanceof Uint8Array || Buffer.isBuffer(rawCid)) {
      contractId = StrKey?.encodeContract ? StrKey.encodeContract(rawCid) : "";
    }
    if (!contractId || contractId !== expected.vaultContractId) return false;

    const v0 = typeof ev?.body === "function" ? ev.body()?.v0?.() : ev?.body?.v0;
    if (!v0) return false;
    const rawTopics = typeof v0.topics === "function" ? v0.topics() : v0.topics;
    const rawData = typeof v0.data === "function" ? v0.data() : v0.data;
    if (!Array.isArray(rawTopics) || rawTopics.length < 3) return false;

    const topics = rawTopics.map((t) => (scValToNative ? scValToNative(t) : t));
    const data = scValToNative ? scValToNative(rawData) : rawData;

    const eventName = String(topics[0] || "");
    const eventTaskIdHex = bytesLikeToHex(topics[1]);
    const eventPayee = String(topics[2] || "");
    if (eventName !== "escrow_created") return false;
    if (eventTaskIdHex !== expected.taskIdHex.toLowerCase()) return false;
    if (expected.expectedPayTo && eventPayee !== expected.expectedPayTo) return false;

    if (data && typeof data === "object") {
      if (expected.expectedAmountStroops !== undefined && expected.expectedAmountStroops !== null) {
        if (BigInt(data.amount) !== BigInt(expected.expectedAmountStroops)) return false;
      }
      if (expected.expectedSpecHash) {
        if (bytesLikeToHex(data.spec_hash) !== expected.expectedSpecHash.toLowerCase()) return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Cryptographically bind `txInfo` from Soroban RPC `getTransaction()` to the exact
 * `vaultContractId.create_escrow(taskIdHex, payTo, amount, deadline, specHash)` call (MEDIUM-01 / HIGH-01).
 */
export function verifyCreateEscrowTransaction(
  txInfo,
  { vaultContractId, taskIdHex, expectedPayTo, expectedAmountStroops, expectedSpecHash },
  sdk = {}
) {
  if (!txInfo || typeof txInfo !== "object") {
    return { ok: false, reason: "tx_missing", detail: "Transaction response missing" };
  }
  if (txInfo.status !== "SUCCESS") {
    return {
      ok: false,
      reason: txInfo.status === "FAILED" ? "tx_failed" : txInfo.status === "NOT_FOUND" ? "tx_not_found" : "tx_not_success",
      detail: `Transaction status is ${String(txInfo.status || "UNKNOWN")} (expected SUCCESS)`,
    };
  }
  if (!isHex64(taskIdHex)) {
    return { ok: false, reason: "invalid_task_id", detail: "taskIdHex must be 64 hex chars" };
  }
  const targetTask = taskIdHex.toLowerCase();
  const targetSpec = expectedSpecHash ? expectedSpecHash.toLowerCase() : null;

  const ops = getEnvelopeOperations(txInfo.envelopeXdr, sdk.xdr);
  let matchedEnvelope = false;
  for (const op of ops) {
    const call = extractInvokeContractFromOp(op, sdk);
    if (!call) continue;
    if (call.contractId !== vaultContractId) continue;
    if (call.fnName !== "create_escrow") continue;
    if (call.args.length < 5) continue;

    const argTaskHex = bytesLikeToHex(call.args[0]);
    const argPayee = String(call.args[1] || "");
    let argAmount;
    try {
      argAmount = BigInt(call.args[2]);
    } catch {
      continue;
    }
    const argSpecHex = bytesLikeToHex(call.args[4]);

    if (argTaskHex !== targetTask) continue;
    if (expectedPayTo && argPayee !== expectedPayTo) continue;
    if (expectedAmountStroops !== undefined && expectedAmountStroops !== null && argAmount !== BigInt(expectedAmountStroops)) {
      continue;
    }
    if (targetSpec && argSpecHex !== targetSpec) continue;

    matchedEnvelope = true;
    break;
  }

  // Also check contract events when provided by RPC (defense in depth)
  const contractEvents = flattenContractEvents(txInfo);
  const matchedEvent =
    contractEvents.length > 0 &&
    contractEvents.some((ev) =>
      matchesEscrowCreatedEvent(
        ev,
        {
          vaultContractId,
          taskIdHex: targetTask,
          expectedPayTo,
          expectedAmountStroops,
          expectedSpecHash: targetSpec,
        },
        sdk
      )
    );

  if (ops.length > 0 && !matchedEnvelope) {
    return {
      ok: false,
      reason: "tx_escrow_mismatch",
      detail: `Transaction did not invoke create_escrow(${targetTask.slice(0, 12)}…) on ${vaultContractId} with matching terms`,
    };
  }
  if (!matchedEnvelope && !matchedEvent) {
    return {
      ok: false,
      reason: "tx_escrow_mismatch",
      detail: `Transaction did not invoke create_escrow(${targetTask.slice(0, 12)}…) on ${vaultContractId} with matching terms`,
    };
  }
  if (contractEvents.length > 0 && !matchedEvent) {
    return {
      ok: false,
      reason: "tx_event_mismatch",
      detail: `Transaction did not emit matching escrow_created event for ${targetTask.slice(0, 12)}…`,
    };
  }

  return {
    ok: true,
    matchedEnvelope,
    matchedEvent,
    verifiedLedger: Number(txInfo.ledger || 0) || null,
  };
}

/**
 * Serialized JSONL append queue with optional fail-closed error propagation (MEDIUM-02).
 */
export function createJsonlQueue({ maxBytes = DEFAULT_MAX_LOG_BYTES } = {}) {
  const queues = new Map();

  function append(filePath, obj, { throwOnError = false } = {}) {
    const line = JSON.stringify(obj) + "\n";
    const prev = queues.get(filePath) || Promise.resolve();
    let resultErr = null;
    const next = prev
      .catch(() => {})
      .then(async () => {
        try {
          const s = await stat(filePath).catch(() => null);
          if (s && s.size >= maxBytes) {
            await rename(filePath, `${filePath}.1`).catch(() => {});
          }
          await appendFile(filePath, line, { mode: 0o600 });
        } catch (err) {
          resultErr = err;
          if (!throwOnError) {
            console.error(`Failed to append ${filePath}:`, err.message);
          }
        }
      });
    queues.set(filePath, next);
    return next.then(() => {
      if (throwOnError && resultErr) throw resultErr;
    });
  }

  return { append };
}

/**
 * Bounded sliding-window rate limiter helper (MEDIUM-04).
 */
export function createSlidingWindowLimiter({ windowMs, maxCount, maxKeys = 2000 }) {
  const hits = new Map();

  function check(key, now = Date.now(), { commit = true } = {}) {
    const prev = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (prev.length >= maxCount) {
      hits.set(key, prev);
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - prev[0])) / 1000));
      return { allowed: false, retryAfterSec, remaining: 0 };
    }
    if (commit) {
      prev.push(now);
      hits.set(key, prev);
      if (hits.size > maxKeys) {
        for (const [k, arr] of hits) {
          if (!arr.length || now - arr[arr.length - 1] > windowMs) hits.delete(k);
        }
      }
    }
    return { allowed: true, retryAfterSec: 0, remaining: Math.max(0, maxCount - prev.length) };
  }

  function peek(key, now = Date.now()) {
    return check(key, now, { commit: false });
  }

  return { check, peek };
}
