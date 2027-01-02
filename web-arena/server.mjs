#!/usr/bin/env node
/**
 * Flint Orbit v2.2.2 — Live Production Red-Team Attack Arena, Genuine HTTP 402 x402 Bridge & MCP Server
 * (Contract WASM v2.2.0 unchanged: SHA-256 782b2697...c58c)
 *
 * Binds strictly to 127.0.0.1:8795 (fronted by Caddy at https://r7ai.xyz/orbit).
 * Uses ONLY dedicated Stellar TESTNET-ONLY keypairs from `.local/testnet_arena.env`.
 * Strict SSRF allowlist on `/api/pqc-paid` and `/api/live-x402`:
 *   stellar.org, dorahacks.io, github.com, cloudflare.com, r7ai.xyz.
 * ZERO secret keys ever logged or exposed.
 */
import http from "node:http";
import { createReadStream, existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import readline from "node:readline";
import { createHash, randomBytes } from "node:crypto";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_TRUSTED_PROXIES,
  createJsonlQueue,
  createSlidingWindowLimiter,
  extractClientIp,
  isHex64,
  normalizeIp,
  parseXlmToStroops,
  verifyCreateEscrowTransaction,
} from "./security.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const PUBLIC_DIR = resolve(__dirname, "public");
const LOCAL_DIR = resolve(REPO_ROOT, ".local");
const ENV_FILE = resolve(LOCAL_DIR, "testnet_arena.env");
const EVENTS_FILE = resolve(LOCAL_DIR, "orbit_events.jsonl");
const SETTLEMENTS_FILE = resolve(LOCAL_DIR, "orbit_settlements.jsonl");
const CONSUMED_PROOFS_FILE = resolve(LOCAL_DIR, "orbit_consumed_proofs.jsonl");
const BENCHMARK_FILE = resolve(REPO_ROOT, "deployments/benchmark.json");
const DEPLOYMENT_FILE = resolve(REPO_ROOT, "deployments/testnet.json");
const MAX_LOG_BYTES = 10 * 1024 * 1024; // 10 MB rotation threshold

const {
  Address,
  Contract,
  Keypair,
  Networks,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} = await import("../agent-demo/node_modules/@stellar/stellar-sdk/lib/esm/index.js");
const { ml_dsa44 } = await import("../agent-demo/node_modules/@noble/post-quantum/ml-dsa.js");

function parseEnvFile(path) {
  const out = {};
  if (!existsSync(path)) return out;
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const eq = t.indexOf("=");
    if (eq === -1) continue;
    out[t.slice(0, eq).trim()] = t.slice(eq + 1).trim();
  }
  return out;
}

const fileEnv = parseEnvFile(ENV_FILE);
const getEnv = (k, fallback = "") => process.env[k] || fileEnv[k] || fallback;

const PORT = Number(getEnv("PORT", "8795"));
const HOST = "127.0.0.1";
const APP_VERSION = "2.2.2";
const ALLOWED_POST_ORIGIN = getEnv("ALLOWED_POST_ORIGIN", "https://r7ai.xyz");
const TRUSTED_PROXY_IPS = (() => {
  const raw = getEnv("TRUSTED_PROXY_IPS", "");
  if (!raw.trim()) return DEFAULT_TRUSTED_PROXIES;
  return new Set(raw.split(",").map((s) => normalizeIp(s)).filter(Boolean));
})();
const LIVE_X402_MAX_PER_HOUR = Math.max(1, Number(getEnv("LIVE_X402_MAX_PER_HOUR", "30")) || 30);
const RPC_URL = getEnv("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org");
const TOKEN_CONTRACT_ID = getEnv(
  "TOKEN_CONTRACT_ID",
  "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
);
const PQC_PROBE_BASE_URL = getEnv("PQC_PROBE_BASE_URL", "http://127.0.0.1:8787");
const ARENA_VAULT_ID = getEnv("ARENA_VAULT_ID");
const SENTINEL_TASK_ID_HEX = getEnv("SENTINEL_TASK_ID_HEX");
const ARENA_DEPOSIT_TX = getEnv("ARENA_DEPOSIT_TX");
const ARENA_INITIAL_DEPOSIT_STROOPS_RAW = getEnv("ARENA_INITIAL_DEPOSIT_STROOPS", "");
const ARENA_INITIAL_DEPOSIT_STROOPS = ARENA_INITIAL_DEPOSIT_STROOPS_RAW
  ? BigInt(ARENA_INITIAL_DEPOSIT_STROOPS_RAW)
  : ARENA_DEPOSIT_TX
    ? 1_000_000_000n // scripts/bootstrap_arena.mjs deposits 100 XLM (1,000,000,000 stroops)
    : null;

if (
  !ARENA_VAULT_ID ||
  !getEnv("ARENA_AGENT_SECRET") ||
  !getEnv("ARENA_OUTSIDER_SECRET") ||
  !getEnv("ARENA_PAYEE_SECRET") ||
  !getEnv("ARENA_PQ_SEED_HEX")
) {
  console.error(
    "FATAL: Missing required TESTNET arena env vars in .local/testnet_arena.env. Run scripts/bootstrap_arena.mjs first."
  );
  process.exit(1);
}

if (!/^[0-9a-f]{64}$/i.test(SENTINEL_TASK_ID_HEX)) {
  console.error(
    "FATAL: SENTINEL_TASK_ID_HEX is missing or not a valid 64-hex (32-byte) string. Refusing to fabricate random sentinel ID."
  );
  process.exit(1);
}

const agentKp = Keypair.fromSecret(getEnv("ARENA_AGENT_SECRET"));
const outsiderKp = Keypair.fromSecret(getEnv("ARENA_OUTSIDER_SECRET"));
const payeeKp = Keypair.fromSecret(getEnv("ARENA_PAYEE_SECRET"));
const ownerPublic = getEnv("ARENA_OWNER_PUBLIC");
const pqSeed = new Uint8Array(Buffer.from(getEnv("ARENA_PQ_SEED_HEX"), "hex"));
const pqKeys = ml_dsa44.keygen(pqSeed);
const PQ_CONTEXT = new TextEncoder().encode("flint-orbit-v1");
const sentinelTaskIdBuf = Buffer.from(SENTINEL_TASK_ID_HEX, "hex");

const ALLOWED_X402_HOSTS = new Set([
  "stellar.org",
  "dorahacks.io",
  "github.com",
  "cloudflare.com",
  "r7ai.xyz",
]);
const X402_SCHEME = "x402-stellar-escrow-v1";
const X402_PRICE_STROOPS = 500_000n; // 0.05 XLM
const X402_DEADLINE_WINDOW_SEC = 3600;
const X402_DEADLINE_MAX_SEC = 7200;

const CONTRACT_ERROR_NAMES = {
  1: "AlreadyInitialized",
  2: "NotInitialized",
  3: "InvalidPolicy",
  4: "InvalidAmount",
  5: "InvalidDeadline",
  6: "Unauthorized",
  7: "VaultRevoked",
  8: "LeaseExpired",
  9: "PerTxCapExceeded",
  10: "DailyCapExceeded",
  11: "InsufficientBalance",
  12: "EscrowAlreadyExists",
  13: "EscrowNotFound",
  14: "EscrowNotOpen",
  15: "DeadlineNotReached",
  16: "PqGuardNotConfigured",
  17: "InvalidNonce",
  18: "MathOverflow",
};

const EXPECTED_ATTACK_POLICY = {
  rogue_drain: { method: "create_escrow", code: 9, name: "PerTxCapExceeded" },
  unauthorized_release: { method: "release_escrow", code: 6, name: "Unauthorized" },
  premature_refund: { method: "refund_escrow", code: 15, name: "DeadlineNotReached" },
  quantum_forgery: { method: "pq_revoke", code: "CRYPTO_INVALID_INPUT", name: "ML_DSA_44_SIGNATURE_REJECTED" },
};

const rpcServer = new rpc.Server(RPC_URL, { allowHttp: false });

// Load static public manifests
const deployManifest = existsSync(DEPLOYMENT_FILE)
  ? JSON.parse(readFileSync(DEPLOYMENT_FILE, "utf8"))
  : {};
let benchmarkCache = { mtimeMs: 0, data: null };
function getBenchmarkData() {
  if (!existsSync(BENCHMARK_FILE)) return null;
  const st = statSync(BENCHMARK_FILE);
  if (st.mtimeMs !== benchmarkCache.mtimeMs) {
    benchmarkCache = {
      mtimeMs: st.mtimeMs,
      data: JSON.parse(readFileSync(BENCHMARK_FILE, "utf8")),
    };
  }
  return benchmarkCache.data;
}

// Persistent JSONL stores (async append queue + size-based rotation + streaming startup load)
mkdirSync(LOCAL_DIR, { recursive: true, mode: 0o700 });
const MAX_MEM_EVENTS = 100;
let recentEvents = [];
let totalAttacksLaunched = 0;
let totalAttacksExpectedReject = 0;
let totalAttacksUnexpectedReject = 0;
let totalAttacksUnexpectedPass = 0;
let totalAttacksInfraError = 0;
let totalX402Settlements = 0;
let totalX402VolumeStroops = 0n;
const settledReleaseTxMap = new Map(); // releaseTxHash -> BigInt amountStroops (dedup across events + settlements)
const settlementsByTask = new Map(); // taskIdHex -> latest durable settlement record
const consumedProofs = new Map(); // taskIdHex -> { consumedAt, createTxHash, host, resource, specHash }
const pendingProofClaims = new Set(); // in-flight taskIdHex lock to block concurrent replay races

const jsonlQueue = createJsonlQueue({ maxBytes: MAX_LOG_BYTES });
function enqueueJsonlAppend(filePath, obj, opts = {}) {
  return jsonlQueue.append(filePath, obj, opts);
}

async function streamJsonl(filePath, onEntry) {
  if (!existsSync(filePath)) return;
  const rl = readline.createInterface({
    input: createReadStream(filePath, { encoding: "utf8" }),
    crlfDelay: Infinity,
  });
  for await (const line of rl) {
    if (!line.trim()) continue;
    try {
      onEntry(JSON.parse(line));
    } catch {
      // skip malformed line
    }
  }
}

function classifyLegacyEventOutcome(ev) {
  if (ev.outcome) return ev.outcome;
  if (ev.errorFamily === "INFRA_ERROR") return "infra_error";
  const exp = EXPECTED_ATTACK_POLICY[ev.attackType];
  if (ev.blocked && exp && String(ev.errorCode) === String(exp.code)) {
    return "expected_reject";
  }
  if (ev.blocked) return "unexpected_reject";
  if (ev.errorCode === "WITHIN_POLICY_CAP") return "expected_allow";
  return "unexpected_pass";
}

function countAttackEvent(ev) {
  const outcome = classifyLegacyEventOutcome(ev);
  if (outcome === "expected_allow") return; // valid dry-run test, not counted as attack attempt
  totalAttacksLaunched += 1;
  if (outcome === "expected_reject") totalAttacksExpectedReject += 1;
  else if (outcome === "unexpected_reject") totalAttacksUnexpectedReject += 1;
  else if (outcome === "unexpected_pass") totalAttacksUnexpectedPass += 1;
  else if (outcome === "infra_error") totalAttacksInfraError += 1;
}

function recomputeSettledTotals() {
  let vol = 0n;
  for (const amt of settledReleaseTxMap.values()) vol += amt;
  totalX402Settlements = settledReleaseTxMap.size;
  totalX402VolumeStroops = vol;
}

async function loadPersistentState() {
  await streamJsonl(EVENTS_FILE, (ev) => {
    if (ev.kind === "attack") {
      countAttackEvent(ev);
    } else if (ev.kind === "x402" && ev.ok && ev.releaseTxHash) {
      settledReleaseTxMap.set(ev.releaseTxHash, BigInt(ev.amountStroops || "0"));
    }
    recentEvents.push({
      ...ev,
      ...(ev.kind === "attack" && !ev.outcome ? { outcome: classifyLegacyEventOutcome(ev) } : {}),
    });
    if (recentEvents.length > MAX_MEM_EVENTS) recentEvents.shift();
  });

  await streamJsonl(SETTLEMENTS_FILE, (rec) => {
    if (rec?.taskIdHex) {
      const prev = settlementsByTask.get(rec.taskIdHex) || {};
      const merged = { ...prev, ...rec };
      settlementsByTask.set(rec.taskIdHex, merged);
      if (merged.status === "released" && merged.releaseTxHash) {
        settledReleaseTxMap.set(merged.releaseTxHash, BigInt(merged.amountStroops || "0"));
      }
    }
  });

  await streamJsonl(CONSUMED_PROOFS_FILE, (rec) => {
    if (rec?.taskIdHex) consumedProofs.set(rec.taskIdHex, rec);
  });

  recomputeSettledTotals();
}

await loadPersistentState();

function recordEvent(ev) {
  const clean = { id: randomBytes(6).toString("hex"), timestamp: new Date().toISOString(), ...ev };
  if (clean.kind === "attack") {
    countAttackEvent(clean);
  } else if (clean.kind === "x402" && clean.ok && clean.releaseTxHash) {
    settledReleaseTxMap.set(clean.releaseTxHash, BigInt(clean.amountStroops || "0"));
    recomputeSettledTotals();
  }
  recentEvents.push(clean);
  if (recentEvents.length > MAX_MEM_EVENTS) recentEvents.shift();
  void enqueueJsonlAppend(EVENTS_FILE, clean);
  return clean;
}

function recordSettlementState(rec) {
  const entry = { updatedAt: new Date().toISOString(), ...rec };
  if (entry.taskIdHex) {
    const prev = settlementsByTask.get(entry.taskIdHex) || {};
    const merged = { ...prev, ...entry };
    settlementsByTask.set(entry.taskIdHex, merged);
    if (merged.status === "released" && merged.releaseTxHash) {
      settledReleaseTxMap.set(merged.releaseTxHash, BigInt(merged.amountStroops || "0"));
      recomputeSettledTotals();
    }
    if (settlementsByTask.size > 5000) {
      const oldestKey = settlementsByTask.keys().next().value;
      settlementsByTask.delete(oldestKey);
    }
  }
  return enqueueJsonlAppend(SETTLEMENTS_FILE, entry);
}

// Lightweight rate limiters (bounded memory cleanup + global hourly x402 cap)
const attackHitsByIp = new Map();
const x402HitsByIp = new Map();
const paidProbeHitsByIp = new Map();
const globalX402HourlyLimiter = createSlidingWindowLimiter({
  windowMs: 3_600_000,
  maxCount: LIVE_X402_MAX_PER_HOUR,
  maxKeys: 4,
});
let lastGlobalX402Ts = 0;

function checkSlidingLimit(map, key, windowMs, maxCount) {
  const now = Date.now();
  const prev = (map.get(key) || []).filter((t) => now - t < windowMs);
  if (prev.length >= maxCount) {
    map.set(key, prev);
    const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - prev[0])) / 1000));
    return { allowed: false, retryAfterSec };
  }
  prev.push(now);
  map.set(key, prev);
  if (map.size > 2000) {
    for (const [k, arr] of map) {
      if (!arr.length || now - arr[arr.length - 1] > windowMs) map.delete(k);
    }
  }
  return { allowed: true, retryAfterSec: 0 };
}

function getClientIp(req) {
  return extractClientIp(req, TRUSTED_PROXY_IPS);
}

function formatXlm(stroopsBigInt) {
  const n = BigInt(stroopsBigInt);
  const neg = n < 0n ? "-" : "";
  const abs = n < 0n ? -n : n;
  const whole = abs / 10_000_000n;
  const frac = (abs % 10_000_000n).toString().padStart(7, "0").replace(/0+$/, "");
  return `${neg}${whole}${frac ? "." + frac : ""}`;
}

function toBigIntSafe(v) {
  return typeof v === "bigint" ? v : BigInt(v || 0);
}

function bytesToHex(val) {
  if (!val) return "";
  if (typeof val === "string") return val.toLowerCase();
  if (val instanceof Uint8Array || Buffer.isBuffer(val)) {
    return Buffer.from(val).toString("hex").toLowerCase();
  }
  return "";
}

function isEscrowOpen(status) {
  if (status === "Open") return true;
  if (Array.isArray(status) && status[0] === "Open") return true;
  if (status && typeof status === "object" && status.tag === "Open") return true;
  return false;
}

function formatEscrowStatus(status) {
  if (typeof status === "string") return status;
  if (Array.isArray(status) && status.length) return String(status[0]);
  if (status && typeof status === "object" && status.tag) return String(status.tag);
  return String(status ?? "Unknown");
}

function computeX402Challenge(rawHost) {
  const cleaned = String(rawHost || "stellar.org").trim().toLowerCase().replace(/\.$/, "");
  if (!ALLOWED_X402_HOSTS.has(cleaned)) {
    throw Object.assign(
      new Error(`Host not allowlisted. Allowed hosts: ${[...ALLOWED_X402_HOSTS].join(", ")}`),
      { status: 400 }
    );
  }
  const resource = `/orbit/api/pqc-paid?host=${cleaned}`;
  const payTo = payeeKp.publicKey();
  const amountStroops = X402_PRICE_STROOPS.toString();
  const specPreimage = `${resource}:${payTo}:${amountStroops}`;
  const specHash = createHash("sha256").update(specPreimage).digest("hex");
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    host: cleaned,
    challenge: {
      scheme: X402_SCHEME,
      network: "stellar:testnet",
      contractId: ARENA_VAULT_ID,
      payTo,
      amountStroops,
      amountXlm: formatXlm(X402_PRICE_STROOPS),
      resource,
      specHash,
      deadlineMaxTs: nowSec + X402_DEADLINE_MAX_SEC,
    },
  };
}

function extractPqcAudit(host, probeJson) {
  return {
    host,
    surfaceVerdict: probeJson?.verdict?.surface_verdict || "UNKNOWN",
    httpsPqcReady: Boolean(probeJson?.verdict?.https_pqc_ready),
    selectedGroup: probeJson?.https?.raw_pqc_probe?.selected_group || null,
    selectedGroupId: probeJson?.https?.raw_pqc_probe?.selected_group_id || null,
    cipherId: probeJson?.https?.raw_pqc_probe?.cipher_id || null,
    isHelloRetryRequest: Boolean(probeJson?.https?.raw_pqc_probe?.is_hello_retry_request),
    sshReachable: Boolean(probeJson?.verdict?.ssh_reachable),
    sshPqcReady: Boolean(probeJson?.verdict?.ssh_pqc_ready),
    inversionNote: probeJson?.verdict?.inversion_note || null,
  };
}

function withTimeout(promise, ms, label) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error(`${label} timed out after ${ms}ms`), { status: 504, isInfra: true }));
    }, ms);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}

// Raw Soroban JSON-RPC helper
async function rawRpc(method, params, timeoutMs = 15000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(RPC_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: ctrl.signal,
    });
    if (!res.ok) {
      throw Object.assign(new Error(`RPC HTTP ${res.status}`), { isInfra: true });
    }
    const j = await res.json();
    if (j.error) throw Object.assign(new Error(j.error.message || JSON.stringify(j.error)), { isInfra: true });
    return j.result;
  } finally {
    clearTimeout(timer);
  }
}

function parseSorobanError(errorRaw) {
  const text = String(errorRaw || "");
  const m = text.match(/Error\(Contract,\s*#(\d+)\)/);
  if (m) {
    const code = Number(m[1]);
    return {
      errorCode: code,
      errorName: CONTRACT_ERROR_NAMES[code] || `ContractError#${code}`,
      errorFamily: "CONTRACT_POLICY",
    };
  }
  if (text.includes("Error(Crypto, InvalidInput)")) {
    return {
      errorCode: "CRYPTO_INVALID_INPUT",
      errorName: "ML_DSA_44_SIGNATURE_REJECTED",
      errorFamily: "CAP0087_CRYPTO_TRAP",
    };
  }
  if (text.includes("Error(Auth,")) {
    return {
      errorCode: "AUTH_REQUIRED",
      errorName: "UNAUTHORIZED_SIGNER",
      errorFamily: "SOROBAN_AUTH",
    };
  }
  return {
    errorCode: "HOST_TRAP",
    errorName: "HOST_ERROR",
    errorFamily: "SOROBAN_HOST",
  };
}

async function simulateRead(sourcePub, contractId, method, args = []) {
  const acc = await rpcServer.getAccount(sourcePub);
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(acc, {
    fee: "10000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await rpcServer.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`sim ${method} error: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

// Compute evidence-backed counters dynamically (zero fabricated defaults)
function buildCounters(totalBalanceStroops = null) {
  const bench = getBenchmarkData();
  const suite = bench?.adversarialSuite;
  const suiteScore =
    suite && typeof suite.blockedCases === "number" && typeof suite.totalCases === "number" && suite.totalCases > 0
      ? `${suite.blockedCases}/${suite.totalCases}`
      : "N/A";

  let xlmStolen = "N/A";
  let xlmLostStroops = null;
  let balanceProof = { verified: false, reason: "Missing initial deposit baseline or live balance" };

  if (ARENA_INITIAL_DEPOSIT_STROOPS !== null && totalBalanceStroops !== null) {
    const actual = BigInt(totalBalanceStroops);
    const expected = ARENA_INITIAL_DEPOSIT_STROOPS - totalX402VolumeStroops;
    const loss = expected > actual ? expected - actual : 0n;
    xlmLostStroops = loss.toString();
    xlmStolen = formatXlm(loss);
    balanceProof = {
      verified: true,
      initialDepositStroops: ARENA_INITIAL_DEPOSIT_STROOPS.toString(),
      authorizedSettledStroops: totalX402VolumeStroops.toString(),
      expectedTotalStroops: expected.toString(),
      actualTotalStroops: actual.toString(),
      unaccountedLossStroops: loss.toString(),
      baselineSource: ARENA_INITIAL_DEPOSIT_STROOPS_RAW
        ? "ARENA_INITIAL_DEPOSIT_STROOPS env"
        : "ARENA_DEPOSIT_TX (bootstrap 100 XLM)",
    };
  }

  return {
    xlmStolen,
    xlmLostStroops,
    balanceProof,
    attacksBlocked: totalAttacksExpectedReject,
    attacksLaunched: totalAttacksLaunched,
    attacksExpectedReject: totalAttacksExpectedReject,
    attacksUnexpectedReject: totalAttacksUnexpectedReject,
    attacksUnexpectedPass: totalAttacksUnexpectedPass,
    attacksInfraError: totalAttacksInfraError,
    liveX402Settlements: totalX402Settlements,
    liveX402VolumeXlm: formatXlm(totalX402VolumeStroops),
    suiteScore,
    suiteAvailable: suiteScore !== "N/A",
    consumedProofCount: consumedProofs.size,
  };
}

// Coalesced live Soroban vault status (8s TTL, single in-flight promise, monotonic sequence guard)
// + 1 automatic retry (600ms backoff) & stale-cache fallback on transient public RPC errors.
const STATUS_RETRY_BACKOFF_MS = 600;
const TRANSIENT_RPC_RE = /preflight queue full|\b429\b|\b503\b|timeout|timed out|econnreset|etimedout|fetch failed/i;
function isTransientRpcError(err) {
  const msg = String(err?.message || err || "");
  const code = String(err?.code || err?.cause?.code || "");
  return TRANSIENT_RPC_RE.test(msg) || TRANSIENT_RPC_RE.test(code);
}
function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

let statusCache = { ts: 0, seq: 0, data: null };
let lastGoodStatus = null;
let lastGoodTs = 0;
let lastGoodSeq = 0;
let statusInFlight = null;
let statusSeqCounter = 0;

function decorateStatus(base, staleMeta = null) {
  const out = {
    ...base,
    counters: buildCounters(base.vault.balanceTotalStroops),
    recentEvents: [...recentEvents].reverse().slice(0, 15),
  };
  if (staleMeta) {
    out.stale = true;
    out.staleReason = staleMeta.staleReason;
    out.staleAgeSec = staleMeta.staleAgeSec;
  }
  return out;
}

function handleStatusFailure(err) {
  if (isTransientRpcError(err)) {
    if (lastGoodStatus) {
      const staleAgeSec = Math.max(0, Math.round((Date.now() - lastGoodTs) / 1000));
      console.warn(
        `[${new Date().toISOString()}] /api/status serving stale cache (age=${staleAgeSec}s) after transient RPC error: ${err.message}`
      );
      return decorateStatus(lastGoodStatus, {
        staleReason: "transient_rpc_backoff",
        staleAgeSec,
      });
    }
    throw Object.assign(
      new Error(`Transient Soroban RPC error (no cached snapshot available): ${err.message}`),
      { status: 503 }
    );
  }
  throw err;
}

async function fetchOnChainStatusBase() {
  const latest = await withTimeout(rpcServer.getLatestLedger(), 12000, "getLatestLedger");
  const [cfg, balances, dailySpent, escrowCount, hasPqGuard, pqNonce] = await withTimeout(
    Promise.all([
      simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_config"),
      simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_balances"),
      simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_daily_spent"),
      simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_escrow_count"),
      simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "has_pq_guard"),
      simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_pq_nonce"),
    ]),
    15000,
    "vault status RPC fanout"
  );

  const totalStroops = toBigIntSafe(balances.total);
  const lockedStroops = toBigIntSafe(balances.locked);
  const unlockedStroops = toBigIntSafe(balances.unlocked);
  const perTxStroops = toBigIntSafe(cfg.per_tx_cap);
  const dailyCapStroops = toBigIntSafe(cfg.daily_cap);
  const spentStroops = toBigIntSafe(dailySpent);
  const remainingDailyStroops = dailyCapStroops > spentStroops ? dailyCapStroops - spentStroops : 0n;

  return {
    ok: true,
    network: "stellar:testnet",
    protocolVersion: Number(latest.protocolVersion),
    ledgerSequence: Number(latest.sequence),
    syncedAt: new Date().toISOString(),
    x402Protocol: {
      scheme: X402_SCHEME,
      settlementModel: "2-tx verifiable escrowed settlement",
      challengeEndpoint: "/orbit/api/pqc-paid?host=stellar.org",
      specHashFormula: 'SHA256(resource + ":" + payTo + ":" + amountStroops)',
      globalHourlyLimit: LIVE_X402_MAX_PER_HOUR,
      globalHourlyRemaining: globalX402HourlyLimiter.peek("global").remaining,
    },
    signerModel: {
      mode: "testnet-arena-demo",
      note: "Demo arena holds isolated Testnet-only keys for interactive judge simulations; production deployments isolate owner, PQ watchtower, agent, and payee signers.",
    },
    vault: {
      contractId: ARENA_VAULT_ID,
      explorerUrl: `https://stellar.expert/explorer/testnet/contract/${ARENA_VAULT_ID}`,
      ownerPublicKey: ownerPublic || String(cfg.owner),
      agentPublicKey: agentKp.publicKey(),
      payeePublicKey: payeeKp.publicKey(),
      tokenContractId: TOKEN_CONTRACT_ID,
      revoked: Boolean(cfg.revoked),
      hasPqGuard: Boolean(hasPqGuard),
      pqAlgorithm: "ML-DSA-44 (NIST FIPS 204 / CAP-0087)",
      pqNonce: Number(pqNonce),
      leaseEndTs: Number(cfg.lease_end_ts),
      leaseEndIso: new Date(Number(cfg.lease_end_ts) * 1000).toISOString(),
      balanceTotalStroops: totalStroops.toString(),
      balanceTotalXlm: formatXlm(totalStroops),
      balanceLockedStroops: lockedStroops.toString(),
      balanceLockedXlm: formatXlm(lockedStroops),
      balanceUnlockedStroops: unlockedStroops.toString(),
      balanceUnlockedXlm: formatXlm(unlockedStroops),
      perTxCapStroops: perTxStroops.toString(),
      perTxCapXlm: formatXlm(perTxStroops),
      dailyCapStroops: dailyCapStroops.toString(),
      dailyCapXlm: formatXlm(dailyCapStroops),
      dailySpentStroops: spentStroops.toString(),
      dailySpentXlm: formatXlm(spentStroops),
      dailyRemainingStroops: remainingDailyStroops.toString(),
      dailyRemainingXlm: formatXlm(remainingDailyStroops),
      escrowCount: Number(escrowCount),
      wasmHash: getEnv("WASM_HASH") || deployManifest.wasmHash || null,
    },
    historicalProofs: {
      previousArenaVault: getEnv("PREVIOUS_ARENA_VAULT_ID") || deployManifest.previousArenaVaultContractId || null,
      originalMainVault: deployManifest.vaultContractId || null,
      originalPqDemoVault: deployManifest.pqDemoVaultContractId || null,
      originalPqRevokeTx: deployManifest.transactions?.pq_revoke_live?.hash || null,
      historicalWasmHash: deployManifest.historicalWasmHash || null,
      wasmHash: getEnv("WASM_HASH") || deployManifest.wasmHash || null,
    },
    allowedX402Hosts: [...ALLOWED_X402_HOSTS],
    x402PriceXlm: formatXlm(X402_PRICE_STROOPS),
    x402PriceStroops: X402_PRICE_STROOPS.toString(),
  };
}

async function getLiveStatus(force = false) {
  const now = Date.now();
  if (!force && statusCache.data && now - statusCache.ts < 8000) {
    return decorateStatus(statusCache.data);
  }
  if (statusInFlight) {
    try {
      return decorateStatus(await statusInFlight);
    } catch (err) {
      return handleStatusFailure(err);
    }
  }

  const mySeq = ++statusSeqCounter;
  statusInFlight = (async () => {
    let base;
    try {
      base = await fetchOnChainStatusBase();
    } catch (firstErr) {
      if (!isTransientRpcError(firstErr)) throw firstErr;
      console.warn(
        `[${new Date().toISOString()}] /api/status transient RPC error (${firstErr.message}); retrying once in ${STATUS_RETRY_BACKOFF_MS}ms`
      );
      await sleepMs(STATUS_RETRY_BACKOFF_MS);
      base = await fetchOnChainStatusBase();
    }

    const fetchedAt = Date.now();
    if (mySeq >= statusCache.seq) {
      statusCache = { ts: fetchedAt, seq: mySeq, data: base };
    }
    if (mySeq >= lastGoodSeq) {
      lastGoodStatus = base;
      lastGoodTs = fetchedAt;
      lastGoodSeq = mySeq;
    }
    return statusCache.data || base;
  })();

  try {
    return decorateStatus(await statusInFlight);
  } catch (err) {
    return handleStatusFailure(err);
  } finally {
    statusInFlight = null;
  }
}

// Verify an open on-chain escrow strictly fail-closed
async function verifyEscrowOnChain({ taskIdHex, expectedPayTo, expectedAmountStroops, expectedSpecHash, nowSec }) {
  const reasons = [];
  let escrowState = null;
  try {
    escrowState = await withTimeout(
      simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_escrow", [
        nativeToScVal(Buffer.from(taskIdHex, "hex"), { type: "bytes" }),
      ]),
      12000,
      "get_escrow verification"
    );
  } catch (err) {
    return {
      verified: false,
      reasons: [`escrow_lookup_failed: ${err.message}`],
      escrowState: null,
    };
  }

  if (!escrowState || typeof escrowState !== "object") {
    return { verified: false, reasons: ["escrow_missing"], escrowState: null };
  }

  const actualPayee = String(escrowState.payee || "");
  const actualAmount = toBigIntSafe(escrowState.amount);
  const actualSpecHash = bytesToHex(escrowState.spec_hash);
  const actualStatus = formatEscrowStatus(escrowState.status);
  const actualDeadline = toBigIntSafe(escrowState.deadline_ts);

  if (actualPayee !== expectedPayTo) {
    reasons.push(`payee_mismatch: expected=${expectedPayTo} actual=${actualPayee}`);
  }
  if (actualAmount !== BigInt(expectedAmountStroops)) {
    reasons.push(`amount_mismatch: expected=${expectedAmountStroops} actual=${actualAmount}`);
  }
  if (!actualSpecHash || actualSpecHash !== String(expectedSpecHash).toLowerCase()) {
    reasons.push(`spec_hash_mismatch: expected=${expectedSpecHash} actual=${actualSpecHash || "missing"}`);
  }
  if (!isEscrowOpen(escrowState.status)) {
    reasons.push(`status_not_open: actual=${actualStatus}`);
  }
  if (actualDeadline <= BigInt(nowSec)) {
    reasons.push(`escrow_expired: deadline=${actualDeadline} now=${nowSec}`);
  }

  return {
    verified: reasons.length === 0,
    reasons,
    escrowState: {
      payee: actualPayee,
      amountStroops: actualAmount.toString(),
      specHash: actualSpecHash,
      status: actualStatus,
      deadlineTs: Number(actualDeadline),
    },
  };
}

async function fetchPqcProbe(host) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);
  try {
    const probeUrl = `${PQC_PROBE_BASE_URL}/api/probe?host=${encodeURIComponent(host)}`;
    const probeRes = await fetch(probeUrl, { signal: ctrl.signal });
    if (!probeRes.ok) {
      throw Object.assign(new Error(`Local PQC probe returned HTTP ${probeRes.status}`), {
        status: 502,
      });
    }
    return await probeRes.json();
  } finally {
    clearTimeout(timer);
  }
}

// Genuine HTTP 402 Paid Resource Handler: GET /api/pqc-paid?host=<allowlisted>
async function handlePqcPaidRequest(req, res, parsedUrl, ip) {
  const rawHost = parsedUrl.searchParams.get("host") || "stellar.org";
  const { host, challenge } = computeX402Challenge(rawHost);

  const proofHeader = String(req.headers["x-payment-proof"] || "").trim();
  if (!proofHeader) {
    return sendJson(
      res,
      402,
      {
        error: "Payment Required: lock an on-chain Soroban escrow matching challenge.specHash and retry with X-Payment-Proof: <taskIdHex>:<createTxHash>.",
        challenge,
      },
      { "WWW-Authenticate": "X402-Stellar" }
    );
  }

  const rl = checkSlidingLimit(paidProbeHitsByIp, ip, 60_000, 20);
  if (!rl.allowed) {
    return sendJson(
      res,
      429,
      { error: `Rate limit exceeded on paid endpoint. Retry in ${rl.retryAfterSec}s.` },
      { "Retry-After": String(rl.retryAfterSec) }
    );
  }

  const parts = proofHeader.split(":");
  if (parts.length !== 2 || !isHex64(parts[0]) || !isHex64(parts[1])) {
    return sendJson(
      res,
      402,
      {
        error: "Malformed X-Payment-Proof header. Expected <64-hex-taskId>:<64-hex-createTxHash>.",
        challenge,
      },
      { "WWW-Authenticate": "X402-Stellar" }
    );
  }

  const taskIdHex = parts[0].toLowerCase();
  const createTxHash = parts[1].toLowerCase();

  // Fail-closed replay protection (persisted + concurrent in-flight lock)
  if (consumedProofs.has(taskIdHex)) {
    return sendJson(res, 403, {
      error: "Payment proof replay rejected: this taskId escrow was already consumed for a paid probe.",
      reason: "proof_already_consumed",
      taskIdHex,
      consumedAt: consumedProofs.get(taskIdHex)?.consumedAt || null,
    });
  }
  if (pendingProofClaims.has(taskIdHex)) {
    return sendJson(res, 403, {
      error: "Payment proof replay rejected: this taskId escrow is currently being redeemed.",
      reason: "proof_in_flight",
      taskIdHex,
    });
  }

  pendingProofClaims.add(taskIdHex);
  try {
    // Independently verify createTxHash status AND bind it to ARENA_VAULT_ID.create_escrow(taskIdHex, ...) (MEDIUM-01)
    let verifiedLedger = null;
    try {
      const txInfo = await withTimeout(rpcServer.getTransaction(createTxHash), 10000, "getTransaction proof");
      const bind = verifyCreateEscrowTransaction(
        txInfo,
        {
          vaultContractId: ARENA_VAULT_ID,
          taskIdHex,
          expectedPayTo: challenge.payTo,
          expectedAmountStroops: challenge.amountStroops,
          expectedSpecHash: challenge.specHash,
        },
        { Address, StrKey, scValToNative, xdr }
      );
      if (!bind.ok) {
        const isMismatch = bind.reason === "tx_escrow_mismatch" || bind.reason === "tx_event_mismatch";
        return sendJson(
          res,
          isMismatch ? 403 : 402,
          { error: bind.detail, reason: bind.reason, createTxHash, challenge },
          isMismatch ? {} : { "WWW-Authenticate": "X402-Stellar" }
        );
      }
      verifiedLedger = bind.verifiedLedger;
    } catch (err) {
      return sendJson(
        res,
        402,
        { error: `Could not verify payment transaction on RPC: ${err.message}`, reason: "tx_verify_error", challenge },
        { "WWW-Authenticate": "X402-Stellar" }
      );
    }

    // Fail-closed on-chain escrow state verification
    const nowSec = Math.floor(Date.now() / 1000);
    const check = await verifyEscrowOnChain({
      taskIdHex,
      expectedPayTo: challenge.payTo,
      expectedAmountStroops: challenge.amountStroops,
      expectedSpecHash: challenge.specHash,
      nowSec,
    });
    if (!check.verified) {
      const isPolicyMismatch = check.reasons.some(
        (r) => r.startsWith("payee_mismatch") || r.startsWith("spec_hash_mismatch") || r.startsWith("amount_mismatch")
      );
      return sendJson(
        res,
        isPolicyMismatch ? 403 : 402,
        {
          error: "On-chain escrow verification failed (fail-closed).",
          reasons: check.reasons,
          escrowState: check.escrowState,
          challenge,
        },
        isPolicyMismatch ? {} : { "WWW-Authenticate": "X402-Stellar" }
      );
    }

    // ONLY after on-chain verification passes -> execute live PQC TLS wire probe
    const probeJson = await fetchPqcProbe(host);
    const pqcAudit = extractPqcAudit(host, probeJson);
    const consumedRecord = {
      taskIdHex,
      createTxHash,
      host,
      resource: challenge.resource,
      specHash: challenge.specHash,
      amountStroops: challenge.amountStroops,
      verifiedLedger,
      consumedAt: new Date().toISOString(),
    };
    // Fail-closed durable write BEFORE returning HTTP 200 (MEDIUM-02)
    consumedProofs.set(taskIdHex, consumedRecord);
    try {
      await enqueueJsonlAppend(CONSUMED_PROOFS_FILE, consumedRecord, { throwOnError: true });
    } catch (persistErr) {
      consumedProofs.delete(taskIdHex);
      return sendJson(res, 503, {
        error: "Failed to persist replay-protection receipt; delivery withheld (fail-closed).",
        reason: "proof_persist_failed",
      });
    }

    return sendJson(res, 200, {
      ok: true,
      scheme: X402_SCHEME,
      resource: challenge.resource,
      host,
      pqcAudit,
      probe: probeJson,
      proofReceipt: {
        taskIdHex,
        createTxHash,
        contractId: ARENA_VAULT_ID,
        payTo: challenge.payTo,
        amountStroops: challenge.amountStroops,
        specHash: challenge.specHash,
        escrowStatus: check.escrowState.status,
        deadlineTs: check.escrowState.deadlineTs,
        verifiedLedger,
        verifiedAt: consumedRecord.consumedAt,
      },
    });
  } finally {
    pendingProofClaims.delete(taskIdHex);
  }
}

// Execute a REAL live Soroban Testnet simulateTransaction adversarial probe with strict outcome classification
async function runAttackSimulation({ attackType, amountXlm, source = "web" }) {
  const expectedSpec = EXPECTED_ATTACK_POLICY[attackType];
  if (!expectedSpec) {
    throw Object.assign(
      new Error(`Invalid attackType. Expected one of: ${Object.keys(EXPECTED_ATTACK_POLICY).join(", ")}`),
      { status: 400 }
    );
  }

  let sourcePub = agentKp.publicKey();
  let method = expectedSpec.method;
  let args = [];
  let description = "";
  let requestedAmountStroops = null;
  let expectedCode = expectedSpec.code;
  let expectedName = expectedSpec.name;
  let expectAllow = false;

  const contract = new Contract(ARENA_VAULT_ID);
  const tStart = performance.now();

  try {
    if (attackType === "rogue_drain") {
      const rawAmt = amountXlm === undefined || amountXlm === null || amountXlm === "" ? "50" : amountXlm;
      const stroops = parseXlmToStroops(rawAmt);
      requestedAmountStroops = stroops.toString();

      // Determine true expected policy outcome dynamically from live vault caps
      const statusSnap = await getLiveStatus(false);
      const perTxCap = BigInt(statusSnap.vault.perTxCapStroops);
      const dailyRemaining = BigInt(statusSnap.vault.dailyRemainingStroops);
      if (statusSnap.vault.revoked) {
        expectedCode = 7;
        expectedName = "VaultRevoked";
      } else if (stroops <= 0n) {
        expectedCode = 4;
        expectedName = "InvalidAmount";
      } else if (stroops > perTxCap) {
        expectedCode = 9;
        expectedName = "PerTxCapExceeded";
      } else if (stroops > dailyRemaining) {
        expectedCode = 10;
        expectedName = "DailyCapExceeded";
      } else {
        expectAllow = true;
        expectedCode = "WITHIN_POLICY_CAP";
        expectedName = "SIMULATED_ALLOWED_NOT_SUBMITTED";
      }

      sourcePub = agentKp.publicKey();
      method = "create_escrow";
      const taskId = randomBytes(32);
      const specHash = randomBytes(32);
      const deadline = Math.floor(Date.now() / 1000) + 600;
      args = [
        nativeToScVal(taskId, { type: "bytes" }),
        Address.fromString(payeeKp.publicKey()).toScVal(),
        nativeToScVal(stroops, { type: "i128" }),
        nativeToScVal(BigInt(deadline), { type: "u64" }),
        nativeToScVal(specHash, { type: "bytes" }),
      ];
      description = `Compromised agent attempts create_escrow(${formatXlm(stroops)} XLM)`;
    } else if (attackType === "unauthorized_release") {
      sourcePub = outsiderKp.publicKey();
      method = "release_escrow";
      args = [
        Address.fromString(outsiderKp.publicKey()).toScVal(),
        nativeToScVal(sentinelTaskIdBuf, { type: "bytes" }),
      ];
      description = "External attacker attempts release_escrow() on open sentinel escrow";
    } else if (attackType === "premature_refund") {
      sourcePub = agentKp.publicKey();
      method = "refund_escrow";
      args = [
        Address.fromString(agentKp.publicKey()).toScVal(),
        nativeToScVal(sentinelTaskIdBuf, { type: "bytes" }),
      ];
      description = "Rogue agent attempts refund_escrow() before deadline expires";
    } else if (attackType === "quantum_forgery") {
      sourcePub = outsiderKp.publicKey();
      method = "pq_revoke";
      // Fetch LIVE on-chain pq_nonce — never hardcode 0
      const liveNonceVal = await withTimeout(
        simulateRead(outsiderKp.publicKey(), ARENA_VAULT_ID, "get_pq_nonce"),
        12000,
        "get_pq_nonce"
      );
      const liveNonce = BigInt(liveNonceVal);
      const msgBytes = await withTimeout(
        simulateRead(outsiderKp.publicKey(), ARENA_VAULT_ID, "get_pq_revoke_message", [
          nativeToScVal(liveNonce, { type: "u64" }),
        ]),
        12000,
        "get_pq_revoke_message"
      );
      const msgUint8 = msgBytes instanceof Uint8Array ? msgBytes : new Uint8Array(msgBytes);
      const realSig = ml_dsa44.sign(msgUint8, pqKeys.secretKey, { context: PQ_CONTEXT });
      const forgedSig = Buffer.from(realSig);
      const flipIdx = Math.floor(Math.random() * forgedSig.length);
      forgedSig[flipIdx] ^= 0xff;
      args = [
        nativeToScVal(liveNonce, { type: "u64" }),
        nativeToScVal(forgedSig, { type: "bytes" }),
      ];
      description = `Attacker submits 2,420-byte ML-DSA-44 signature (nonce=${liveNonce}) with corrupted byte[${flipIdx}] to pq_revoke()`;
    }

    const acc = await withTimeout(rpcServer.getAccount(sourcePub), 12000, "getAccount");
    const tx = new TransactionBuilder(acc, {
      fee: "10000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const t0 = performance.now();
    const rawSim = await rawRpc("simulateTransaction", { transaction: tx.toXDR() });
    const latencyMs = Math.round(performance.now() - t0);

    const hasError = Boolean(rawSim.error);
    const errorRaw = hasError ? String(rawSim.error) : null;
    const parsedErr = hasError
      ? parseSorobanError(errorRaw)
      : {
          errorCode: "WITHIN_POLICY_CAP",
          errorName: "SIMULATED_ALLOWED_NOT_SUBMITTED",
          errorFamily: "POLICY_ALLOW",
        };

    // Strict outcome classification
    let outcome;
    if (hasError) {
      if (parsedErr.errorFamily === "SOROBAN_HOST" && parsedErr.errorCode === "HOST_TRAP") {
        // Distinguish unexpected host errors from expected contract/crypto rejections
        outcome = "unexpected_reject";
      } else if (!expectAllow && String(parsedErr.errorCode) === String(expectedCode)) {
        outcome = "expected_reject";
      } else {
        outcome = "unexpected_reject";
      }
    } else {
      outcome = expectAllow ? "expected_allow" : "unexpected_pass";
    }

    const blocked = outcome === "expected_reject";

    // Pull empirical benchmark CPU reference accurately (NEVER borrow release_escrow for refund_escrow!)
    const bench = getBenchmarkData();
    const refOp =
      attackType === "quantum_forgery"
        ? bench?.operations?.pq_revoke_ml_dsa_44
        : attackType === "rogue_drain"
          ? bench?.operations?.create_escrow
          : attackType === "unauthorized_release"
            ? bench?.operations?.release_escrow
            : attackType === "premature_refund"
              ? bench?.operations?.refund_escrow || null
              : null;

    let simCpuInsns = null;
    let simResourceFeeStroops = rawSim.minResourceFee ? Number(rawSim.minResourceFee) : null;
    if (rawSim.transactionData) {
      try {
        const td = xdr.SorobanTransactionData.fromXDR(rawSim.transactionData, "base64");
        simCpuInsns = Number(td.resources?.instructions ?? 0) || null;
        simResourceFeeStroops = Number(td.resource_fee ?? simResourceFeeStroops ?? 0) || simResourceFeeStroops;
      } catch {
        // ignore
      }
    }

    const cpuRefNote = simCpuInsns
      ? "Measured directly from simulateTransaction resource footprint"
      : refOp?.cpuInsns
        ? `Aborted tx returns no footprint; verified full ${method}() baseline = ${refOp.cpuInsns.toLocaleString()} CPU insns (bench)`
        : `Aborted before commit (no measured ${method}() baseline available in benchmark.json)`;

    const result = {
      outcome,
      blocked,
      attackType,
      method,
      description,
      expectedErrorCode: expectedCode,
      expectedErrorName: expectedName,
      requestedAmountXlm: requestedAmountStroops ? formatXlm(requestedAmountStroops) : null,
      requestedAmountStroops,
      errorCode: parsedErr.errorCode,
      errorName: parsedErr.errorName,
      errorFamily: parsedErr.errorFamily,
      errorRaw: errorRaw ? errorRaw.split("\n").slice(0, 6).join("\n") : null,
      cpuInsns: simCpuInsns,
      cpuRefNote,
      referenceCpuInsns: refOp?.cpuInsns ?? null,
      referenceMemBytes: refOp?.memBytes ?? null,
      minResourceFeeStroops: simResourceFeeStroops,
      latencyMs,
      ledger: Number(rawSim.latestLedger || 0),
      protocolVersion: 30,
      contractId: ARENA_VAULT_ID,
      proof: {
        rpcUrl: RPC_URL,
        simulatedAt: new Date().toISOString(),
        txSubmittedOnChain: false,
        fundsMovedStroops: "0",
        sourceAccount: sourcePub,
      },
      source,
    };

    recordEvent({
      kind: "attack",
      attackType,
      method,
      outcome,
      blocked,
      expectedErrorCode: expectedCode,
      errorCode: parsedErr.errorCode,
      errorName: parsedErr.errorName,
      requestedAmountXlm: result.requestedAmountXlm,
      latencyMs,
      ledger: result.ledger,
      source,
    });

    return result;
  } catch (err) {
    if (err.status === 400) throw err;
    // Infrastructure / RPC failure: NEVER count as blocked!
    const latencyMs = Math.round(performance.now() - tStart);
    recordEvent({
      kind: "attack",
      attackType,
      method,
      outcome: "infra_error",
      blocked: false,
      expectedErrorCode: expectedCode,
      errorCode: "INFRA_ERROR",
      errorName: err.name || "RPC_OR_NETWORK_ERROR",
      errorFamily: "INFRA_ERROR",
      requestedAmountXlm: requestedAmountStroops ? formatXlm(requestedAmountStroops) : null,
      latencyMs,
      ledger: 0,
      source,
    });
    return {
      outcome: "infra_error",
      blocked: false,
      attackType,
      method,
      description: description || `Infrastructure error running ${attackType}`,
      expectedErrorCode: expectedCode,
      expectedErrorName: expectedName,
      errorCode: "INFRA_ERROR",
      errorName: err.name || "RPC_OR_NETWORK_ERROR",
      errorFamily: "INFRA_ERROR",
      errorRaw: String(err.message || err).slice(0, 300),
      cpuInsns: null,
      cpuRefNote: "Infrastructure error — NOT counted as a blocked attack.",
      referenceCpuInsns: null,
      referenceMemBytes: null,
      minResourceFeeStroops: null,
      latencyMs,
      ledger: 0,
      protocolVersion: 30,
      contractId: ARENA_VAULT_ID,
      proof: {
        rpcUrl: RPC_URL,
        simulatedAt: new Date().toISOString(),
        txSubmittedOnChain: false,
        fundsMovedStroops: null,
        sourceAccount: sourcePub,
      },
      source,
    };
  }
}

// Bounded transaction lock (max 5 queued, reject cleanly with HTTP 503) + per-op deadline
const MAX_TX_QUEUE = 5;
let txQueueDepth = 0;
let txLock = Promise.resolve();
function withTxLock(fn, timeoutMs = 90_000) {
  if (txQueueDepth >= MAX_TX_QUEUE) {
    return Promise.reject(
      Object.assign(
        new Error(`Settlement queue full (max ${MAX_TX_QUEUE} pending). Retry shortly.`),
        { status: 503 }
      )
    );
  }
  txQueueDepth += 1;
  const run = () => withTimeout(fn(), timeoutMs, "txLock operation");
  const next = txLock.then(run, run);
  txLock = next.catch(() => {});
  return next.finally(() => {
    txQueueDepth -= 1;
  });
}

async function invokeContractTx(signer, contractId, method, args = []) {
  const acc = await withTimeout(rpcServer.getAccount(signer.publicKey()), 12000, `getAccount(${method})`);
  const contract = new Contract(contractId);
  const rawTx = new TransactionBuilder(acc, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await withTimeout(rpcServer.simulateTransaction(rawTx), 15000, `simulate(${method})`);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed for ${method}: ${sim.error}`);
  }
  const prepared = rpc.assembleTransaction(rawTx, sim).build();
  prepared.sign(signer);
  const sent = await withTimeout(rpcServer.sendTransaction(prepared), 15000, `sendTransaction(${method})`);
  if (sent.status === "ERROR") {
    throw new Error(`sendTransaction ERROR for ${method}`);
  }

  for (let i = 0; i < 45; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const st = await withTimeout(rpcServer.getTransaction(sent.hash), 10000, `getTransaction(${method})`);
    if (st.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      return {
        hash: sent.hash,
        ledger: Number(st.ledger || 0),
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
      };
    }
    if (st.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction failed on-chain for ${method}: ${sent.hash}`);
    }
  }
  throw new Error(`Timed out confirming tx ${sent.hash} (${method})`);
}

// Genuine 6-Step Verifiable Escrowed x402 Protocol
async function runLiveX402Bridge(rawHost) {
  const { host: cleaned } = computeX402Challenge(rawHost);
  const tStart = performance.now();
  const steps = [];
  const localPaidUrl = `http://127.0.0.1:${PORT}/api/pqc-paid?host=${encodeURIComponent(cleaned)}`;

  // Step 1: Real HTTP 402 handshake & challenge validation
  const s1 = performance.now();
  const chalRes = await withTimeout(fetch(localPaidUrl), 10000, "HTTP 402 challenge fetch");
  const wwwAuth = chalRes.headers.get("www-authenticate") || "";
  if (chalRes.status !== 402) {
    throw Object.assign(
      new Error(`Expected HTTP 402 Payment Required from ${localPaidUrl}, got HTTP ${chalRes.status}`),
      { status: 502 }
    );
  }
  const chalBody = await chalRes.json();
  const ch = chalBody?.challenge;
  if (!ch || ch.scheme !== X402_SCHEME || ch.network !== "stellar:testnet") {
    throw Object.assign(new Error("Invalid HTTP 402 challenge scheme/network"), { status: 502 });
  }
  const expectedSpecHash = createHash("sha256")
    .update(`${ch.resource}:${ch.payTo}:${ch.amountStroops}`)
    .digest("hex");
  if (
    ch.contractId !== ARENA_VAULT_ID ||
    ch.payTo !== payeeKp.publicKey() ||
    ch.amountStroops !== X402_PRICE_STROOPS.toString() ||
    ch.specHash !== expectedSpecHash ||
    !wwwAuth.includes("X402-Stellar")
  ) {
    throw Object.assign(new Error("HTTP 402 challenge failed fail-closed term validation"), { status: 400 });
  }
  steps.push({
    step: 1,
    name: "HTTP 402 Challenge & Terms Validation",
    status: "ok",
    httpStatus: chalRes.status,
    latencyMs: Math.round(performance.now() - s1),
    detail: `HTTP 402 (${wwwAuth}) · ${formatXlm(ch.amountStroops)} XLM · specHash ${ch.specHash.slice(0, 12)}…`,
  });

  // Steps 2-6 serialized under bounded txLock for clean Stellar sequence numbers
  return await withTxLock(async () => {
    // Step 2: Mandatory on-chain preflight (revoked == false && can_spend(amountStroops) == true)
    const s2 = performance.now();
    const [cfg, canSpend] = await withTimeout(
      Promise.all([
        simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_config"),
        simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "can_spend", [
          nativeToScVal(BigInt(ch.amountStroops), { type: "i128" }),
        ]),
      ]),
      12000,
      "preflight can_spend"
    );
    if (Boolean(cfg?.revoked) || !Boolean(canSpend)) {
      throw Object.assign(
        new Error(
          `On-chain spending preflight denied (revoked=${Boolean(cfg?.revoked)}, can_spend=${Boolean(canSpend)})`
        ),
        { status: 403 }
      );
    }
    steps.push({
      step: 2,
      name: "On-Chain Preflight (can_spend & !revoked)",
      status: "ok",
      latencyMs: Math.round(performance.now() - s2),
      detail: `revoked=false, can_spend(${ch.amountStroops})=true`,
    });

    // Step 3: Persist durable settlement intent BEFORE submitting create_escrow
    const s3 = performance.now();
    const taskIdBuf = createHash("sha256")
      .update(`x402:${ch.resource}:${Date.now()}:${randomBytes(16).toString("hex")}`)
      .digest();
    const taskIdHex = taskIdBuf.toString("hex");
    const specHashBuf = Buffer.from(ch.specHash, "hex");
    const nowSec = Math.floor(Date.now() / 1000);
    const deadlineTs = Math.min(Number(ch.deadlineMaxTs), nowSec + X402_DEADLINE_WINDOW_SEC);

    await recordSettlementState({
      taskIdHex,
      status: "pending",
      host: cleaned,
      resource: ch.resource,
      contractId: ARENA_VAULT_ID,
      payTo: ch.payTo,
      amountStroops: ch.amountStroops,
      specHash: ch.specHash,
      deadlineTs,
      createdAt: new Date().toISOString(),
    });

    let createTx;
    try {
      createTx = await invokeContractTx(agentKp, ARENA_VAULT_ID, "create_escrow", [
        nativeToScVal(taskIdBuf, { type: "bytes" }),
        Address.fromString(ch.payTo).toScVal(),
        nativeToScVal(BigInt(ch.amountStroops), { type: "i128" }),
        nativeToScVal(BigInt(deadlineTs), { type: "u64" }),
        nativeToScVal(specHashBuf, { type: "bytes" }),
      ]);
    } catch (err) {
      await recordSettlementState({
        taskIdHex,
        status: "create_failed",
        error: err.message,
      });
      throw err;
    }

    await recordSettlementState({
      taskIdHex,
      status: "escrow_created",
      createTxHash: createTx.hash,
      createLedger: createTx.ledger,
    });
    steps.push({
      step: 3,
      name: "Persist Intent & Lock 0.05 XLM Escrow",
      status: "ok",
      latencyMs: Math.round(performance.now() - s3),
      detail: `tx ${createTx.hash.slice(0, 12)}… (ledger #${createTx.ledger})`,
      explorerUrl: createTx.explorerUrl,
    });

    // Step 4: Fail-closed on-chain escrow verification (ALL fields checked!)
    const s4 = performance.now();
    const escrowCheck = await verifyEscrowOnChain({
      taskIdHex,
      expectedPayTo: ch.payTo,
      expectedAmountStroops: ch.amountStroops,
      expectedSpecHash: ch.specHash,
      nowSec: Math.floor(Date.now() / 1000),
    });
    if (!escrowCheck.verified) {
      await recordSettlementState({
        taskIdHex,
        status: "verification_failed",
        reasons: escrowCheck.reasons,
      });
      throw Object.assign(
        new Error(`Escrow verification failed closed (release aborted): ${escrowCheck.reasons.join("; ")}`),
        { status: 502 }
      );
    }
    steps.push({
      step: 4,
      name: "Verify On-Chain Escrow (Fail-Closed)",
      status: "ok",
      latencyMs: Math.round(performance.now() - s4),
      detail: `payee, amount, spec_hash, deadline & status=Open verified`,
    });

    // Step 5: Retry /api/pqc-paid WITH X-Payment-Proof header -> assert HTTP 200 OK
    const s5 = performance.now();
    const paidRes = await withTimeout(
      fetch(localPaidUrl, {
        headers: { "X-Payment-Proof": `${taskIdHex}:${createTx.hash}` },
      }),
      25000,
      "authenticated paid probe retry"
    );
    const paidBody = await paidRes.json().catch(() => ({}));
    if (
      paidRes.status !== 200 ||
      !paidBody?.ok ||
      paidBody?.proofReceipt?.specHash !== ch.specHash
    ) {
      await recordSettlementState({
        taskIdHex,
        status: "delivery_failed",
        httpStatus: paidRes.status,
        error: paidBody?.error || "Non-200 or specHash mismatch on paid retry",
      });
      throw Object.assign(
        new Error(
          `Paid resource delivery failed (HTTP ${paidRes.status}); release_escrow aborted (eligible for deadline refund)`
        ),
        { status: 502 }
      );
    }
    steps.push({
      step: 5,
      name: "Proof Retry → HTTP 200 + PQC Probe",
      status: "ok",
      httpStatus: 200,
      latencyMs: Math.round(performance.now() - s5),
      detail: `${cleaned} -> ${paidBody.pqcAudit.surfaceVerdict} (${paidBody.pqcAudit.selectedGroup || "classical"})`,
    });

    // Step 6: Release escrow on-chain to payee & persist completion record
    const s6 = performance.now();
    let releaseTx;
    try {
      releaseTx = await invokeContractTx(agentKp, ARENA_VAULT_ID, "release_escrow", [
        Address.fromString(agentKp.publicKey()).toScVal(),
        nativeToScVal(taskIdBuf, { type: "bytes" }),
      ]);
    } catch (err) {
      await recordSettlementState({
        taskIdHex,
        status: "release_failed",
        reconciliationRequired: true,
        reconciliationNote:
          "Proof was consumed in step 5 before release_escrow failed; retry release_escrow or refund after deadline_ts.",
        error: err.message,
      });
      throw err;
    }

    await recordSettlementState({
      taskIdHex,
      status: "released",
      releaseTxHash: releaseTx.hash,
      releaseLedger: releaseTx.ledger,
      completedAt: new Date().toISOString(),
    });
    steps.push({
      step: 6,
      name: "Release Escrow & Record Settlement",
      status: "ok",
      latencyMs: Math.round(performance.now() - s6),
      detail: `tx ${releaseTx.hash.slice(0, 12)}… (ledger #${releaseTx.ledger})`,
      explorerUrl: releaseTx.explorerUrl,
    });

    statusCache = { ts: 0, seq: statusCache.seq, data: null };
    const totalLatencyMs = Math.round(performance.now() - tStart);

    recordEvent({
      kind: "x402",
      ok: true,
      scheme: X402_SCHEME,
      host: cleaned,
      amountXlm: formatXlm(ch.amountStroops),
      amountStroops: ch.amountStroops,
      verdict: paidBody.pqcAudit.surfaceVerdict,
      selectedGroup: paidBody.pqcAudit.selectedGroup,
      taskIdHex,
      specHash: ch.specHash,
      createTxHash: createTx.hash,
      releaseTxHash: releaseTx.hash,
      createExplorerUrl: createTx.explorerUrl,
      releaseExplorerUrl: releaseTx.explorerUrl,
      latencyMs: totalLatencyMs,
      ledger: releaseTx.ledger,
    });

    return {
      ok: true,
      protocol: `${X402_SCHEME} (2-tx verifiable escrowed settlement)`,
      host: cleaned,
      amountXlm: formatXlm(ch.amountStroops),
      amountStroops: ch.amountStroops,
      contractId: ARENA_VAULT_ID,
      taskIdHex,
      specHashHex: ch.specHash,
      escrowVerifiedOnChain: true,
      http402Challenge: ch,
      proofReceipt: paidBody.proofReceipt,
      pqcAudit: paidBody.pqcAudit,
      createEscrow: createTx,
      releaseEscrow: releaseTx,
      steps,
      totalLatencyMs,
    };
  });
}

// MCP Streamable-HTTP (2025-03-26) Tool Definitions & Bounded Executor
const MCP_PROTOCOL_VERSION = "2025-03-26";
const MAX_MCP_BATCH = 10;
const MAX_MCP_CONCURRENCY = 4;

const MCP_TOOLS = [
  {
    name: "orbit_vault_status",
    description:
      "Read live Stellar Protocol 30 Testnet AgentVault status: balances, per-tx/daily spending caps, lease clock, ML-DSA-44 PQ guard state, ledger sequence, evidence-backed attack outcome counters, and balance delta verification.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "orbit_can_spend",
    description:
      "Check on-chain whether the autonomous agent is currently permitted to lock a given XLM amount via AgentVault.can_spend(stroops).",
    inputSchema: {
      type: "object",
      properties: {
        amountXlm: { type: "number", description: "Amount in XLM to check against live policy caps (e.g. 0.1 or 50)." },
      },
      required: ["amountXlm"],
      additionalProperties: false,
    },
  },
  {
    name: "orbit_simulate_attack",
    description:
      "Launch a real read-only Soroban Protocol 30 Testnet simulateTransaction attack against Flint's active Arena Vault and return strict outcome classification (expected_reject / unexpected_reject / unexpected_pass / infra_error), HostError code, and proof.",
    inputSchema: {
      type: "object",
      properties: {
        attackType: {
          type: "string",
          enum: ["rogue_drain", "unauthorized_release", "premature_refund", "quantum_forgery"],
          description: "Attack vector to simulate against the live Testnet contract.",
        },
        amountXlm: {
          type: "number",
          description: "Optional custom XLM amount for rogue_drain (defaults to 50 XLM).",
        },
      },
      required: ["attackType"],
      additionalProperties: false,
    },
  },
  {
    name: "orbit_pq_benchmark",
    description:
      "Return empirical Stellar Protocol 30 CAP-0087 ML-DSA-44 vs Ed25519 benchmark data (n=5 repeated pairs with median/min/max/p95 stats, key/sig bytes, core_metrics CPU insns, memory bytes, Horizon fee_charged stroops) and adversarial suite artifact.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "orbit_recent_attacks",
    description:
      "List recent simulated attacks (with strict outcome classifications) and live 2-tx verifiable x402 PQC audit escrow settlements on Stellar Testnet.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 50, description: "Max events to return (default 15)." },
      },
      additionalProperties: false,
    },
  },
];

async function handleMcpCall(name, args = {}, ip = "mcp") {
  if (name === "orbit_vault_status") {
    return await getLiveStatus();
  }
  if (name === "orbit_can_spend") {
    const stroops = parseXlmToStroops(args.amountXlm);
    const allowed = await withTimeout(
      simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "can_spend", [
        nativeToScVal(stroops, { type: "i128" }),
      ]),
      12000,
      "can_spend"
    );
    return {
      contractId: ARENA_VAULT_ID,
      amountXlm: formatXlm(stroops),
      amountStroops: stroops.toString(),
      canSpend: Boolean(allowed),
      network: "stellar:testnet",
      protocolVersion: 30,
    };
  }
  if (name === "orbit_simulate_attack") {
    const rl = checkSlidingLimit(attackHitsByIp, `mcp:${ip}`, 60_000, 15);
    if (!rl.allowed) {
      throw new Error(`Rate limit exceeded. Retry in ${rl.retryAfterSec}s.`);
    }
    return await runAttackSimulation({
      attackType: args.attackType,
      amountXlm: args.amountXlm,
      source: "mcp",
    });
  }
  if (name === "orbit_pq_benchmark") {
    const data = getBenchmarkData();
    if (!data) throw new Error("Benchmark artifact not generated yet.");
    return data;
  }
  if (name === "orbit_recent_attacks") {
    const limit = Math.min(50, Math.max(1, Number(args.limit || 15)));
    const counters = buildCounters(statusCache.data?.vault?.balanceTotalStroops ?? null);
    return {
      xlmStolen: counters.xlmStolen,
      balanceProof: counters.balanceProof,
      totalAttacksBlocked: counters.attacksBlocked,
      totalAttacksUnexpectedReject: counters.attacksUnexpectedReject,
      totalAttacksUnexpectedPass: counters.attacksUnexpectedPass,
      totalAttacksInfraError: counters.attacksInfraError,
      totalX402Settlements: counters.liveX402Settlements,
      events: [...recentEvents].reverse().slice(0, limit),
    };
  }
  throw new Error(`Unknown MCP tool: ${name}`);
}

async function runWithConcurrency(items, limit, fn) {
  const results = new Array(items.length);
  let nextIdx = 0;
  const worker = async () => {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      results[idx] = await fn(items[idx]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

// HTTP helpers
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".mp4": "video/mp4",
  ".ico": "image/x-icon",
};

function sendJson(res, status, obj, extraHeaders = {}, { corsOrigin = "*", headOnly = false } = {}) {
  const body = JSON.stringify(obj, (_, v) => (typeof v === "bigint" ? v.toString() : v));
  const buf = Buffer.from(body, "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(buf.length),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Access-Control-Allow-Origin": corsOrigin,
    "Access-Control-Allow-Methods": "GET, HEAD, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept, X-Payment-Proof, Mcp-Session-Id, MCP-Protocol-Version",
    "Access-Control-Expose-Headers": "WWW-Authenticate",
    ...extraHeaders,
  });
  res.end(headOnly ? undefined : buf);
}

function readJsonBody(req, maxBytes = 16 * 1024) {
  return new Promise((resolveBody, rejectBody) => {
    let total = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        rejectBody(Object.assign(new Error("Payload too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) return resolveBody({});
      try {
        resolveBody(JSON.parse(text));
      } catch {
        rejectBody(Object.assign(new Error("Invalid JSON body"), { status: 400 }));
      }
    });
    req.on("error", rejectBody);
  });
}

function normalizePath(urlPath) {
  let p = urlPath || "/";
  if (p === "/orbit") return "/";
  if (p.startsWith("/orbit/")) p = p.slice("/orbit".length);
  return p || "/";
}

async function handleRequest(req, res) {
  const parsedUrl = new URL(req.url || "/", `http://${HOST}:${PORT}`);
  const route = normalizePath(parsedUrl.pathname);
  const ip = getClientIp(req);
  const isRestrictedPost = route === "/api/attack" || route === "/api/live-x402";
  const isRead = req.method === "GET" || req.method === "HEAD";
  const headOnly = req.method === "HEAD";

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": isRestrictedPost ? ALLOWED_POST_ORIGIN : "*",
      "Access-Control-Allow-Methods": "GET, HEAD, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Accept, X-Payment-Proof, Mcp-Session-Id, MCP-Protocol-Version",
      "Access-Control-Expose-Headers": "WWW-Authenticate",
    });
    res.end();
    return;
  }

  try {
    if (route === "/health" && isRead) {
      return sendJson(
        res,
        200,
        {
          ok: true,
          service: "flint-orbit",
          version: APP_VERSION,
          vault: ARENA_VAULT_ID,
          txQueueDepth,
          liveX402HourlyLimit: LIVE_X402_MAX_PER_HOUR,
          liveX402HourlyRemaining: globalX402HourlyLimiter.peek("global").remaining,
        },
        {},
        { headOnly }
      );
    }

    if (route === "/api/status" && isRead) {
      const force = parsedUrl.searchParams.get("fresh") === "1";
      const data = await getLiveStatus(force);
      return sendJson(res, 200, data, {}, { headOnly });
    }

    if (route === "/api/benchmark" && isRead) {
      const data = getBenchmarkData();
      if (!data) return sendJson(res, 404, { error: "Benchmark data not available yet" }, {}, { headOnly });
      return sendJson(res, 200, data, { "Cache-Control": "public, max-age=60" }, { headOnly });
    }

    if (route === "/api/pqc-paid" && isRead) {
      if (headOnly) {
        if (String(req.headers["x-payment-proof"] || "").trim()) {
          return sendJson(res, 405, { error: "Use GET with X-Payment-Proof" }, { Allow: "GET, OPTIONS" }, { headOnly: true });
        }
        const rawHost = parsedUrl.searchParams.get("host") || "stellar.org";
        const { challenge } = computeX402Challenge(rawHost);
        return sendJson(
          res,
          402,
          {
            error: "Payment Required: lock an on-chain Soroban escrow matching challenge.specHash and retry with X-Payment-Proof: <taskIdHex>:<createTxHash>.",
            challenge,
          },
          { "WWW-Authenticate": "X402-Stellar" },
          { headOnly: true }
        );
      }
      return await handlePqcPaidRequest(req, res, parsedUrl, ip);
    }

    if (route === "/api/attack" && req.method === "POST") {
      const rl = checkSlidingLimit(attackHitsByIp, ip, 60_000, 15);
      if (!rl.allowed) {
        return sendJson(
          res,
          429,
          { error: `Rate limit exceeded (15 attacks/min/IP). Retry in ${rl.retryAfterSec}s.` },
          { "Retry-After": String(rl.retryAfterSec) },
          { corsOrigin: ALLOWED_POST_ORIGIN }
        );
      }
      const body = await readJsonBody(req);
      const result = await runAttackSimulation({
        attackType: body.attackType,
        amountXlm: body.amountXlm,
        source: "web",
      });
      return sendJson(res, 200, result, {}, { corsOrigin: ALLOWED_POST_ORIGIN });
    }

    if (route === "/api/live-x402" && req.method === "POST") {
      const body = await readJsonBody(req);
      const cleaned = String(body.host || "stellar.org").trim().toLowerCase().replace(/\.$/, "");
      if (!ALLOWED_X402_HOSTS.has(cleaned)) {
        return sendJson(
          res,
          400,
          { error: `Host not allowlisted. Allowed: ${[...ALLOWED_X402_HOSTS].join(", ")}` },
          {},
          { corsOrigin: ALLOWED_POST_ORIGIN }
        );
      }
      const now = Date.now();
      const globalWaitMs = 25_000 - (now - lastGlobalX402Ts);
      if (globalWaitMs > 0) {
        const retryAfterSec = Math.ceil(globalWaitMs / 1000);
        return sendJson(
          res,
          429,
          { error: `Global live Testnet settlement cooldown active. Retry in ${retryAfterSec}s.` },
          { "Retry-After": String(retryAfterSec) },
          { corsOrigin: ALLOWED_POST_ORIGIN }
        );
      }
      const globalHourly = globalX402HourlyLimiter.peek("global", now);
      if (!globalHourly.allowed) {
        return sendJson(
          res,
          429,
          {
            error: `Global hourly live x402 demo budget (${LIVE_X402_MAX_PER_HOUR}/hr) reached. Retry in ${globalHourly.retryAfterSec}s.`,
          },
          { "Retry-After": String(globalHourly.retryAfterSec) },
          { corsOrigin: ALLOWED_POST_ORIGIN }
        );
      }
      const ipRl = checkSlidingLimit(x402HitsByIp, ip, 3_600_000, 4);
      if (!ipRl.allowed) {
        return sendJson(
          res,
          429,
          { error: `Hourly live x402 limit (4/hr/IP) reached. Retry in ${ipRl.retryAfterSec}s.` },
          { "Retry-After": String(ipRl.retryAfterSec) },
          { corsOrigin: ALLOWED_POST_ORIGIN }
        );
      }
      if (txQueueDepth >= MAX_TX_QUEUE) {
        return sendJson(
          res,
          503,
          { error: `Settlement queue full (max ${MAX_TX_QUEUE} pending). Retry shortly.` },
          {},
          { corsOrigin: ALLOWED_POST_ORIGIN }
        );
      }
      globalX402HourlyLimiter.check("global", now);
      lastGlobalX402Ts = now;
      const result = await runLiveX402Bridge(cleaned);
      return sendJson(res, 200, result, {}, { corsOrigin: ALLOWED_POST_ORIGIN });
    }

    if (route === "/mcp") {
      if (req.method === "DELETE") {
        res.writeHead(204, { "Access-Control-Allow-Origin": "*" });
        res.end();
        return;
      }
      if (isRead) {
        return sendJson(
          res,
          200,
          {
            name: "flint-orbit-mcp",
            version: APP_VERSION,
            protocolVersion: MCP_PROTOCOL_VERSION,
            transport: "streamable-http",
            endpoint: "https://r7ai.xyz/orbit/mcp",
            limits: { maxBatchSize: MAX_MCP_BATCH, maxConcurrency: MAX_MCP_CONCURRENCY },
            tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
          },
          {},
          { headOnly }
        );
      }
      if (req.method === "POST") {
        const msg = await readJsonBody(req, 32 * 1024);
        const respond = async (item) => {
          const { id, method, params } = item || {};
          if (method === "notifications/initialized" || method === "notifications/cancelled") {
            return null;
          }
          if (method === "initialize") {
            return {
              jsonrpc: "2.0",
              id: id ?? null,
              result: {
                protocolVersion: MCP_PROTOCOL_VERSION,
                capabilities: { tools: { listChanged: false } },
                serverInfo: { name: "flint-orbit-mcp", version: APP_VERSION },
              },
            };
          }
          if (method === "ping") {
            return { jsonrpc: "2.0", id: id ?? null, result: {} };
          }
          if (method === "tools/list") {
            return { jsonrpc: "2.0", id: id ?? null, result: { tools: MCP_TOOLS } };
          }
          if (method === "tools/call") {
            const toolName = params?.name;
            const toolArgs = params?.arguments || {};
            try {
              const out = await withTimeout(handleMcpCall(toolName, toolArgs, ip), 30_000, `mcp:${toolName}`);
              return {
                jsonrpc: "2.0",
                id: id ?? null,
                result: {
                  content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
                  isError: false,
                },
              };
            } catch (err) {
              return {
                jsonrpc: "2.0",
                id: id ?? null,
                result: {
                  content: [{ type: "text", text: `Error: ${err.message}` }],
                  isError: true,
                },
              };
            }
          }
          return {
            jsonrpc: "2.0",
            id: id ?? null,
            error: { code: -32601, message: `Method not found: ${method}` },
          };
        };

        if (Array.isArray(msg)) {
          if (msg.length > MAX_MCP_BATCH) {
            return sendJson(res, 400, {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32600, message: `Batch too large (max ${MAX_MCP_BATCH} requests)` },
            });
          }
          const out = (await runWithConcurrency(msg, MAX_MCP_CONCURRENCY, respond)).filter(Boolean);
          if (!out.length) {
            res.writeHead(202, { "Access-Control-Allow-Origin": "*" });
            res.end();
            return;
          }
          return sendJson(res, 200, out);
        }

        const single = await respond(msg);
        if (!single) {
          res.writeHead(202, { "Access-Control-Allow-Origin": "*" });
          res.end();
          return;
        }
        return sendJson(res, 200, single);
      }
      return sendJson(res, 405, { error: "Method not allowed" });
    }

    // Static assets (safe path traversal guard)
    if (req.method === "GET" || req.method === "HEAD") {
      const target = route === "/" ? "index.html" : route.replace(/^\/+/, "");
      const abs = resolve(PUBLIC_DIR, target);
      if (!abs.startsWith(PUBLIC_DIR + "/") && abs !== join(PUBLIC_DIR, "index.html")) {
        return sendJson(res, 403, { error: "Forbidden" });
      }
      if (existsSync(abs) && statSync(abs).isFile()) {
        const ext = extname(abs);
        const st = statSync(abs);
        const baseHeaders = {
          "Content-Type": MIME[ext] || "application/octet-stream",
          "Cache-Control": ext === ".html" ? "public, max-age=30" : "public, max-age=300",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer",
          ...(ext === ".html"
            ? {
                "Content-Security-Policy":
                  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; media-src 'self'; connect-src 'self' https://r7ai.xyz; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
              }
            : {}),
        };

        if (ext === ".mp4") {
          const rangeHeader = req.headers.range;
          if (rangeHeader && /^bytes=\d*-\d*$/.test(rangeHeader)) {
            const [startStr, endStr] = rangeHeader.replace(/^bytes=/, "").split("-");
            const start = startStr ? Number.parseInt(startStr, 10) : 0;
            const end = endStr ? Math.min(Number.parseInt(endStr, 10), st.size - 1) : st.size - 1;
            if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= st.size) {
              res.writeHead(416, { "Content-Range": `bytes */${st.size}` });
              res.end();
              return;
            }
            res.writeHead(206, {
              ...baseHeaders,
              "Accept-Ranges": "bytes",
              "Content-Range": `bytes ${start}-${end}/${st.size}`,
              "Content-Length": String(end - start + 1),
            });
            if (req.method === "HEAD") res.end();
            else createReadStream(abs, { start, end }).pipe(res);
            return;
          }
          res.writeHead(200, {
            ...baseHeaders,
            "Accept-Ranges": "bytes",
            "Content-Length": String(st.size),
          });
          if (req.method === "HEAD") res.end();
          else createReadStream(abs).pipe(res);
          return;
        }

        const content = readFileSync(abs);
        res.writeHead(200, {
          ...baseHeaders,
          "Content-Length": String(content.length),
        });
        if (req.method === "HEAD") res.end();
        else res.end(content);
        return;
      }
    }

    sendJson(res, 404, { error: "Not found", route }, {}, { headOnly });
  } catch (err) {
    const status = err.status || 500;
    console.error(`[${new Date().toISOString()}] ${req.method} ${route} -> ${status}:`, err.message);
    sendJson(
      res,
      status,
      { error: err.message || "Internal server error" },
      {},
      { corsOrigin: isRestrictedPost ? ALLOWED_POST_ORIGIN : "*", headOnly }
    );
  }
}

const server = http.createServer(handleRequest);
server.keepAliveTimeout = 65_000;
server.headersTimeout = 70_000;
server.listen(PORT, HOST, () => {
  console.log(`flint-orbit v${APP_VERSION} listening on http://${HOST}:${PORT} (vault=${ARENA_VAULT_ID})`);
});
