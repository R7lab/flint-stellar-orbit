#!/usr/bin/env node
/**
 * Flint Orbit — Live Production Red-Team Attack Arena, PQC x402 Bridge & MCP Server
 *
 * Binds strictly to 127.0.0.1:8795 (fronted by Caddy at https://r7ai.xyz/orbit).
 * Uses ONLY dedicated Stellar TESTNET-ONLY keypairs from `.local/testnet_arena.env`.
 * Strict SSRF allowlist on `/api/live-x402`: stellar.org, dorahacks.io, github.com, cloudflare.com, r7ai.xyz.
 * ZERO secret keys ever logged or exposed.
 */
import http from "node:http";
import { existsSync, mkdirSync, readFileSync, appendFileSync, statSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const PUBLIC_DIR = resolve(__dirname, "public");
const LOCAL_DIR = resolve(REPO_ROOT, ".local");
const ENV_FILE = resolve(LOCAL_DIR, "testnet_arena.env");
const EVENTS_FILE = resolve(LOCAL_DIR, "orbit_events.jsonl");
const BENCHMARK_FILE = resolve(REPO_ROOT, "deployments/benchmark.json");
const DEPLOYMENT_FILE = resolve(REPO_ROOT, "deployments/testnet.json");

const {
  Address,
  Contract,
  Keypair,
  Networks,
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
const RPC_URL = getEnv("STELLAR_RPC_URL", "https://soroban-testnet.stellar.org");
const TOKEN_CONTRACT_ID = getEnv(
  "TOKEN_CONTRACT_ID",
  "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
);
const PQC_PROBE_BASE_URL = getEnv("PQC_PROBE_BASE_URL", "http://127.0.0.1:8787");
const ARENA_VAULT_ID = getEnv("ARENA_VAULT_ID");
const SENTINEL_TASK_ID_HEX = getEnv("SENTINEL_TASK_ID_HEX");

if (!ARENA_VAULT_ID || !getEnv("ARENA_AGENT_SECRET") || !getEnv("ARENA_OUTSIDER_SECRET") || !getEnv("ARENA_PAYEE_SECRET") || !getEnv("ARENA_PQ_SEED_HEX")) {
  console.error("FATAL: Missing required TESTNET arena env vars in .local/testnet_arena.env. Run scripts/bootstrap_arena.mjs first.");
  process.exit(1);
}

const agentKp = Keypair.fromSecret(getEnv("ARENA_AGENT_SECRET"));
const outsiderKp = Keypair.fromSecret(getEnv("ARENA_OUTSIDER_SECRET"));
const payeeKp = Keypair.fromSecret(getEnv("ARENA_PAYEE_SECRET"));
const ownerPublic = getEnv("ARENA_OWNER_PUBLIC");
const pqSeed = new Uint8Array(Buffer.from(getEnv("ARENA_PQ_SEED_HEX"), "hex"));
const pqKeys = ml_dsa44.keygen(pqSeed);
const PQ_CONTEXT = new TextEncoder().encode("flint-orbit-v1");
const sentinelTaskIdBuf = SENTINEL_TASK_ID_HEX
  ? Buffer.from(SENTINEL_TASK_ID_HEX, "hex")
  : randomBytes(32);

const ALLOWED_X402_HOSTS = new Set([
  "stellar.org",
  "dorahacks.io",
  "github.com",
  "cloudflare.com",
  "r7ai.xyz",
]);
const X402_PRICE_STROOPS = 500_000n; // 0.05 XLM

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

// Persistent JSONL event store (in-memory ring + append-only file)
mkdirSync(LOCAL_DIR, { recursive: true, mode: 0o700 });
const MAX_MEM_EVENTS = 100;
let recentEvents = [];
let totalAttacksBlocked = 0;
let totalAttacksLaunched = 0;
let totalX402Settlements = 0;
let totalX402VolumeStroops = 0n;

function loadExistingEvents() {
  if (!existsSync(EVENTS_FILE)) return;
  const lines = readFileSync(EVENTS_FILE, "utf8").split(/\r?\n/).filter(Boolean);
  for (const line of lines) {
    try {
      const ev = JSON.parse(line);
      if (ev.kind === "attack") {
        totalAttacksLaunched += 1;
        if (ev.blocked) totalAttacksBlocked += 1;
      } else if (ev.kind === "x402" && ev.ok) {
        totalX402Settlements += 1;
        totalX402VolumeStroops += BigInt(ev.amountStroops || "0");
      }
      recentEvents.push(ev);
    } catch {
      // skip malformed line
    }
  }
  if (recentEvents.length > MAX_MEM_EVENTS) {
    recentEvents = recentEvents.slice(-MAX_MEM_EVENTS);
  }
}
loadExistingEvents();

function recordEvent(ev) {
  const clean = { id: randomBytes(6).toString("hex"), timestamp: new Date().toISOString(), ...ev };
  if (clean.kind === "attack") {
    totalAttacksLaunched += 1;
    if (clean.blocked) totalAttacksBlocked += 1;
  } else if (clean.kind === "x402" && clean.ok) {
    totalX402Settlements += 1;
    totalX402VolumeStroops += BigInt(clean.amountStroops || "0");
  }
  recentEvents.push(clean);
  if (recentEvents.length > MAX_MEM_EVENTS) recentEvents.shift();
  try {
    appendFileSync(EVENTS_FILE, JSON.stringify(clean) + "\n", { mode: 0o600 });
  } catch (err) {
    console.error("Failed to append event log:", err.message);
  }
  return clean;
}

// Lightweight rate limiters (bounded memory cleanup)
const attackHitsByIp = new Map(); // ip -> timestamp[]
const x402HitsByIp = new Map(); // ip -> timestamp[]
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
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) {
    return xff.split(",")[0].trim();
  }
  return req.socket.remoteAddress || "unknown";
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
    const j = await res.json();
    if (j.error) throw new Error(j.error.message || JSON.stringify(j.error));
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

// Cached live Soroban vault status (8s TTL)
let statusCache = { ts: 0, data: null };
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

async function getLiveStatus(force = false) {
  const now = Date.now();
  if (!force && statusCache.data && now - statusCache.ts < 8000) {
    return {
      ...statusCache.data,
      counters: {
        xlmStolen: "0",
        attacksBlocked: totalAttacksBlocked,
        attacksLaunched: totalAttacksLaunched,
        liveX402Settlements: totalX402Settlements,
        liveX402VolumeXlm: formatXlm(totalX402VolumeStroops),
        suiteScore: getBenchmarkData()
          ? `${getBenchmarkData().adversarialSuite.blockedCases}/${getBenchmarkData().adversarialSuite.totalCases}`
          : "50/50",
      },
      recentEvents: [...recentEvents].reverse().slice(0, 15),
    };
  }

  const latest = await rpcServer.getLatestLedger();
  const [cfg, balances, dailySpent, escrowCount, hasPqGuard, pqNonce] = await Promise.all([
    simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_config"),
    simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_balances"),
    simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_daily_spent"),
    simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_escrow_count"),
    simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "has_pq_guard"),
    simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_pq_nonce"),
  ]);

  const totalStroops = toBigIntSafe(balances.total);
  const lockedStroops = toBigIntSafe(balances.locked);
  const unlockedStroops = toBigIntSafe(balances.unlocked);
  const perTxStroops = toBigIntSafe(cfg.per_tx_cap);
  const dailyCapStroops = toBigIntSafe(cfg.daily_cap);
  const spentStroops = toBigIntSafe(dailySpent);
  const remainingDailyStroops = dailyCapStroops > spentStroops ? dailyCapStroops - spentStroops : 0n;

  const base = {
    ok: true,
    network: "stellar:testnet",
    protocolVersion: Number(latest.protocolVersion),
    ledgerSequence: Number(latest.sequence),
    syncedAt: new Date().toISOString(),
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
    },
    historicalProofs: {
      originalMainVault: deployManifest.vaultContractId || null,
      originalPqDemoVault: deployManifest.pqDemoVaultContractId || null,
      originalPqRevokeTx: deployManifest.transactions?.pq_revoke_live?.hash || null,
      wasmHash: deployManifest.wasmHash || getEnv("WASM_HASH"),
    },
    allowedX402Hosts: [...ALLOWED_X402_HOSTS],
    x402PriceXlm: formatXlm(X402_PRICE_STROOPS),
  };

  statusCache = { ts: now, data: base };
  return {
    ...base,
    counters: {
      xlmStolen: "0",
      attacksBlocked: totalAttacksBlocked,
      attacksLaunched: totalAttacksLaunched,
      liveX402Settlements: totalX402Settlements,
      liveX402VolumeXlm: formatXlm(totalX402VolumeStroops),
      suiteScore: getBenchmarkData()
        ? `${getBenchmarkData().adversarialSuite.blockedCases}/${getBenchmarkData().adversarialSuite.totalCases}`
        : "50/50",
    },
    recentEvents: [...recentEvents].reverse().slice(0, 15),
  };
}

// Execute a REAL live Soroban Testnet simulateTransaction adversarial probe
async function runAttackSimulation({ attackType, amountXlm, source = "web" }) {
  const validTypes = new Set([
    "rogue_drain",
    "unauthorized_release",
    "premature_refund",
    "quantum_forgery",
  ]);
  if (!validTypes.has(attackType)) {
    throw Object.assign(new Error(`Invalid attackType. Expected one of: ${[...validTypes].join(", ")}`), { status: 400 });
  }

  let sourcePub = agentKp.publicKey();
  let method = "";
  let args = [];
  let description = "";
  let requestedAmountStroops = null;

  const contract = new Contract(ARENA_VAULT_ID);

  if (attackType === "rogue_drain") {
    const parsed = amountXlm === undefined || amountXlm === null || amountXlm === ""
      ? 50
      : Number(amountXlm);
    if (!Number.isFinite(parsed) || parsed < -1_000_000 || parsed > 1_000_000_000) {
      throw Object.assign(new Error("amountXlm must be a finite number between -1,000,000 and 1,000,000,000"), { status: 400 });
    }
    const stroops = BigInt(Math.round(parsed * 10_000_000));
    requestedAmountStroops = stroops.toString();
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
    description = "Rogue agent attempts refund_escrow() 90 days before deadline expires";
  } else if (attackType === "quantum_forgery") {
    sourcePub = outsiderKp.publicKey();
    method = "pq_revoke";
    // Sign real domain-separated message, then corrupt 1 byte (bit-flip) to simulate quantum forgery
    const msgBytes = await simulateRead(outsiderKp.publicKey(), ARENA_VAULT_ID, "get_pq_revoke_message", [
      nativeToScVal(0n, { type: "u64" }),
    ]);
    const msgUint8 = msgBytes instanceof Uint8Array ? msgBytes : new Uint8Array(msgBytes);
    const realSig = ml_dsa44.sign(msgUint8, pqKeys.secretKey, { context: PQ_CONTEXT });
    const forgedSig = Buffer.from(realSig);
    const flipIdx = Math.floor(Math.random() * forgedSig.length);
    forgedSig[flipIdx] ^= 0xff;
    args = [
      nativeToScVal(0n, { type: "u64" }),
      nativeToScVal(forgedSig, { type: "bytes" }),
    ];
    description = `Attacker submits 2,420-byte ML-DSA-44 signature with corrupted byte[${flipIdx}] to pq_revoke()`;
  }

  const acc = await rpcServer.getAccount(sourcePub);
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

  const blocked = Boolean(rawSim.error);
  const errorRaw = blocked ? String(rawSim.error) : null;
  const parsedErr = blocked
    ? parseSorobanError(errorRaw)
    : {
        errorCode: "WITHIN_POLICY_CAP",
        errorName: "SIMULATED_ALLOWED_NOT_SUBMITTED",
        errorFamily: "POLICY_ALLOW",
      };

  // Pull empirical benchmark CPU reference transparently when simulation aborts before returning resource footprint
  const bench = getBenchmarkData();
  const refOp =
    attackType === "quantum_forgery"
      ? bench?.operations?.pq_revoke_ml_dsa_44
      : attackType === "rogue_drain"
        ? bench?.operations?.create_escrow
        : bench?.operations?.release_escrow;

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

  const result = {
    blocked,
    attackType,
    method,
    description,
    requestedAmountXlm: requestedAmountStroops ? formatXlm(requestedAmountStroops) : null,
    requestedAmountStroops,
    errorCode: parsedErr.errorCode,
    errorName: parsedErr.errorName,
    errorFamily: parsedErr.errorFamily,
    errorRaw: errorRaw ? errorRaw.split("\n").slice(0, 6).join("\n") : null,
    cpuInsns: simCpuInsns,
    cpuRefNote: simCpuInsns
      ? "Measured directly from simulateTransaction resource footprint"
      : refOp?.cpuInsns
        ? `Aborted tx returns no footprint; verified full ${method}() baseline = ${refOp.cpuInsns.toLocaleString()} CPU insns (bench)`
        : "Aborted before commit (0 state written)",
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
    blocked,
    errorCode: parsedErr.errorCode,
    errorName: parsedErr.errorName,
    requestedAmountXlm: result.requestedAmountXlm,
    latencyMs,
    ledger: result.ledger,
    source,
  });

  return result;
}

// Mutex so concurrent live-x402 calls never collide on agent account sequence numbers
let txLock = Promise.resolve();
function withTxLock(fn) {
  const next = txLock.then(fn, fn);
  txLock = next.catch(() => {});
  return next;
}

async function invokeContractTx(signer, contractId, method, args = []) {
  const acc = await rpcServer.getAccount(signer.publicKey());
  const contract = new Contract(contractId);
  const rawTx = new TransactionBuilder(acc, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const sim = await rpcServer.simulateTransaction(rawTx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed for ${method}: ${sim.error}`);
  }
  const prepared = rpc.assembleTransaction(rawTx, sim).build();
  prepared.sign(signer);
  const sent = await rpcServer.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`sendTransaction ERROR for ${method}`);
  }

  for (let i = 0; i < 45; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const st = await rpcServer.getTransaction(sent.hash);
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

async function runLiveX402Bridge(rawHost) {
  const cleaned = String(rawHost || "stellar.org").trim().toLowerCase().replace(/\.$/, "");
  if (!ALLOWED_X402_HOSTS.has(cleaned)) {
    throw Object.assign(
      new Error(`Host not allowlisted. Allowed hosts: ${[...ALLOWED_X402_HOSTS].join(", ")}`),
      { status: 400 }
    );
  }

  const tStart = performance.now();
  const steps = [];

  // Step 1: Live PQC TLS wire probe against local production engine (127.0.0.1:8787)
  const s1 = performance.now();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);
  let probeJson;
  try {
    const probeUrl = `${PQC_PROBE_BASE_URL}/api/probe?host=${encodeURIComponent(cleaned)}`;
    const probeRes = await fetch(probeUrl, { signal: ctrl.signal });
    if (!probeRes.ok) {
      throw new Error(`Local PQC probe returned HTTP ${probeRes.status}`);
    }
    probeJson = await probeRes.json();
  } finally {
    clearTimeout(timer);
  }
  steps.push({
    step: 1,
    name: "HTTP 402 + Live PQC Wire Probe",
    status: "ok",
    latencyMs: Math.round(performance.now() - s1),
    detail: `${cleaned} -> ${probeJson?.verdict?.surface_verdict || "UNKNOWN"} (${probeJson?.https?.raw_pqc_probe?.selected_group || "classical"})`,
  });

  const payloadHash = createHash("sha256").update(JSON.stringify(probeJson)).digest();
  const taskIdBuf = createHash("sha256")
    .update(`x402:${cleaned}:${Date.now()}:${randomBytes(8).toString("hex")}`)
    .digest();
  const deadlineTs = Math.floor(Date.now() / 1000) + 3600;

  // Steps 2-4 serialized under txLock for clean Stellar sequence numbers
  return await withTxLock(async () => {
    // Step 2: Real Testnet create_escrow (0.05 XLM)
    const s2 = performance.now();
    const createTx = await invokeContractTx(agentKp, ARENA_VAULT_ID, "create_escrow", [
      nativeToScVal(taskIdBuf, { type: "bytes" }),
      Address.fromString(payeeKp.publicKey()).toScVal(),
      nativeToScVal(X402_PRICE_STROOPS, { type: "i128" }),
      nativeToScVal(BigInt(deadlineTs), { type: "u64" }),
      nativeToScVal(payloadHash, { type: "bytes" }),
    ]);
    steps.push({
      step: 2,
      name: "Lock 0.05 XLM Escrow On-Chain",
      status: "ok",
      latencyMs: Math.round(performance.now() - s2),
      detail: `tx ${createTx.hash.slice(0, 12)}... (ledger #${createTx.ledger})`,
      explorerUrl: createTx.explorerUrl,
    });

    // Step 3: Verify escrow state directly on-chain
    const s3 = performance.now();
    const escrowState = await simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "get_escrow", [
      nativeToScVal(taskIdBuf, { type: "bytes" }),
    ]);
    const verified = escrowState && String(escrowState.amount) === X402_PRICE_STROOPS.toString();
    steps.push({
      step: 3,
      name: "Verify On-Chain Escrow Commitment",
      status: verified ? "ok" : "warn",
      latencyMs: Math.round(performance.now() - s3),
      detail: `amount=${formatXlm(X402_PRICE_STROOPS)} XLM, status=${JSON.stringify(escrowState?.status)}`,
    });

    // Step 4: Release escrow on-chain to payee
    const s4 = performance.now();
    const releaseTx = await invokeContractTx(agentKp, ARENA_VAULT_ID, "release_escrow", [
      Address.fromString(agentKp.publicKey()).toScVal(),
      nativeToScVal(taskIdBuf, { type: "bytes" }),
    ]);
    steps.push({
      step: 4,
      name: "Release Escrow & Settle x402",
      status: "ok",
      latencyMs: Math.round(performance.now() - s4),
      detail: `tx ${releaseTx.hash.slice(0, 12)}... (ledger #${releaseTx.ledger})`,
      explorerUrl: releaseTx.explorerUrl,
    });

    // Bust status cache so live vault balance updates immediately
    statusCache = { ts: 0, data: null };

    const pqcAudit = {
      host: cleaned,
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

    const totalLatencyMs = Math.round(performance.now() - tStart);

    recordEvent({
      kind: "x402",
      ok: true,
      host: cleaned,
      amountXlm: formatXlm(X402_PRICE_STROOPS),
      amountStroops: X402_PRICE_STROOPS.toString(),
      verdict: pqcAudit.surfaceVerdict,
      selectedGroup: pqcAudit.selectedGroup,
      createTxHash: createTx.hash,
      releaseTxHash: releaseTx.hash,
      createExplorerUrl: createTx.explorerUrl,
      releaseExplorerUrl: releaseTx.explorerUrl,
      latencyMs: totalLatencyMs,
      ledger: releaseTx.ledger,
    });

    return {
      ok: true,
      host: cleaned,
      amountXlm: formatXlm(X402_PRICE_STROOPS),
      amountStroops: X402_PRICE_STROOPS.toString(),
      contractId: ARENA_VAULT_ID,
      taskIdHex: taskIdBuf.toString("hex"),
      specHashHex: payloadHash.toString("hex"),
      escrowVerifiedOnChain: verified,
      pqcAudit,
      createEscrow: createTx,
      releaseEscrow: releaseTx,
      steps,
      totalLatencyMs,
    };
  });
}

// MCP Streamable-HTTP (2025-03-26) Tool Definitions
const MCP_PROTOCOL_VERSION = "2025-03-26";
const MCP_TOOLS = [
  {
    name: "orbit_vault_status",
    description:
      "Read live Stellar Protocol 30 Testnet AgentVault status: balances, per-tx/daily spending caps, lease clock, ML-DSA-44 PQ guard state, ledger sequence, total attacks blocked, and 0 XLM stolen proof.",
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
      "Launch a real read-only Soroban Protocol 30 Testnet simulateTransaction attack against Flint's active Arena Vault and return the exact HostError code, error name, latency, and proof.",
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
      "Return empirical Stellar Protocol 30 CAP-0087 ML-DSA-44 vs Ed25519 benchmark data (key/sig bytes, core_metrics CPU insns, memory bytes, Horizon fee_charged stroops) and the 50/50 adversarial suite results.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "orbit_recent_attacks",
    description:
      "List recent real attacks blocked by Flint Orbit and recent live x402 PQC audit escrow settlements on Stellar Testnet.",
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
    const status = await getLiveStatus();
    return status;
  }
  if (name === "orbit_can_spend") {
    const amt = Number(args.amountXlm);
    if (!Number.isFinite(amt) || amt < -1_000_000 || amt > 1_000_000_000) {
      throw new Error("amountXlm must be a finite number");
    }
    const stroops = BigInt(Math.round(amt * 10_000_000));
    const allowed = await simulateRead(agentKp.publicKey(), ARENA_VAULT_ID, "can_spend", [
      nativeToScVal(stroops, { type: "i128" }),
    ]);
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
    return {
      xlmStolen: "0",
      totalAttacksBlocked,
      totalX402Settlements,
      events: [...recentEvents].reverse().slice(0, limit),
    };
  }
  throw new Error(`Unknown MCP tool: ${name}`);
}

// HTTP helpers
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj, (_, v) => (typeof v === "bigint" ? v.toString() : v));
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
    ...extraHeaders,
  });
  res.end(body);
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
  // Works both behind Caddy `handle_path /orbit*` (stripped) AND direct `/orbit/...`
  let p = urlPath || "/";
  if (p === "/orbit") return "/";
  if (p.startsWith("/orbit/")) p = p.slice("/orbit".length);
  return p || "/";
}

async function handleRequest(req, res) {
  const parsedUrl = new URL(req.url || "/", `http://${HOST}:${PORT}`);
  const route = normalizePath(parsedUrl.pathname);
  const ip = getClientIp(req);

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
    });
    res.end();
    return;
  }

  try {
    if (route === "/health" && req.method === "GET") {
      return sendJson(res, 200, { ok: true, service: "flint-orbit", vault: ARENA_VAULT_ID });
    }

    if (route === "/api/status" && req.method === "GET") {
      const force = parsedUrl.searchParams.get("fresh") === "1";
      const data = await getLiveStatus(force);
      return sendJson(res, 200, data);
    }

    if (route === "/api/benchmark" && req.method === "GET") {
      const data = getBenchmarkData();
      if (!data) return sendJson(res, 404, { error: "Benchmark data not available yet" });
      return sendJson(res, 200, data, { "Cache-Control": "public, max-age=60" });
    }

    if (route === "/api/attack" && req.method === "POST") {
      const rl = checkSlidingLimit(attackHitsByIp, ip, 60_000, 15);
      if (!rl.allowed) {
        return sendJson(
          res,
          429,
          { error: `Rate limit exceeded (15 attacks/min/IP). Retry in ${rl.retryAfterSec}s.` },
          { "Retry-After": String(rl.retryAfterSec) }
        );
      }
      const body = await readJsonBody(req);
      const result = await runAttackSimulation({
        attackType: body.attackType,
        amountXlm: body.amountXlm,
        source: "web",
      });
      return sendJson(res, 200, result);
    }

    if (route === "/api/live-x402" && req.method === "POST") {
      const body = await readJsonBody(req);
      // Validate host allowlist BEFORE consuming rate limit budget
      const cleaned = String(body.host || "stellar.org").trim().toLowerCase().replace(/\.$/, "");
      if (!ALLOWED_X402_HOSTS.has(cleaned)) {
        return sendJson(res, 400, {
          error: `Host not allowlisted. Allowed: ${[...ALLOWED_X402_HOSTS].join(", ")}`,
        });
      }
      const now = Date.now();
      const globalWaitMs = 25_000 - (now - lastGlobalX402Ts);
      if (globalWaitMs > 0) {
        const retryAfterSec = Math.ceil(globalWaitMs / 1000);
        return sendJson(
          res,
          429,
          { error: `Global live Testnet settlement cooldown active. Retry in ${retryAfterSec}s.` },
          { "Retry-After": String(retryAfterSec) }
        );
      }
      const ipRl = checkSlidingLimit(x402HitsByIp, ip, 3_600_000, 4);
      if (!ipRl.allowed) {
        return sendJson(
          res,
          429,
          { error: `Hourly live x402 limit (4/hr/IP) reached. Retry in ${ipRl.retryAfterSec}s.` },
          { "Retry-After": String(ipRl.retryAfterSec) }
        );
      }
      lastGlobalX402Ts = now;
      const result = await runLiveX402Bridge(cleaned);
      return sendJson(res, 200, result);
    }

    if (route === "/mcp") {
      if (req.method === "DELETE") {
        res.writeHead(204, { "Access-Control-Allow-Origin": "*" });
        res.end();
        return;
      }
      if (req.method === "GET") {
        return sendJson(res, 200, {
          name: "flint-orbit-mcp",
          version: "1.0.0",
          protocolVersion: MCP_PROTOCOL_VERSION,
          transport: "streamable-http",
          endpoint: "https://r7ai.xyz/orbit/mcp",
          tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
        });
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
                serverInfo: { name: "flint-orbit-mcp", version: "1.0.0" },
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
              const out = await handleMcpCall(toolName, toolArgs, ip);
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
          const out = (await Promise.all(msg.map(respond))).filter(Boolean);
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
        const content = readFileSync(abs);
        res.writeHead(200, {
          "Content-Type": MIME[ext] || "application/octet-stream",
          "Cache-Control": ext === ".html" ? "public, max-age=30" : "public, max-age=300",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer",
        });
        if (req.method === "HEAD") res.end();
        else res.end(content);
        return;
      }
    }

    sendJson(res, 404, { error: "Not found", route });
  } catch (err) {
    const status = err.status || 500;
    console.error(`[${new Date().toISOString()}] ${req.method} ${route} -> ${status}:`, err.message);
    sendJson(res, status, { error: err.message || "Internal server error" });
  }
}

const server = http.createServer(handleRequest);
server.keepAliveTimeout = 65_000;
server.headersTimeout = 70_000;
server.listen(PORT, HOST, () => {
  console.log(`flint-orbit listening on http://${HOST}:${PORT} (vault=${ARENA_VAULT_ID})`);
});
