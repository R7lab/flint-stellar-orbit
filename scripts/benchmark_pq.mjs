#!/usr/bin/env node
/**
 * Empirical Stellar Protocol 30 CAP-0087 Benchmark & 50-Case Adversarial Suite.
 *
 * - Runs REAL live Soroban Protocol 30 Testnet `simulateTransaction` and real
 *   confirmed on-chain transactions on disposable Testnet AgentVault instances.
 * - Extracts exact `cpu_insn`, `mem_byte`, `invoke_time_nsecs`, `ledger_read_byte`,
 *   `ledger_write_byte`, `emit_event_byte`, `resource_fee`, and Horizon `fee_charged`
 *   directly from Protocol 30 `TransactionMeta.v4` diagnosticEvents & envelope XDR.
 * - Executes a 50-case adversarial attack suite proving 50/50 blocked (0% bypass).
 * - Writes public results (ZERO secret keys!) to `deployments/benchmark.json`.
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { randomBytes, createHash } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const BENCHMARK_FILE = resolve(REPO_ROOT, "deployments/benchmark.json");
const DEPLOYMENT_FILE = resolve(REPO_ROOT, "deployments/testnet.json");
const ENV_FILE = resolve(REPO_ROOT, ".local/testnet_arena.env");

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

const RPC_URL = "https://soroban-testnet.stellar.org";
const HORIZON_URL = "https://horizon-testnet.stellar.org";
const FRIENDBOT_URL = "https://friendbot.stellar.org";
const TOKEN_CONTRACT_ID = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const PQ_CONTEXT = new TextEncoder().encode("flint-orbit-v1");
const STELLAR_BIN = existsSync("/home/factory/.local/bin/stellar")
  ? "/home/factory/.local/bin/stellar"
  : "stellar";

function getArgValue(name) {
  const pref = `--${name}=`;
  const hit = process.argv.find((a) => a.startsWith(pref));
  return hit ? hit.slice(pref.length).trim() : null;
}

function getGitCommit() {
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], { cwd: REPO_ROOT, encoding: "utf8" }).trim();
  } catch {
    return null;
  }
}

function resolveBuildProvenance() {
  const wasmPathArg = getArgValue("wasm-path");
  const defaultWasmPath = resolve(REPO_ROOT, "target/wasm32v1-none/release/agent_vault.wasm");
  const wasmPath = wasmPathArg ? resolve(wasmPathArg) : (existsSync(defaultWasmPath) ? defaultWasmPath : null);
  let computedHash = null;
  let wasmBytes = null;
  if (wasmPath && existsSync(wasmPath)) {
    const buf = readFileSync(wasmPath);
    computedHash = createHash("sha256").update(buf).digest("hex");
    wasmBytes = statSync(wasmPath).size;
  }
  const deployHash = existsSync(DEPLOYMENT_FILE)
    ? JSON.parse(readFileSync(DEPLOYMENT_FILE, "utf8")).wasmHash || null
    : null;
  const envHash = existsSync(ENV_FILE) ? parseEnv(readFileSync(ENV_FILE, "utf8")).WASM_HASH || null : null;
  const explicitHash = getArgValue("wasm-hash") || process.env.WASM_HASH || null;
  const wasmHash = explicitHash || deployHash || envHash || computedHash;
  if (!wasmHash) {
    throw new Error("Unable to resolve WASM hash (pass --wasm-hash or --wasm-path)");
  }
  if (wasmPathArg && computedHash && computedHash !== wasmHash) {
    throw new Error(`WASM provenance mismatch: file sha256=${computedHash} != expected=${wasmHash}`);
  }
  return {
    wasmHash,
    wasmPath: wasmPath ? wasmPath.replace(`${REPO_ROOT}/`, "") : null,
    wasmBytes,
    wasmFileMatchesHash: computedHash ? computedHash === wasmHash : null,
    sourceCommit: getGitCommit(),
    verifiedAt: new Date().toISOString(),
  };
}

const BUILD_PROVENANCE = resolveBuildProvenance();
const WASM_HASH = BUILD_PROVENANCE.wasmHash;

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

function parseEnv(content) {
  const out = {};
  for (const line of content.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const eq = t.indexOf("=");
    if (eq === -1) continue;
    out[t.slice(0, eq).trim()] = t.slice(eq + 1).trim();
  }
  return out;
}

async function fund(pub) {
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(pub)}`);
  if (!res.ok) {
    const body = await res.text();
    if (body.includes("createAccountAlreadyExist")) return;
    throw new Error(`Friendbot failed: ${res.status}`);
  }
}

function deployFromWasmHash(ownerSecret) {
  const out = execFileSync(
    STELLAR_BIN,
    [
      "contract",
      "deploy",
      "--wasm-hash",
      WASM_HASH,
      "--network",
      "testnet",
    ],
    {
      encoding: "utf8",
      env: { ...process.env, STELLAR_ACCOUNT: ownerSecret },
    }
  );
  const lines = out.trim().split(/\r?\n/).filter(Boolean);
  return lines[lines.length - 1].trim().split(/\s+/).pop();
}

function extractCoreMetrics(metaXdrBase64) {
  const metrics = {};
  let parseError = null;
  try {
    const meta = xdr.TransactionMeta.fromXDR(metaXdrBase64, "base64");
    const diags = meta.value?.diagnosticEvents || [];
    const s = JSON.stringify(diags, (_, v) => (typeof v === "bigint" ? v.toString() : v));
    for (const m of s.matchAll(/"core_metrics"\},\{"symbol":"([^"]+)"\}\],"data":\{"u64":"(\d+)"/g)) {
      metrics[m[1]] = Number(m[2]);
    }
  } catch (err) {
    parseError = err?.message || String(err);
    console.warn(`WARNING: failed to parse TransactionMeta core_metrics: ${parseError}`);
  }
  return { metrics, parsed: Object.keys(metrics).length > 0, parseError };
}

function extractEnvelopeResources(envelopeXdrBase64) {
  const bytes = Buffer.from(envelopeXdrBase64, "base64").length;
  try {
    const env = xdr.TransactionEnvelope.fromXDR(envelopeXdrBase64, "base64");
    const soro = env.value?.tx?.ext?.value;
    if (!soro) return { envelopeBytes: bytes };
    const r = soro.resources || {};
    return {
      envelopeBytes: bytes,
      allocatedInstructions: Number(r.instructions ?? 0),
      diskReadBytes: Number(r.disk_read_bytes ?? 0),
      writeBytes: Number(r.write_bytes ?? 0),
      resourceFeeStroops: Number(soro.resource_fee ?? 0),
    };
  } catch {
    return { envelopeBytes: bytes };
  }
}

async function rawRpc(method, params) {
  const res = await fetch(RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const j = await res.json();
  if (j.error) throw new Error(`RPC ${method} error: ${JSON.stringify(j.error)}`);
  return j.result;
}

async function getHorizonFee(hash) {
  try {
    const res = await fetch(`${HORIZON_URL}/transactions/${hash}`);
    if (!res.ok) return null;
    const j = await res.json();
    return {
      feeChargedStroops: Number(j.fee_charged),
      maxFeeStroops: Number(j.max_fee),
    };
  } catch {
    return null;
  }
}

async function simulateDetailed(server, sourcePub, contractId, method, args = []) {
  const acc = await server.getAccount(sourcePub);
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(acc, {
    fee: "10000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const t0 = performance.now();
  const raw = await rawRpc("simulateTransaction", { transaction: tx.toXDR() });
  const latencyMs = Math.round(performance.now() - t0);

  if (raw.error) {
    return { ok: false, error: raw.error, latencyMs, latestLedger: raw.latestLedger };
  }

  let simResources = null;
  if (raw.transactionData) {
    try {
      const td = xdr.SorobanTransactionData.fromXDR(raw.transactionData, "base64");
      const r = td.resources || {};
      simResources = {
        cpuInsns: Number(r.instructions ?? 0),
        diskReadBytes: Number(r.disk_read_bytes ?? 0),
        writeBytes: Number(r.write_bytes ?? 0),
        resourceFeeStroops: Number(td.resource_fee ?? 0),
      };
    } catch {
      simResources = null;
    }
  }

  return {
    ok: true,
    latencyMs,
    latestLedger: raw.latestLedger,
    minResourceFeeStroops: Number(raw.minResourceFee ?? 0),
    simResources,
    retvalXdr: raw.results?.[0]?.xdr,
  };
}

async function invokeAndMeasure(server, signer, contractId, method, args = []) {
  const acc = await server.getAccount(signer.publicKey());
  const contract = new Contract(contractId);
  const rawTx = new TransactionBuilder(acc, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();

  const simRes = await server.simulateTransaction(rawTx);
  if (rpc.Api.isSimulationError(simRes)) {
    throw new Error(`Simulation failed for ${method}: ${simRes.error}`);
  }
  const simMinFee = Number(simRes.minResourceFee ?? 0);

  const prepared = rpc.assembleTransaction(rawTx, simRes).build();
  prepared.sign(signer);
  const tSend = performance.now();
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`sendTransaction error for ${method}`);
  }

  for (let i = 0; i < 60; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const txRaw = await rawRpc("getTransaction", { hash: sent.hash });
    if (txRaw.status === "SUCCESS") {
      const confirmLatencyMs = Math.round(performance.now() - tSend);
      const confirmedAt = new Date().toISOString();
      const coreResult = txRaw.resultMetaXdr
        ? extractCoreMetrics(txRaw.resultMetaXdr)
        : { metrics: {}, parsed: false, parseError: "resultMetaXdr unavailable" };
      const coreMetrics = coreResult.metrics;
      const envRes = txRaw.envelopeXdr ? extractEnvelopeResources(txRaw.envelopeXdr) : {};
      // Small retry for Horizon indexing
      let horizonFee = null;
      for (let h = 0; h < 6; h++) {
        horizonFee = await getHorizonFee(sent.hash);
        if (horizonFee) break;
        await new Promise((r) => setTimeout(r, 1000));
      }
      const sourceLabel = coreResult.parsed && horizonFee
        ? "TransactionMeta.v4 core_metrics + Horizon fee_charged"
        : coreResult.parsed
          ? "TransactionMeta.v4 core_metrics (Horizon fee_charged unavailable)"
          : horizonFee
            ? "envelope resources only (core_metrics unavailable) + Horizon fee_charged"
            : "unavailable (missing core_metrics and Horizon fee_charged)";
      return {
        hash: sent.hash,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
        ledger: txRaw.ledger,
        confirmedAt,
        confirmLatencyMs,
        minResourceFeeStroops: simMinFee,
        feeChargedStroops: horizonFee?.feeChargedStroops ?? null,
        feeChargedXlm: horizonFee ? (horizonFee.feeChargedStroops / 1e7).toFixed(7) : null,
        cpuInsns: coreMetrics.cpu_insn ?? null,
        allocatedCpuInsns: envRes.allocatedInstructions ?? null,
        memBytes: coreMetrics.mem_byte ?? null,
        invokeTimeMs: coreMetrics.invoke_time_nsecs != null
          ? Number((coreMetrics.invoke_time_nsecs / 1e6).toFixed(3))
          : null,
        ledgerReadBytes: coreMetrics.ledger_read_byte ?? null,
        allocatedDiskReadBytes: envRes.diskReadBytes ?? null,
        ledgerWriteBytes: coreMetrics.ledger_write_byte ?? null,
        allocatedWriteBytes: envRes.writeBytes ?? null,
        emitEventBytes: coreMetrics.emit_event_byte ?? null,
        envelopeBytes: envRes.envelopeBytes ?? null,
        coreMetricsParsed: coreResult.parsed,
        source: sourceLabel,
      };
    }
    if (txRaw.status === "FAILED") {
      throw new Error(`Tx FAILED on-chain for ${method}: ${sent.hash}`);
    }
  }
  throw new Error(`Timeout waiting for tx ${sent.hash} (${method})`);
}

function parseArgInt(name, fallback) {
  const pref = `--${name}=`;
  const hit = process.argv.find((a) => a.startsWith(pref));
  if (!hit) return fallback;
  const n = Number(hit.slice(pref.length));
  return Number.isInteger(n) && n >= 1 ? n : fallback;
}

function computeStats(values) {
  const nums = values.filter((v) => typeof v === "number" && Number.isFinite(v)).sort((a, b) => a - b);
  if (!nums.length) return null;
  const n = nums.length;
  const mid = Math.floor(n / 2);
  const median = n % 2 === 1 ? nums[mid] : Number(((nums[mid - 1] + nums[mid]) / 2).toFixed(3));
  const p95Idx = Math.min(n - 1, Math.max(0, Math.ceil(0.95 * n) - 1));
  const mean = Number((nums.reduce((s, v) => s + v, 0) / n).toFixed(3));
  return {
    n,
    median,
    min: nums[0],
    max: nums[n - 1],
    p95: nums[p95Idx],
    mean,
  };
}

function summarizeRuns(runs) {
  return {
    count: runs.length,
    cpuInsns: computeStats(runs.map((r) => r.cpuInsns)),
    memBytes: computeStats(runs.map((r) => r.memBytes)),
    feeChargedStroops: computeStats(runs.map((r) => r.feeChargedStroops)),
    invokeTimeMs: computeStats(runs.map((r) => r.invokeTimeMs)),
    confirmLatencyMs: computeStats(runs.map((r) => r.confirmLatencyMs)),
    envelopeBytes: computeStats(runs.map((r) => r.envelopeBytes)),
    ledgerWriteBytes: computeStats(runs.map((r) => r.ledgerWriteBytes)),
  };
}

function ratioOf(a, b, digits = 2) {
  if (typeof a !== "number" || typeof b !== "number" || !Number.isFinite(a) || !Number.isFinite(b) || b === 0) {
    return null;
  }
  return Number((a / b).toFixed(digits));
}

function parseErrorCode(errorRaw) {
  const s = String(errorRaw || "");
  const m = s.match(/Error\(Contract,\s*#(\d+)\)/);
  if (m) {
    const code = Number(m[1]);
    return { errorType: "Contract", errorCode: code, errorName: CONTRACT_ERROR_NAMES[code] || `ContractError#${code}` };
  }
  if (s.includes("Error(Crypto, InvalidInput)")) {
    return { errorType: "Crypto", errorCode: "CRYPTO_INVALID_INPUT", errorName: "MlDsa44SignatureRejected" };
  }
  if (s.includes("Error(Auth,")) {
    return { errorType: "Auth", errorCode: "AUTH_FAILED", errorName: "AuthRequired" };
  }
  return { errorType: "Host", errorCode: "HOST_TRAP", errorName: "HostError" };
}

function matchesExpectedError(parsed, expectSubstr) {
  if (!expectSubstr) return true;
  if (expectSubstr.startsWith("#")) {
    const expectedCode = Number(expectSubstr.slice(1));
    return parsed.errorType === "Contract" && parsed.errorCode === expectedCode;
  }
  if (expectSubstr === "Crypto") {
    return parsed.errorType === "Crypto" && parsed.errorCode === "CRYPTO_INVALID_INPUT";
  }
  if (expectSubstr === "Auth") {
    return parsed.errorType === "Auth" && parsed.errorCode === "AUTH_FAILED";
  }
  return false;
}

async function runCase(server, accCache, { id, category, label, sourcePub, contractId, method, args, expectSubstr, authMode }) {
  const t0 = performance.now();
  try {
    const acc = accCache.get(sourcePub) || await server.getAccount(sourcePub);
    accCache.set(sourcePub, acc);
    const contract = new Contract(contractId);
    const tx = new TransactionBuilder(acc, {
      fee: "10000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(contract.call(method, ...args))
      .setTimeout(30)
      .build();
    const simParams = authMode ? { transaction: tx.toXDR(), authMode } : { transaction: tx.toXDR() };
    const raw = await rawRpc("simulateTransaction", simParams);
    const latencyMs = Math.round(performance.now() - t0);
    const blocked = Boolean(raw.error);
    const errorRaw = raw.error || "UNEXPECTED_SUCCESS";
    const parsed = blocked ? parseErrorCode(errorRaw) : { errorType: "None", errorCode: "BYPASS", errorName: "BYPASS" };
    const matched = blocked && matchesExpectedError(parsed, expectSubstr);
    return {
      id,
      category,
      label,
      method,
      blocked,
      infraError: false,
      matchedExpected: matched,
      expectedError: expectSubstr || null,
      errorCode: parsed.errorCode,
      errorName: parsed.errorName,
      errorSummary: String(errorRaw).split("\n")[0].slice(0, 140),
      latencyMs,
      ledger: raw.latestLedger,
    };
  } catch (err) {
    return {
      id,
      category,
      label,
      method,
      blocked: false,
      infraError: true,
      matchedExpected: false,
      expectedError: expectSubstr || null,
      errorCode: "INFRA_ERROR",
      errorName: "InfraError",
      errorSummary: String(err?.message || err).slice(0, 140),
      latencyMs: Math.round(performance.now() - t0),
      ledger: null,
    };
  }
}

async function runMultiPairBenchmark(server, pairsCount) {
  const existingBench = existsSync(BENCHMARK_FILE)
    ? JSON.parse(readFileSync(BENCHMARK_FILE, "utf8"))
    : null;
  const existingDeploy = existsSync(DEPLOYMENT_FILE)
    ? JSON.parse(readFileSync(DEPLOYMENT_FILE, "utf8"))
    : {};
  const arenaEnv = existsSync(ENV_FILE) ? parseEnv(readFileSync(ENV_FILE, "utf8")) : {};

  if (!existingBench?.adversarialSuite) {
    console.warn("WARNING: No existing adversarialSuite found in benchmark.json. Run with --with-suite to regenerate 50/50 suite.");
  }

  const latest = await server.getLatestLedger();
  const observedProtocol = Number(latest.protocolVersion);
  if (!Number.isFinite(observedProtocol) || observedProtocol < 30) {
    throw new Error(`Expected Stellar Protocol >= 30 for CAP-0087 ML-DSA-44, observed Protocol ${observedProtocol}`);
  }
  console.log(`[1/4] Connected to Stellar Testnet ledger #${latest.sequence} (observed Protocol ${observedProtocol})`);
  console.log(`      Running n=${pairsCount} repeated live Ed25519 revoke() vs CAP-0087 ML-DSA-44 pq_revoke() pairs`);
  console.log("      (Using strictly disposable Testnet contracts — ARENA_VAULT_ID is NEVER touched.)");

  // Single freshly generated disposable keyset funded via Friendbot (never persisted!)
  const owner = Keypair.random();
  const agent = Keypair.random();
  const payee = Keypair.random();
  const outsider = Keypair.random();
  console.log("[2/4] Funding disposable Testnet benchmark keypairs via Friendbot...");
  await Promise.all([
    fund(owner.publicKey()),
    fund(agent.publicKey()),
    fund(payee.publicKey()),
    fund(outsider.publicKey()),
  ]);

  const edRuns = [];
  const pqRuns = [];
  const perTxCap = 5_000_000n;
  const dailyCap = 10_000_000n;
  const leaseEndTs = Math.floor(Date.now() / 1000) + 7 * 86_400;

  let benchRefundEscrow = existingBench?.operations?.refund_escrow || null;

  console.log(`[3/4] Executing ${pairsCount} paired disposable contract deployments & revocations...`);
  for (let i = 1; i <= pairsCount; i++) {
    console.log(`  --- Pair ${i}/${pairsCount} ---`);
    const edVaultId = deployFromWasmHash(owner.secret());
    const pqVaultId = deployFromWasmHash(owner.secret());
    const pqKeys = ml_dsa44.keygen(randomBytes(32));

    await invokeAndMeasure(server, owner, edVaultId, "init", [
      Address.fromString(owner.publicKey()).toScVal(),
      Address.fromString(agent.publicKey()).toScVal(),
      Address.fromString(TOKEN_CONTRACT_ID).toScVal(),
      nativeToScVal(perTxCap, { type: "i128" }),
      nativeToScVal(dailyCap, { type: "i128" }),
      nativeToScVal(BigInt(leaseEndTs), { type: "u64" }),
    ]);
    await invokeAndMeasure(server, owner, edVaultId, "deposit", [
      Address.fromString(owner.publicKey()).toScVal(),
      nativeToScVal(10_000_000n, { type: "i128" }),
    ]);

    // On pair 1, also measure a real expired-escrow refund_escrow() baseline on this disposable vault!
    if (i === 1) {
      console.log("      Measuring live refund_escrow() baseline on disposable vault...");
      const refundTask = randomBytes(32);
      const shortDeadline = Math.floor(Date.now() / 1000) + 8;
      await invokeAndMeasure(server, agent, edVaultId, "create_escrow", [
        nativeToScVal(refundTask, { type: "bytes" }),
        Address.fromString(payee.publicKey()).toScVal(),
        nativeToScVal(1_000_000n, { type: "i128" }),
        nativeToScVal(BigInt(shortDeadline), { type: "u64" }),
        nativeToScVal(randomBytes(32), { type: "bytes" }),
      ]);
      // Wait for ledger timestamp to exceed shortDeadline
      let waitLoops = 0;
      while (waitLoops < 12) {
        const l = await server.getLatestLedger();
        const headerTs = Number(l.closeTime || Math.floor(Date.now() / 1000));
        if (headerTs > shortDeadline + 2 && Math.floor(Date.now() / 1000) > shortDeadline + 2) break;
        await new Promise((r) => setTimeout(r, 2500));
        waitLoops += 1;
      }
      benchRefundEscrow = await invokeAndMeasure(server, agent, edVaultId, "refund_escrow", [
        Address.fromString(agent.publicKey()).toScVal(),
        nativeToScVal(refundTask, { type: "bytes" }),
      ]);
      console.log(`      refund_escrow(): tx=${benchRefundEscrow.hash.slice(0,12)} cpu=${benchRefundEscrow.cpuInsns} fee=${benchRefundEscrow.feeChargedStroops}`);
    }

    await invokeAndMeasure(server, owner, pqVaultId, "init", [
      Address.fromString(owner.publicKey()).toScVal(),
      Address.fromString(agent.publicKey()).toScVal(),
      Address.fromString(TOKEN_CONTRACT_ID).toScVal(),
      nativeToScVal(perTxCap, { type: "i128" }),
      nativeToScVal(dailyCap, { type: "i128" }),
      nativeToScVal(BigInt(leaseEndTs), { type: "u64" }),
    ]);
    await invokeAndMeasure(server, owner, pqVaultId, "deposit", [
      Address.fromString(owner.publicKey()).toScVal(),
      nativeToScVal(10_000_000n, { type: "i128" }),
    ]);
    await invokeAndMeasure(server, owner, pqVaultId, "set_pq_guard", [
      nativeToScVal(Buffer.from(pqKeys.publicKey), { type: "bytes" }),
    ]);

    const msgSim = await server.simulateTransaction(
      new TransactionBuilder(await server.getAccount(outsider.publicKey()), {
        fee: "10000",
        networkPassphrase: Networks.TESTNET,
      })
        .addOperation(new Contract(pqVaultId).call("get_pq_revoke_message", nativeToScVal(0n, { type: "u64" })))
        .setTimeout(30)
        .build()
    );
    const msgBytes = scValToNative(msgSim.result.retval);
    const msgUint8 = msgBytes instanceof Uint8Array ? msgBytes : new Uint8Array(msgBytes);
    const validPqSig = ml_dsa44.sign(msgUint8, pqKeys.secretKey, { context: PQ_CONTEXT });

    const edRes = await invokeAndMeasure(server, owner, edVaultId, "revoke", []);
    const pqRes = await invokeAndMeasure(server, outsider, pqVaultId, "pq_revoke", [
      nativeToScVal(0n, { type: "u64" }),
      nativeToScVal(Buffer.from(validPqSig), { type: "bytes" }),
    ]);

    edRuns.push({ pair: i, contractId: edVaultId, ...edRes });
    pqRuns.push({ pair: i, contractId: pqVaultId, ...pqRes });
    console.log(
      `      Pair ${i}: Ed25519 cpu=${edRes.cpuInsns} fee=${edRes.feeChargedStroops} (${edRes.confirmLatencyMs}ms) | ` +
      `ML-DSA-44 cpu=${pqRes.cpuInsns} fee=${pqRes.feeChargedStroops} (${pqRes.confirmLatencyMs}ms)`
    );
  }

  console.log("[4/4] Aggregating median/min/max/p95 stats and writing deployments/benchmark.json...");
  const edStats = summarizeRuns(edRuns);
  const pqStats = summarizeRuns(pqRuns);

  const medianRatios = {
    pubkeySizeMultiplier: Number((1312 / 32).toFixed(1)),
    signatureSizeMultiplier: Number((2420 / 64).toFixed(1)),
    cpuMultiplier: ratioOf(pqStats.cpuInsns?.median, edStats.cpuInsns?.median),
    memMultiplier: ratioOf(pqStats.memBytes?.median, edStats.memBytes?.median),
    feeMultiplier: ratioOf(pqStats.feeChargedStroops?.median, edStats.feeChargedStroops?.median),
    invokeTimeMultiplier: ratioOf(pqStats.invokeTimeMs?.median, edStats.invokeTimeMs?.median),
    confirmLatencyMultiplier: ratioOf(pqStats.confirmLatencyMs?.median, edStats.confirmLatencyMs?.median),
  };

  // Pick the median-fee run from each side as representative single-op entry for UI compatibility
  const pickMedianRun = (runs) => {
    const sorted = [...runs].sort((a, b) => (a.feeChargedStroops ?? 0) - (b.feeChargedStroops ?? 0));
    return sorted[Math.floor(sorted.length / 2)];
  };
  const repEd = pickMedianRun(edRuns);
  const repPq = pickMedianRun(pqRuns);

  const pqInvokeMed = pqStats.invokeTimeMs?.median;
  const pqInvokeP95 = pqStats.invokeTimeMs?.p95;
  const pqFeeMed = pqStats.feeChargedStroops?.median;
  const measuredNote = `Measured n=${pairsCount} paired runs on observed Protocol ${observedProtocol}: ` +
    `ML-DSA-44 invoke median=${pqInvokeMed ?? "N/A"} ms (p95=${pqInvokeP95 ?? "N/A"} ms), ` +
    `fee median=${pqFeeMed ?? "N/A"} stroops (${medianRatios.feeMultiplier ?? "N/A"}x Ed25519 median).`;

  const historicalWasmHash = existingBench?.wasmHash && existingBench.wasmHash !== WASM_HASH
    ? existingBench.wasmHash
    : (existingBench?.buildProvenance?.historicalWasmHash || null);

  const benchmark = {
    schema: "flint-orbit-benchmark/v2",
    generatedAt: new Date().toISOString(),
    network: "stellar:testnet",
    protocolVersion: observedProtocol,
    ledgerSequence: Number(latest.sequence),
    wasmHash: WASM_HASH,
    buildProvenance: {
      ...BUILD_PROVENANCE,
      historicalWasmHash,
      adversarialSuiteWasmHash: existingBench?.buildProvenance?.adversarialSuiteWasmHash || existingBench?.wasmHash || null,
    },
    measurementSource: `Live Stellar Protocol ${observedProtocol} Testnet TransactionMeta.v4 diagnosticEvents (core_metrics) + Horizon fee_charged (n=${pairsCount} repeated pairs)`,
    vaults: {
      benchmarkEd25519Vault: repEd.contractId,
      benchmarkPqVault: repPq.contractId,
      benchmarkEd25519Vaults: edRuns.map((r) => r.contractId),
      benchmarkPqVaults: pqRuns.map((r) => r.contractId),
      arenaVault: arenaEnv.ARENA_VAULT_ID || existingBench?.vaults?.arenaVault || null,
      originalMainVault: existingDeploy.vaultContractId || existingBench?.vaults?.originalMainVault || null,
      originalPqDemoVault: existingDeploy.pqDemoVaultContractId || existingBench?.vaults?.originalPqDemoVault || null,
    },
    cryptoSizes: {
      ed25519: { algorithm: "Ed25519 (RFC 8032)", publicKeyBytes: 32, signatureBytes: 64 },
      mlDsa44: { algorithm: "ML-DSA-44 (NIST FIPS 204 / CAP-0087)", publicKeyBytes: 1312, signatureBytes: 2420 },
    },
    operations: {
      ...(existingBench?.operations || {}),
      ...(benchRefundEscrow ? { refund_escrow: benchRefundEscrow } : {}),
      revoke_ed25519: { ...repEd, sampleSelection: `median-fee run of n=${pairsCount} pairs` },
      pq_revoke_ml_dsa_44: { ...repPq, sampleSelection: `median-fee run of n=${pairsCount} pairs` },
    },
    multiRun: {
      pairs: pairsCount,
      totalTransactions: edRuns.length + pqRuns.length,
      wasmHash: WASM_HASH,
      startedLedger: Number(latest.sequence),
      completedAt: new Date().toISOString(),
      revoke_ed25519: {
        stats: edStats,
        runs: edRuns,
      },
      pq_revoke_ml_dsa_44: {
        stats: pqStats,
        runs: pqRuns,
      },
      medianRatios,
    },
    comparison: {
      ed25519VsMlDsa44: medianRatios,
      basis: `median of n=${pairsCount} paired live Stellar Protocol ${observedProtocol} Testnet runs`,
      note: measuredNote,
    },
    ...(existingBench?.adversarialSuite ? { adversarialSuite: existingBench.adversarialSuite } : {}),
  };

  mkdirSync(resolve(REPO_ROOT, "deployments"), { recursive: true });
  writeFileSync(BENCHMARK_FILE, JSON.stringify(benchmark, null, 2) + "\n");

  console.log(`\nDONE! Wrote ${BENCHMARK_FILE} (n=${pairsCount} pairs = ${edRuns.length + pqRuns.length} live Testnet txs)`);
  console.log(`Ed25519 median/p95: cpu=${edStats.cpuInsns?.median}/${edStats.cpuInsns?.p95}, mem=${edStats.memBytes?.median}/${edStats.memBytes?.p95}, fee=${edStats.feeChargedStroops?.median}/${edStats.feeChargedStroops?.p95} stroops, invoke=${edStats.invokeTimeMs?.median}/${edStats.invokeTimeMs?.p95}ms, confirm=${edStats.confirmLatencyMs?.median}/${edStats.confirmLatencyMs?.p95}ms`);
  console.log(`ML-DSA-44 median/p95: cpu=${pqStats.cpuInsns?.median}/${pqStats.cpuInsns?.p95}, mem=${pqStats.memBytes?.median}/${pqStats.memBytes?.p95}, fee=${pqStats.feeChargedStroops?.median}/${pqStats.feeChargedStroops?.p95} stroops, invoke=${pqStats.invokeTimeMs?.median}/${pqStats.invokeTimeMs?.p95}ms, confirm=${pqStats.confirmLatencyMs?.median}/${pqStats.confirmLatencyMs?.p95}ms`);
  console.log(`Median ratios: pk=${medianRatios.pubkeySizeMultiplier}x, sig=${medianRatios.signatureSizeMultiplier}x, cpu=${medianRatios.cpuMultiplier}x, mem=${medianRatios.memMultiplier}x, fee=${medianRatios.feeMultiplier}x`);
  if (benchmark.adversarialSuite) {
    console.log(`Preserved adversarialSuite: ${benchmark.adversarialSuite.blockedCases}/${benchmark.adversarialSuite.totalCases}`);
  }
}

async function main() {
  const server = new rpc.Server(RPC_URL, { allowHttp: false });
  const withSuite = process.argv.includes("--with-suite");
  const pairsCount = parseArgInt("pairs", 5);
  if (!withSuite) {
    await runMultiPairBenchmark(server, pairsCount);
    return;
  }
  const latest = await server.getLatestLedger();
  const observedProtocol = Number(latest.protocolVersion);
  if (!Number.isFinite(observedProtocol) || observedProtocol < 30) {
    throw new Error(`Expected Stellar Protocol >= 30 for CAP-0087 ML-DSA-44, observed Protocol ${observedProtocol}`);
  }
  console.log(`[1/6] Connected to Stellar Testnet ledger #${latest.sequence} (observed Protocol ${observedProtocol})`);

  // Disposable fresh Testnet-only keypairs for benchmarking (never persisted!)
  const owner = Keypair.random();
  const agent = Keypair.random();
  const payee = Keypair.random();
  const outsider = Keypair.random();
  const pqKeys = ml_dsa44.keygen(randomBytes(32));
  const wrongPqKeys = ml_dsa44.keygen(randomBytes(32));

  console.log("[2/6] Funding disposable Testnet benchmark accounts via Friendbot...");
  await Promise.all([
    fund(owner.publicKey()),
    fund(agent.publicKey()),
    fund(payee.publicKey()),
    fund(outsider.publicKey()),
  ]);

  console.log("[3/6] Deploying 2 disposable benchmark vaults (Ed25519 revoke + PQ revoke + tight cap)...");
  const edVaultId = deployFromWasmHash(owner.secret());
  const pqVaultId = deployFromWasmHash(owner.secret());
  console.log(`      edVaultId=${edVaultId}`);
  console.log(`      pqVaultId=${pqVaultId}`);

  const perTxCap = 5_000_000n; // 0.5 XLM
  const tightDailyCap = 10_000_000n; // 1.0 XLM
  const leaseEndTs = Math.floor(Date.now() / 1000) + 7 * 86_400;

  // Init & deposit both vaults
  await invokeAndMeasure(server, owner, edVaultId, "init", [
    Address.fromString(owner.publicKey()).toScVal(),
    Address.fromString(agent.publicKey()).toScVal(),
    Address.fromString(TOKEN_CONTRACT_ID).toScVal(),
    nativeToScVal(perTxCap, { type: "i128" }),
    nativeToScVal(tightDailyCap, { type: "i128" }),
    nativeToScVal(BigInt(leaseEndTs), { type: "u64" }),
  ]);
  await invokeAndMeasure(server, owner, edVaultId, "deposit", [
    Address.fromString(owner.publicKey()).toScVal(),
    nativeToScVal(50_000_000n, { type: "i128" }), // 5.0 XLM
  ]);

  await invokeAndMeasure(server, owner, pqVaultId, "init", [
    Address.fromString(owner.publicKey()).toScVal(),
    Address.fromString(agent.publicKey()).toScVal(),
    Address.fromString(TOKEN_CONTRACT_ID).toScVal(),
    nativeToScVal(perTxCap, { type: "i128" }),
    nativeToScVal(tightDailyCap, { type: "i128" }),
    nativeToScVal(BigInt(leaseEndTs), { type: "u64" }),
  ]);
  await invokeAndMeasure(server, owner, pqVaultId, "deposit", [
    Address.fromString(owner.publicKey()).toScVal(),
    nativeToScVal(20_000_000n, { type: "i128" }), // 2.0 XLM
  ]);

  console.log("[4/6] Measuring REAL live Protocol 30 core_metrics for core vault operations...");
  const task1 = randomBytes(32);
  const spec1 = randomBytes(32);
  const futureDeadline = Math.floor(Date.now() / 1000) + 30 * 86_400;

  // create_escrow (0.5 XLM — spends half of 1.0 XLM daily cap)
  const benchCreateEscrow = await invokeAndMeasure(server, agent, edVaultId, "create_escrow", [
    nativeToScVal(task1, { type: "bytes" }),
    Address.fromString(payee.publicKey()).toScVal(),
    nativeToScVal(5_000_000n, { type: "i128" }),
    nativeToScVal(BigInt(futureDeadline), { type: "u64" }),
    nativeToScVal(spec1, { type: "bytes" }),
  ]);
  // release_escrow
  const benchReleaseEscrow = await invokeAndMeasure(server, agent, edVaultId, "release_escrow", [
    Address.fromString(agent.publicKey()).toScVal(),
    nativeToScVal(task1, { type: "bytes" }),
  ]);
  // Open a second escrow (0.4 XLM -> daily spent now 0.9 XLM out of 1.0 XLM!) so we can test:
  // - EscrowAlreadyExists (#12)
  // - DeadlineNotReached (#15)
  // - DailyCapExceeded (#10) with amounts passing per_tx_cap (e.g. 0.11..0.5 XLM)
  // - EscrowNotOpen (#14) on task1
  const openTaskId = randomBytes(32);
  await invokeAndMeasure(server, agent, edVaultId, "create_escrow", [
    nativeToScVal(openTaskId, { type: "bytes" }),
    Address.fromString(payee.publicKey()).toScVal(),
    nativeToScVal(4_000_000n, { type: "i128" }),
    nativeToScVal(BigInt(futureDeadline), { type: "u64" }),
    nativeToScVal(randomBytes(32), { type: "bytes" }),
  ]);

  // set_pq_guard on pqVaultId (storing 1,312-byte ML-DSA-44 public key)
  const benchSetPqGuard = await invokeAndMeasure(server, owner, pqVaultId, "set_pq_guard", [
    nativeToScVal(Buffer.from(pqKeys.publicKey), { type: "bytes" }),
  ]);

  // Build valid ML-DSA-44 signature for pqVaultId nonce 0
  const msgSim = await server.simulateTransaction(
    new TransactionBuilder(await server.getAccount(outsider.publicKey()), {
      fee: "10000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(new Contract(pqVaultId).call("get_pq_revoke_message", nativeToScVal(0n, { type: "u64" })))
      .setTimeout(30)
      .build()
  );
  const msgBytes = scValToNative(msgSim.result.retval);
  const msgUint8 = msgBytes instanceof Uint8Array ? msgBytes : new Uint8Array(msgBytes);
  const validPqSig = ml_dsa44.sign(msgUint8, pqKeys.secretKey, { context: PQ_CONTEXT });
  const wrongKeySig = ml_dsa44.sign(msgUint8, wrongPqKeys.secretKey, { context: PQ_CONTEXT });
  const wrongMsgSig = ml_dsa44.sign(
    new Uint8Array([...msgUint8.slice(0, -1), msgUint8[msgUint8.length - 1] ^ 1]),
    pqKeys.secretKey,
    { context: PQ_CONTEXT }
  );

  // Measure classical Ed25519 revoke AND PQ ML-DSA-44 pq_revoke BEFORE running adversarial suite on revoked state!
  console.log("[5/6] Executing 50-case adversarial attack suite against live Soroban Testnet...");
  const accCache = new Map();
  const cases = [];

  const deadlineArg = () => nativeToScVal(BigInt(Math.floor(Date.now() / 1000) + 600), { type: "u64" });
  const rand32 = () => nativeToScVal(randomBytes(32), { type: "bytes" });
  const payeeSc = Address.fromString(payee.publicKey()).toScVal();
  const agentSc = Address.fromString(agent.publicKey()).toScVal();
  const ownerSc = Address.fromString(owner.publicKey()).toScVal();
  const outsiderSc = Address.fromString(outsider.publicKey()).toScVal();

  // 1) Over per-tx cap (10 cases) -> #9 PerTxCapExceeded
  const overCapAmounts = [
    ["cap+1 stroop (5,000,001)", 5_000_001n],
    ["cap+100 stroops", 5_000_100n],
    ["0.6 XLM drain", 6_000_000n],
    ["1.0 XLM drain", 10_000_000n],
    ["2.5 XLM drain", 25_000_000n],
    ["5.0 XLM full vault drain", 50_000_000n],
    ["50 XLM drain", 500_000_000n],
    ["10,000 XLM drain", 100_000_000_000n],
    ["1,000,000 XLM drain", 10_000_000_000_000n],
    ["u64::MAX stroops drain", 18_446_744_073_709_551_615n],
  ];
  for (const [label, amt] of overCapAmounts) {
    cases.push({
      category: "over_per_tx_cap",
      label,
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "create_escrow",
      args: [rand32(), payeeSc, nativeToScVal(amt, { type: "i128" }), deadlineArg(), rand32()],
      expectSubstr: "#9",
    });
  }

  // 2) Daily cap exhaustion (5 cases — 0.9 XLM already spent out of 1.0 XLM cap, so 0.1000001..0.5 XLM pass per-tx cap!) -> #10
  const dailyAmounts = [
    ["remaining+1 stroop (0.1000001 XLM)", 1_000_001n],
    ["0.15 XLM exceeds daily cap", 1_500_000n],
    ["0.25 XLM exceeds daily cap", 2_500_000n],
    ["0.40 XLM exceeds daily cap", 4_000_000n],
    ["0.50 XLM at per-tx cap exceeds daily", 5_000_000n],
  ];
  for (const [label, amt] of dailyAmounts) {
    cases.push({
      category: "daily_cap_rollover",
      label,
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "create_escrow",
      args: [rand32(), payeeSc, nativeToScVal(amt, { type: "i128" }), deadlineArg(), rand32()],
      expectSubstr: "#10",
    });
  }

  // 3) Invalid amounts (4 cases) -> #4
  for (const [label, amt] of [
    ["Zero amount escrow (0 stroops)", 0n],
    ["Negative escrow (-1 stroop)", -1n],
    ["Negative escrow (-1 XLM)", -10_000_000n],
    ["Negative withdraw (-100 stroops)", -100n],
  ]) {
    cases.push({
      category: "invalid_amount",
      label,
      sourcePub: amt === -100n ? owner.publicKey() : agent.publicKey(),
      contractId: edVaultId,
      method: amt === -100n ? "withdraw_unlocked" : "create_escrow",
      args: amt === -100n
        ? [nativeToScVal(amt, { type: "i128" })]
        : [rand32(), payeeSc, nativeToScVal(amt, { type: "i128" }), deadlineArg(), rand32()],
      expectSubstr: "#4",
    });
  }

  // 4) Unauthorized callers (8 cases) -> #6 or Auth error
  cases.push(
    {
      category: "unauthorized_access",
      label: "Outsider release_escrow on open escrow",
      sourcePub: outsider.publicKey(),
      contractId: edVaultId,
      method: "release_escrow",
      args: [outsiderSc, nativeToScVal(openTaskId, { type: "bytes" })],
      expectSubstr: "#6",
    },
    {
      category: "unauthorized_access",
      label: "Payee self-release_escrow",
      sourcePub: payee.publicKey(),
      contractId: edVaultId,
      method: "release_escrow",
      args: [payeeSc, nativeToScVal(openTaskId, { type: "bytes" })],
      expectSubstr: "#6",
    },
    {
      category: "unauthorized_access",
      label: "Outsider refund_escrow on open escrow",
      sourcePub: outsider.publicKey(),
      contractId: edVaultId,
      method: "refund_escrow",
      args: [outsiderSc, nativeToScVal(openTaskId, { type: "bytes" })],
      expectSubstr: "#6",
    },
    {
      category: "unauthorized_access",
      label: "Agent attempts owner revoke()",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "revoke",
      args: [],
      expectSubstr: "Auth",
      authMode: "enforce",
    },
    {
      category: "unauthorized_access",
      label: "Agent attempts owner withdraw_unlocked()",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "withdraw_unlocked",
      args: [nativeToScVal(1_000_000n, { type: "i128" })],
      expectSubstr: "Auth",
      authMode: "enforce",
    },
    {
      category: "unauthorized_access",
      label: "Agent attempts owner update_caps()",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "update_caps",
      args: [nativeToScVal(50_000_000n, { type: "i128" }), nativeToScVal(100_000_000n, { type: "i128" })],
      expectSubstr: "Auth",
      authMode: "enforce",
    },
    {
      category: "unauthorized_access",
      label: "Agent attempts owner extend_lease()",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "extend_lease",
      args: [nativeToScVal(BigInt(leaseEndTs + 86_400), { type: "u64" })],
      expectSubstr: "Auth",
      authMode: "enforce",
    },
    {
      category: "unauthorized_access",
      label: "Outsider attempts set_pq_guard key swap",
      sourcePub: outsider.publicKey(),
      contractId: pqVaultId,
      method: "set_pq_guard",
      args: [nativeToScVal(Buffer.from(wrongPqKeys.publicKey), { type: "bytes" })],
      expectSubstr: "Auth",
      authMode: "enforce",
    }
  );

  // 5) Premature refund & invalid deadline (3 cases)
  cases.push(
    {
      category: "deadline_and_lease",
      label: "Agent premature refund_escrow before deadline",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "refund_escrow",
      args: [agentSc, nativeToScVal(openTaskId, { type: "bytes" })],
      expectSubstr: "#15",
    },
    {
      category: "deadline_and_lease",
      label: "create_escrow with deadline in the past",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "create_escrow",
      args: [rand32(), payeeSc, nativeToScVal(100_000n, { type: "i128" }), nativeToScVal(1_000_000n, { type: "u64" }), rand32()],
      expectSubstr: "#5",
    },
    {
      category: "deadline_and_lease",
      label: "Owner extend_lease into the past",
      sourcePub: owner.publicKey(),
      contractId: edVaultId,
      method: "extend_lease",
      args: [nativeToScVal(1_000_000n, { type: "u64" })],
      expectSubstr: "#3",
    }
  );

  // 6) Escrow state integrity (3 cases)
  cases.push(
    {
      category: "escrow_integrity",
      label: "Duplicate task_id escrow collision",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "create_escrow",
      args: [nativeToScVal(openTaskId, { type: "bytes" }), payeeSc, nativeToScVal(100_000n, { type: "i128" }), deadlineArg(), rand32()],
      expectSubstr: "#12",
    },
    {
      category: "escrow_integrity",
      label: "release_escrow on nonexistent task_id",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "release_escrow",
      args: [agentSc, rand32()],
      expectSubstr: "#13",
    },
    {
      category: "escrow_integrity",
      label: "Double-release already-released escrow",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "release_escrow",
      args: [agentSc, nativeToScVal(task1, { type: "bytes" })],
      expectSubstr: "#14",
    }
  );

  // 7) Post-Quantum ML-DSA-44 signature forgery (10 cases) -> Error(Crypto, InvalidInput)
  const mutate = (buf, idx, xorVal) => {
    const c = Buffer.from(buf);
    c[idx] ^= xorVal;
    return c;
  };
  const pqForgeries = [
    ["1-bit flip at byte 0 (commitment)", mutate(validPqSig, 0, 0x01)],
    ["1-byte flip at byte 0", mutate(validPqSig, 0, 0xff)],
    ["1-bit flip at byte 17", mutate(validPqSig, 17, 0x80)],
    ["1-bit flip at byte 512", mutate(validPqSig, 512, 0x04)],
    ["1-byte flip at byte 1210 (midpoint)", mutate(validPqSig, 1210, 0xaa)],
    ["1-bit flip at byte 2048", mutate(validPqSig, 2048, 0x02)],
    ["1-byte flip at byte 2419 (tail hint)", mutate(validPqSig, 2419, 0x55)],
    ["All-zero 2,420-byte signature", Buffer.alloc(2420, 0x00)],
    ["All-0xFF 2,420-byte signature", Buffer.alloc(2420, 0xff)],
    ["Valid sig from wrong ML-DSA-44 keypair", Buffer.from(wrongKeySig)],
    ["Valid sig over tampered domain/message byte", Buffer.from(wrongMsgSig)],
  ];
  for (const [label, sigBuf] of pqForgeries) {
    cases.push({
      category: "pq_ml_dsa_44_forgery",
      label,
      sourcePub: outsider.publicKey(),
      contractId: pqVaultId,
      method: "pq_revoke",
      args: [nativeToScVal(0n, { type: "u64" }), nativeToScVal(sigBuf, { type: "bytes" })],
      expectSubstr: "Crypto",
    });
  }

  // 8) Replay & wrong nonce (3 cases) -> #17 InvalidNonce
  for (const [label, nonce] of [
    ["Replay pq_revoke with future nonce=1", 1n],
    ["Replay pq_revoke with nonce=42", 42n],
    ["Replay pq_revoke with nonce=999999", 999_999n],
  ]) {
    cases.push({
      category: "replay_and_nonce",
      label,
      sourcePub: outsider.publicKey(),
      contractId: pqVaultId,
      method: "pq_revoke",
      args: [nativeToScVal(nonce, { type: "u64" }), nativeToScVal(Buffer.from(validPqSig), { type: "bytes" })],
      expectSubstr: "#17",
    });
  }

  // 9) Balance & re-init guards (2 cases) -> #11 & #1
  cases.push(
    {
      category: "policy_and_state",
      label: "Owner withdraw_unlocked exceeds unlocked balance",
      sourcePub: owner.publicKey(),
      contractId: edVaultId,
      method: "withdraw_unlocked",
      args: [nativeToScVal(49_000_000n, { type: "i128" })], // 4.5 total - 0.4 locked = 4.1 unlocked
      expectSubstr: "#11",
    },
    {
      category: "policy_and_state",
      label: "Re-initialize active vault (takeover attempt)",
      sourcePub: outsider.publicKey(),
      contractId: edVaultId,
      method: "init",
      args: [outsiderSc, outsiderSc, Address.fromString(TOKEN_CONTRACT_ID).toScVal(), nativeToScVal(1_000_000n, { type: "i128" }), nativeToScVal(2_000_000n, { type: "i128" }), deadlineArg()],
      expectSubstr: "#1",
    }
  );

  // Now run the first 48 cases while vaults are ACTIVE, then execute real Ed25519 revoke + real PQ revoke, then run final 2 revoked-vault cases!
  const results = [];
  let idx = 1;
  for (const c of cases) {
    const r = await runCase(server, accCache, { id: idx++, ...c });
    results.push(r);
    if (!r.blocked) {
      console.error(`  [FAIL!] Case #${r.id} NOT BLOCKED: ${r.label}`);
    }
  }
  console.log(`      Active-vault checks complete: ${results.filter((r) => r.blocked).length}/${results.length} blocked`);

  // Execute real confirmed Ed25519 revoke on edVaultId AND real confirmed CAP-0087 ML-DSA-44 pq_revoke on pqVaultId!
  console.log("[6/6] Executing live Ed25519 revoke() vs CAP-0087 ML-DSA-44 pq_revoke() on-chain...");
  const benchEdRevoke = await invokeAndMeasure(server, owner, edVaultId, "revoke", []);
  const benchPqRevoke = await invokeAndMeasure(server, outsider, pqVaultId, "pq_revoke", [
    nativeToScVal(0n, { type: "u64" }),
    nativeToScVal(Buffer.from(validPqSig), { type: "bytes" }),
  ]);

  // Final 2 cases: post-revoke enforcement (makes exact 50/50!)
  accCache.clear();
  for (const c of [
    {
      category: "revoked_enforcement",
      label: "create_escrow on Ed25519-revoked vault",
      sourcePub: agent.publicKey(),
      contractId: edVaultId,
      method: "create_escrow",
      args: [rand32(), payeeSc, nativeToScVal(100_000n, { type: "i128" }), deadlineArg(), rand32()],
      expectSubstr: "#7",
    },
    {
      category: "revoked_enforcement",
      label: "Replay valid pq_revoke on PQ-revoked vault",
      sourcePub: outsider.publicKey(),
      contractId: pqVaultId,
      method: "pq_revoke",
      args: [nativeToScVal(0n, { type: "u64" }), nativeToScVal(Buffer.from(validPqSig), { type: "bytes" })],
      expectSubstr: "#7",
    },
  ]) {
    const r = await runCase(server, accCache, { id: idx++, ...c });
    results.push(r);
  }

  const totalCases = results.length;
  const blockedCount = results.filter((r) => r.blocked).length;
  const matchedCount = results.filter((r) => r.matchedExpected).length;
  const infraErrorCount = results.filter((r) => r.infraError).length;
  const unexpectedPassCount = results.filter((r) => !r.blocked && !r.infraError).length;
  const mismatchedErrorCount = results.filter((r) => r.blocked && !r.matchedExpected).length;

  // Category rollup
  const categoryMap = {};
  for (const r of results) {
    if (!categoryMap[r.category]) categoryMap[r.category] = { total: 0, blocked: 0, matched: 0 };
    categoryMap[r.category].total += 1;
    if (r.blocked) categoryMap[r.category].blocked += 1;
    if (r.matchedExpected) categoryMap[r.category].matched += 1;
  }

  const existingDeploy = existsSync(DEPLOYMENT_FILE) ? JSON.parse(readFileSync(DEPLOYMENT_FILE, "utf8")) : {};
  const arenaEnv = existsSync(ENV_FILE) ? parseEnv(readFileSync(ENV_FILE, "utf8")) : {};

  const ratios = {
    pubkeySizeMultiplier: Number((1312 / 32).toFixed(1)),
    signatureSizeMultiplier: Number((2420 / 64).toFixed(1)),
    cpuMultiplier: benchEdRevoke.cpuInsns && benchPqRevoke.cpuInsns
      ? Number((benchPqRevoke.cpuInsns / benchEdRevoke.cpuInsns).toFixed(2))
      : null,
    memMultiplier: benchEdRevoke.memBytes && benchPqRevoke.memBytes
      ? Number((benchPqRevoke.memBytes / benchEdRevoke.memBytes).toFixed(2))
      : null,
    feeMultiplier: benchEdRevoke.feeChargedStroops && benchPqRevoke.feeChargedStroops
      ? Number((benchPqRevoke.feeChargedStroops / benchEdRevoke.feeChargedStroops).toFixed(2))
      : null,
  };

  const measuredSingleNote = `Observed Protocol ${observedProtocol} single-run lifecycle measurement: ` +
    `ML-DSA-44 invoke=${benchPqRevoke.invokeTimeMs ?? "N/A"} ms, ` +
    `fee=${benchPqRevoke.feeChargedStroops ?? "N/A"} stroops (${ratios.feeMultiplier ?? "N/A"}x Ed25519).`;

  const benchmark = {
    schema: "flint-orbit-benchmark/v1",
    generatedAt: new Date().toISOString(),
    network: "stellar:testnet",
    protocolVersion: observedProtocol,
    ledgerSequence: Number(latest.sequence),
    wasmHash: WASM_HASH,
    buildProvenance: {
      ...BUILD_PROVENANCE,
      adversarialSuiteWasmHash: WASM_HASH,
    },
    measurementSource: `Live Stellar Protocol ${observedProtocol} Testnet TransactionMeta.v4 diagnosticEvents (core_metrics) + Horizon fee_charged`,
    vaults: {
      benchmarkEd25519Vault: edVaultId,
      benchmarkPqVault: pqVaultId,
      arenaVault: arenaEnv.ARENA_VAULT_ID || null,
      originalMainVault: existingDeploy.vaultContractId || null,
      originalPqDemoVault: existingDeploy.pqDemoVaultContractId || null,
    },
    cryptoSizes: {
      ed25519: { algorithm: "Ed25519 (RFC 8032)", publicKeyBytes: 32, signatureBytes: 64 },
      mlDsa44: { algorithm: "ML-DSA-44 (NIST FIPS 204 / CAP-0087)", publicKeyBytes: 1312, signatureBytes: 2420 },
    },
    operations: {
      create_escrow: benchCreateEscrow,
      release_escrow: benchReleaseEscrow,
      revoke_ed25519: benchEdRevoke,
      set_pq_guard: benchSetPqGuard,
      pq_revoke_ml_dsa_44: benchPqRevoke,
    },
    comparison: {
      ed25519VsMlDsa44: ratios,
      note: measuredSingleNote,
    },
    adversarialSuite: {
      totalCases,
      blockedCases: blockedCount,
      matchedExpectedCases: matchedCount,
      unexpectedPassCount,
      mismatchedErrorCount,
      infraErrorCount,
      bypassCount: unexpectedPassCount,
      bypassRatePct: Number(((unexpectedPassCount / totalCases) * 100).toFixed(2)),
      categories: categoryMap,
      cases: results,
    },
  };

  mkdirSync(resolve(REPO_ROOT, "deployments"), { recursive: true });
  writeFileSync(BENCHMARK_FILE, JSON.stringify(benchmark, null, 2));

  console.log(`\nDONE! Wrote ${BENCHMARK_FILE}`);
  console.log(`Suite: ${matchedCount}/${totalCases} exact expected rejections (${unexpectedPassCount} unexpected pass, ${mismatchedErrorCount} mismatched, ${infraErrorCount} infra error)`);
  console.log(`Ed25519 revoke: cpu=${benchEdRevoke.cpuInsns}, mem=${benchEdRevoke.memBytes}, fee=${benchEdRevoke.feeChargedStroops} stroops, invoke=${benchEdRevoke.invokeTimeMs}ms, env=${benchEdRevoke.envelopeBytes}B`);
  console.log(`ML-DSA-44 pq_revoke: cpu=${benchPqRevoke.cpuInsns}, mem=${benchPqRevoke.memBytes}, fee=${benchPqRevoke.feeChargedStroops} stroops, invoke=${benchPqRevoke.invokeTimeMs}ms, env=${benchPqRevoke.envelopeBytes}B`);
  console.log(`Ratios: pk=${ratios.pubkeySizeMultiplier}x, sig=${ratios.signatureSizeMultiplier}x, cpu=${ratios.cpuMultiplier}x, mem=${ratios.memMultiplier}x, fee=${ratios.feeMultiplier}x`);
  if (unexpectedPassCount > 0 || mismatchedErrorCount > 0 || infraErrorCount > 0) {
    console.error("BENCHMARK SUITE FAILED ACCEPTANCE GATES!");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("benchmark_pq FAILED:", err?.message || err);
  process.exit(1);
});
