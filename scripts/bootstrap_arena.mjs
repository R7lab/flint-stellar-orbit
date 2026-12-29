#!/usr/bin/env node
/**
 * Bootstrap dedicated Stellar TESTNET-ONLY Arena Vault for Flint Orbit (`r7ai.xyz/orbit`).
 * - Generates isolated Testnet keypairs in `.local/testnet_arena.env` (chmod 0600, gitignored).
 * - Funds ONLY via Stellar Friendbot.
 * - Deploys an active AgentVault from the already-uploaded Protocol 30 WASM hash
 *   with a live ML-DSA-44 PQ guard configured AND a sentinel open escrow for
 *   real on-chain `DeadlineNotReached` (#15) attack simulations.
 *
 * NEVER prints secret keys or seeds to stdout/logs.
 */
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const LOCAL_DIR = resolve(REPO_ROOT, ".local");
const ENV_FILE = resolve(LOCAL_DIR, "testnet_arena.env");
const DEPLOY_FILE = resolve(REPO_ROOT, "deployments/testnet.json");

const {
  Address,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
} = await import("../agent-demo/node_modules/@stellar/stellar-sdk/lib/esm/index.js");
const { ml_dsa44 } = await import("../agent-demo/node_modules/@noble/post-quantum/ml-dsa.js");

const RPC_URL = "https://soroban-testnet.stellar.org";
const FRIENDBOT_URL = "https://friendbot.stellar.org";
const TOKEN_CONTRACT_ID = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const STELLAR_BIN = existsSync("/home/factory/.local/bin/stellar")
  ? "/home/factory/.local/bin/stellar"
  : "stellar";

function resolveWasmHash(existingEnv) {
  const cli = process.argv.find((a) => a.startsWith("--wasm-hash="));
  if (cli) return cli.slice("--wasm-hash=".length).trim();
  if (process.env.WASM_HASH) return process.env.WASM_HASH.trim();
  if (existsSync(DEPLOY_FILE)) {
    const dep = JSON.parse(readFileSync(DEPLOY_FILE, "utf8"));
    if (dep.wasmHash) return dep.wasmHash.trim();
  }
  if (existingEnv?.WASM_HASH) return existingEnv.WASM_HASH.trim();
  throw new Error("Missing WASM_HASH: pass --wasm-hash=<sha256> or set deployments/testnet.json wasmHash");
}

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

function writeEnv(obj) {
  mkdirSync(LOCAL_DIR, { recursive: true, mode: 0o700 });
  const lines = [
    "# Dedicated Stellar TESTNET-ONLY keys for Flint Orbit Arena (chmod 0600, gitignored)",
    "# NEVER use these keys on mainnet.",
    ...Object.entries(obj).map(([k, v]) => `${k}=${v}`),
    "",
  ];
  writeFileSync(ENV_FILE, lines.join("\n"), { mode: 0o600 });
  chmodSync(ENV_FILE, 0o600);
}

async function fund(pub) {
  const check = await fetch(`https://horizon-testnet.stellar.org/accounts/${encodeURIComponent(pub)}`);
  if (check.ok) return;
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(pub)}`);
  if (!res.ok) {
    const body = await res.text();
    if (body.includes("createAccountAlreadyExist") || body.toLowerCase().includes("already")) return;
    throw new Error(`Friendbot failed for ${pub}: ${res.status}`);
  }
}

async function invokeTx(server, signer, contractId, method, args = []) {
  const acc = await server.getAccount(signer.publicKey());
  const contract = new Contract(contractId);
  const rawTx = new TransactionBuilder(acc, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(rawTx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed for ${method}: ${sim.error}`);
  }
  const prepared = rpc.assembleTransaction(rawTx, sim).build();
  prepared.sign(signer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`sendTransaction failed for ${method}`);
  }
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const st = await server.getTransaction(sent.hash);
    if (st.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      return { hash: sent.hash, result: st.returnValue ? scValToNative(st.returnValue) : undefined };
    }
    if (st.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Tx failed for ${method}: ${sent.hash}`);
    }
  }
  throw new Error(`Tx timeout for ${method}: ${sent.hash}`);
}

function deployFromWasmHash(ownerSecret, wasmHash) {
  const out = execFileSync(
    STELLAR_BIN,
    [
      "contract",
      "deploy",
      "--wasm-hash",
      wasmHash,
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

async function main() {
  const existing = existsSync(ENV_FILE) ? parseEnv(readFileSync(ENV_FILE, "utf8")) : {};
  const forceRedeploy = process.argv.includes("--redeploy");

  if (existing.ARENA_VAULT_ID && existing.SENTINEL_TASK_ID_HEX && !forceRedeploy) {
    console.log(`Arena already bootstrapped: vault=${existing.ARENA_VAULT_ID}`);
    return;
  }

  const wasmHash = resolveWasmHash(existing);
  const env = {
    ARENA_OWNER_SECRET: existing.ARENA_OWNER_SECRET || Keypair.random().secret(),
    ARENA_AGENT_SECRET: existing.ARENA_AGENT_SECRET || Keypair.random().secret(),
    ARENA_PAYEE_SECRET: existing.ARENA_PAYEE_SECRET || Keypair.random().secret(),
    ARENA_OUTSIDER_SECRET: existing.ARENA_OUTSIDER_SECRET || Keypair.random().secret(),
    ARENA_PQ_SEED_HEX: existing.ARENA_PQ_SEED_HEX || randomBytes(32).toString("hex"),
    STELLAR_RPC_URL: RPC_URL,
    TOKEN_CONTRACT_ID,
    WASM_HASH: wasmHash,
    PQC_PROBE_BASE_URL: "http://127.0.0.1:8787",
    PORT: "8795",
    ...(existing.ARENA_VAULT_ID && forceRedeploy
      ? { PREVIOUS_ARENA_VAULT_ID: existing.ARENA_VAULT_ID }
      : existing.PREVIOUS_ARENA_VAULT_ID
        ? { PREVIOUS_ARENA_VAULT_ID: existing.PREVIOUS_ARENA_VAULT_ID }
        : {}),
  };
  writeEnv(env);

  const owner = Keypair.fromSecret(env.ARENA_OWNER_SECRET);
  const agent = Keypair.fromSecret(env.ARENA_AGENT_SECRET);
  const payee = Keypair.fromSecret(env.ARENA_PAYEE_SECRET);
  const outsider = Keypair.fromSecret(env.ARENA_OUTSIDER_SECRET);
  const pqSeed = new Uint8Array(Buffer.from(env.ARENA_PQ_SEED_HEX, "hex"));

  console.log("[1/5] Funding dedicated TESTNET-ONLY arena accounts via Friendbot...");
  console.log(`      owner=${owner.publicKey()}`);
  console.log(`      agent=${agent.publicKey()}`);
  console.log(`      payee=${payee.publicKey()}`);
  console.log(`      outsider=${outsider.publicKey()}`);
  await Promise.all([
    fund(owner.publicKey()),
    fund(agent.publicKey()),
    fund(payee.publicKey()),
    fund(outsider.publicKey()),
  ]);

  const server = new rpc.Server(RPC_URL, { allowHttp: false });

  console.log("[2/5] Deploying active Arena AgentVault from uploaded WASM hash...");
  console.log(`      wasmHash=${wasmHash}`);
  const vaultId = deployFromWasmHash(env.ARENA_OWNER_SECRET, wasmHash);
  console.log(`      arenaVaultId=${vaultId}`);

  // 0.5 XLM per-tx cap, 50 XLM daily cap (so interactive live-x402 judges never hit cap), 180-day lease
  const perTxCap = 5_000_000n;
  const dailyCap = 500_000_000n;
  const depositAmt = 1_000_000_000n; // 100 XLM testnet
  const leaseEndTs = Math.floor(Date.now() / 1000) + 180 * 86_400;

  console.log("[3/5] Initializing Arena Vault & depositing 100 Testnet XLM...");
  const initTx = await invokeTx(server, owner, vaultId, "init", [
    Address.fromString(owner.publicKey()).toScVal(),
    Address.fromString(agent.publicKey()).toScVal(),
    Address.fromString(TOKEN_CONTRACT_ID).toScVal(),
    nativeToScVal(perTxCap, { type: "i128" }),
    nativeToScVal(dailyCap, { type: "i128" }),
    nativeToScVal(BigInt(leaseEndTs), { type: "u64" }),
  ]);
  const depTx = await invokeTx(server, owner, vaultId, "deposit", [
    Address.fromString(owner.publicKey()).toScVal(),
    nativeToScVal(depositAmt, { type: "i128" }),
  ]);

  console.log("[4/5] Registering CAP-0087 FIPS 204 ML-DSA-44 public key (1,312 bytes)...");
  const pqKeys = ml_dsa44.keygen(pqSeed);
  const pqTx = await invokeTx(server, owner, vaultId, "set_pq_guard", [
    nativeToScVal(Buffer.from(pqKeys.publicKey), { type: "bytes" }),
  ]);

  console.log("[5/5] Creating 0.01 XLM sentinel open escrow (for live premature_refund #15 proof)...");
  const sentinelTaskId = randomBytes(32);
  const sentinelSpecHash = randomBytes(32);
  const sentinelDeadline = Math.floor(Date.now() / 1000) + 90 * 86_400;
  const sentTx = await invokeTx(server, agent, vaultId, "create_escrow", [
    nativeToScVal(sentinelTaskId, { type: "bytes" }),
    Address.fromString(payee.publicKey()).toScVal(),
    nativeToScVal(100_000n, { type: "i128" }), // 0.01 XLM
    nativeToScVal(BigInt(sentinelDeadline), { type: "u64" }),
    nativeToScVal(sentinelSpecHash, { type: "bytes" }),
  ]);

  env.ARENA_VAULT_ID = vaultId;
  env.ARENA_OWNER_PUBLIC = owner.publicKey();
  env.ARENA_AGENT_PUBLIC = agent.publicKey();
  env.ARENA_PAYEE_PUBLIC = payee.publicKey();
  env.ARENA_OUTSIDER_PUBLIC = outsider.publicKey();
  env.SENTINEL_TASK_ID_HEX = sentinelTaskId.toString("hex");
  env.ARENA_PER_TX_CAP_STROOPS = perTxCap.toString();
  env.ARENA_DAILY_CAP_STROOPS = dailyCap.toString();
  env.ARENA_INITIAL_DEPOSIT_STROOPS = depositAmt.toString();
  env.ARENA_LEASE_END_TS = String(leaseEndTs);
  env.ARENA_INIT_TX = initTx.hash;
  env.ARENA_DEPOSIT_TX = depTx.hash;
  env.ARENA_PQ_GUARD_TX = pqTx.hash;
  env.ARENA_SENTINEL_TX = sentTx.hash;
  writeEnv(env);

  console.log("DONE! Saved dedicated TESTNET-ONLY env to .local/testnet_arena.env (0600)");
  console.log(JSON.stringify({
    arenaVaultId: vaultId,
    initTx: initTx.hash,
    depositTx: depTx.hash,
    pqGuardTx: pqTx.hash,
    sentinelTx: sentTx.hash,
    sentinelTaskIdHex: sentinelTaskId.toString("hex"),
  }, null, 2));
}

main().catch((err) => {
  console.error("bootstrap_arena FAILED:", err?.message || err);
  process.exit(1);
});
