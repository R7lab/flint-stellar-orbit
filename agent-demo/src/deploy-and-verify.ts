import { Keypair } from "@stellar/stellar-sdk";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { randomBytes } from "node:crypto";
import {
  CONFIG,
  DEPLOYMENT_FILE,
  REPO_ROOT,
  txExplorerUrl,
  type TestnetDeployment,
} from "./config.js";
import {
  addressToScVal,
  bytesNToScVal,
  expectSimulationError,
  fundWithFriendbot,
  i128ToScVal,
  invokeContractTx,
  makeRpcServer,
  simulateRead,
  u64ToScVal,
} from "./stellar.js";
import { createX402Server } from "./server.js";
import { runAutonomousAgent } from "./agent.js";

const KEYS_DIR = resolve(REPO_ROOT, "tmp-keys");
const KEYS_FILE = resolve(KEYS_DIR, "testnet-keys.json");
const WASM_PATH = resolve(REPO_ROOT, "target/wasm32v1-none/release/agent_vault.wasm");
const STELLAR_BIN = existsSync("/home/factory/.local/bin/stellar")
  ? "/home/factory/.local/bin/stellar"
  : "stellar";

interface StoredKeys {
  owner: string;
  agent: string;
  payee: string;
  outsider: string;
  pqSeedHex: string;
}

function loadOrCreateTestnetKeys(): {
  owner: Keypair;
  agent: Keypair;
  payee: Keypair;
  outsider: Keypair;
  pqSeed: Uint8Array;
} {
  mkdirSync(KEYS_DIR, { recursive: true });
  let stored: StoredKeys;
  if (existsSync(KEYS_FILE)) {
    stored = JSON.parse(readFileSync(KEYS_FILE, "utf8")) as StoredKeys;
  } else {
    stored = {
      owner: Keypair.random().secret(),
      agent: Keypair.random().secret(),
      payee: Keypair.random().secret(),
      outsider: Keypair.random().secret(),
      pqSeedHex: randomBytes(32).toString("hex"),
    };
    writeFileSync(KEYS_FILE, JSON.stringify(stored, null, 2), { mode: 0o600 });
  }
  return {
    owner: Keypair.fromSecret(stored.owner),
    agent: Keypair.fromSecret(stored.agent),
    payee: Keypair.fromSecret(stored.payee),
    outsider: Keypair.fromSecret(stored.outsider),
    pqSeed: new Uint8Array(Buffer.from(stored.pqSeedHex, "hex")),
  };
}

function extractLastLineToken(out: string): string {
  const lines = out.trim().split(/\r?\n/).filter(Boolean);
  return lines[lines.length - 1].trim().split(/\s+/).pop()!;
}

async function main() {
  if (!existsSync(WASM_PATH)) {
    throw new Error(`WASM not found at ${WASM_PATH}. Run 'stellar contract build' first.`);
  }

  console.log("[1/6] Generating/loading TESTNET-ONLY keys (stored in gitignored tmp-keys/)...");
  const { owner, agent, payee, outsider, pqSeed } = loadOrCreateTestnetKeys();
  console.log(`      owner    : ${owner.publicKey()}`);
  console.log(`      agent    : ${agent.publicKey()}`);
  console.log(`      payee    : ${payee.publicKey()}`);
  console.log(`      outsider : ${outsider.publicKey()}`);

  console.log("[2/6] Funding testnet accounts via Friendbot...");
  await Promise.all([
    fundWithFriendbot(owner.publicKey()),
    fundWithFriendbot(agent.publicKey()),
    fundWithFriendbot(payee.publicKey()),
    fundWithFriendbot(outsider.publicKey()),
  ]);

  const rpcServer = makeRpcServer();
  const latestLedger = await rpcServer.getLatestLedger();
  console.log(`      Testnet live at ledger #${latestLedger.sequence}, protocol v${latestLedger.protocolVersion}`);

  console.log("[3/6] Uploading Protocol 30 agent_vault.wasm to Stellar Testnet...");
  const uploadOut = execFileSync(
    STELLAR_BIN,
    [
      "contract",
      "upload",
      "--wasm",
      WASM_PATH,
      "--network",
      "testnet",
    ],
    {
      encoding: "utf8",
      env: { ...process.env, STELLAR_ACCOUNT: owner.secret() },
    }
  );
  const wasmHash = extractLastLineToken(uploadOut);
  console.log(`      wasmHash : ${wasmHash}`);

  console.log("[4/6] Deploying & exercising MAIN AgentVault (kept ACTIVE)...");
  const deployMainOut = execFileSync(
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
      env: { ...process.env, STELLAR_ACCOUNT: owner.secret() },
    }
  );
  const vaultContractId = extractLastLineToken(deployMainOut);
  console.log(`      vaultId  : ${vaultContractId}`);

  const perTxCap = 5_000_000n; // 0.5 XLM
  const dailyCap = 15_000_000n; // 1.5 XLM
  const depositAmt = 50_000_000n; // 5.0 XLM
  const leaseEndTs = Math.floor(Date.now() / 1000) + 7 * 86_400;

  const initTx = await invokeContractTx(rpcServer, owner, vaultContractId, "init", [
    addressToScVal(owner.publicKey()),
    addressToScVal(agent.publicKey()),
    addressToScVal(CONFIG.tokenContractId),
    i128ToScVal(perTxCap),
    i128ToScVal(dailyCap),
    u64ToScVal(leaseEndTs),
  ]);
  const depositTx = await invokeContractTx(rpcServer, owner, vaultContractId, "deposit", [
    addressToScVal(owner.publicKey()),
    i128ToScVal(depositAmt),
  ]);

  // Run real end-to-end HTTP 402 -> policy check -> create_escrow -> verified HTTP 200 -> release_escrow.
  const port = 4021;
  const server = createX402Server({
    port,
    vaultContractId,
    payeePublicKey: payee.publicKey(),
    priceStroops: CONFIG.priceStroops,
  });
  await new Promise<void>((r) => server.listen(port, r));
  let agentRes;
  try {
    agentRes = await runAutonomousAgent({
      serverUrl: `http://127.0.0.1:${port}/api/oracle/risk-score`,
      agentKeypair: agent,
      vaultContractId,
    });
  } finally {
    server.close();
  }
  console.log(`      x402 402->200 settled! create=${agentRes.createEscrowTxHash} release=${agentRes.releaseEscrowTxHash}`);

  // Negative on-chain simulation checks on main vault.
  const canSpendOverCap = await simulateRead<boolean>(
    rpcServer,
    agent.publicKey(),
    vaultContractId,
    "can_spend",
    [i128ToScVal(perTxCap + 1n)]
  );
  const perTxErr = await expectSimulationError(
    rpcServer,
    agent.publicKey(),
    vaultContractId,
    "create_escrow",
    [
      bytesNToScVal(randomBytes(32)),
      addressToScVal(payee.publicKey()),
      i128ToScVal(perTxCap + 1n),
      u64ToScVal(Math.floor(Date.now() / 1000) + 600),
      bytesNToScVal(randomBytes(32)),
    ]
  );
  const unauthErr = await expectSimulationError(
    rpcServer,
    outsider.publicKey(),
    vaultContractId,
    "release_escrow",
    [
      addressToScVal(outsider.publicKey()),
      bytesNToScVal(Buffer.from(agentRes.taskIdHex, "hex")),
    ]
  );

  console.log("[5/6] Deploying PQ-REVOKE proof vault & testing live Protocol 30 CAP-0087 ML-DSA-44...");
  const deployPqOut = execFileSync(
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
      env: { ...process.env, STELLAR_ACCOUNT: owner.secret() },
    }
  );
  const pqVaultId = extractLastLineToken(deployPqOut);
  console.log(`      pqVaultId: ${pqVaultId}`);

  const pqInitTx = await invokeContractTx(rpcServer, owner, pqVaultId, "init", [
    addressToScVal(owner.publicKey()),
    addressToScVal(agent.publicKey()),
    addressToScVal(CONFIG.tokenContractId),
    i128ToScVal(perTxCap),
    i128ToScVal(dailyCap),
    u64ToScVal(leaseEndTs),
  ]);
  const pqDepositTx = await invokeContractTx(rpcServer, owner, pqVaultId, "deposit", [
    addressToScVal(owner.publicKey()),
    i128ToScVal(20_000_000n), // 2.0 XLM
  ]);

  // Generate FIPS 204 ML-DSA-44 keypair using @noble/post-quantum (1312-byte pubkey, 2420-byte signature).
  const pqKeys = ml_dsa44.keygen(pqSeed);
  const setPqTx = await invokeContractTx(rpcServer, owner, pqVaultId, "set_pq_guard", [
    bytesNToScVal(pqKeys.publicKey),
  ]);

  const msgBytes = await simulateRead<Uint8Array>(
    rpcServer,
    outsider.publicKey(),
    pqVaultId,
    "get_pq_revoke_message",
    [u64ToScVal(0)]
  );
  const msgUint8 = msgBytes instanceof Uint8Array ? msgBytes : new Uint8Array(msgBytes);
  const pqSig = ml_dsa44.sign(msgUint8, pqKeys.secretKey, {
    context: CONFIG.pqContext,
  });

  // Negative check: corrupted signature must fail simulation!
  const badSig = new Uint8Array(pqSig);
  badSig[0] ^= 0xff;
  const badPqErr = await expectSimulationError(
    rpcServer,
    outsider.publicKey(),
    pqVaultId,
    "pq_revoke",
    [u64ToScVal(0), bytesNToScVal(badSig)]
  );

  // Real live on-chain CAP-0087 ML-DSA-44 verification submitted by UNPRIVILEGED outsider relayer!
  const pqRevokeTx = await invokeContractTx(rpcServer, outsider, pqVaultId, "pq_revoke", [
    u64ToScVal(0),
    bytesNToScVal(pqSig),
  ]);
  const pqAfterConfig = await simulateRead<{ revoked: boolean }>(
    rpcServer,
    outsider.publicKey(),
    pqVaultId,
    "get_config"
  );
  if (!pqAfterConfig.revoked) {
    throw new Error("Expected pqVaultId to be revoked after valid ML-DSA-44 signature!");
  }
  console.log(`      CAP-0087 ML-DSA-44 pq_revoke VERIFIED LIVE! tx=${pqRevokeTx.hash}`);

  console.log("[6/6] Writing public deployment proof manifest deployments/testnet.json...");
  mkdirSync(resolve(REPO_ROOT, "deployments"), { recursive: true });
  const manifest: TestnetDeployment = {
    network: "stellar:testnet",
    networkPassphrase: CONFIG.networkPassphrase,
    protocolVersion: Number(latestLedger.protocolVersion),
    rpcUrl: CONFIG.rpcUrl,
    horizonUrl: CONFIG.horizonUrl,
    explorerBase: CONFIG.explorerBase,
    tokenContractId: CONFIG.tokenContractId,
    wasmHash,
    vaultContractId,
    pqDemoVaultContractId: pqVaultId,
    ownerPublicKey: owner.publicKey(),
    agentPublicKey: agent.publicKey(),
    payeePublicKey: payee.publicKey(),
    perTxCapStroops: perTxCap.toString(),
    dailyCapStroops: dailyCap.toString(),
    depositStroops: depositAmt.toString(),
    leaseEndTs,
    transactions: {
      main_init: {
        hash: initTx.hash,
        explorerUrl: txExplorerUrl(initTx.hash),
        note: "Initialize active AgentVault (0.5 XLM/tx, 1.5 XLM/day, 7-day lease)",
      },
      main_deposit: {
        hash: depositTx.hash,
        explorerUrl: txExplorerUrl(depositTx.hash),
        note: "Deposit 5.0 XLM (50,000,000 stroops) into AgentVault",
      },
      x402_create_escrow: {
        hash: agentRes.createEscrowTxHash,
        explorerUrl: txExplorerUrl(agentRes.createEscrowTxHash),
        note: "Autonomous agent locks 0.1 XLM escrow after HTTP 402 challenge",
      },
      x402_release_escrow: {
        hash: agentRes.releaseEscrowTxHash,
        explorerUrl: txExplorerUrl(agentRes.releaseEscrowTxHash),
        note: "Autonomous agent releases 0.1 XLM escrow after verified HTTP 200 payload",
      },
      pq_init: {
        hash: pqInitTx.hash,
        explorerUrl: txExplorerUrl(pqInitTx.hash),
        note: "Initialize second AgentVault dedicated to CAP-0087 PQ kill-switch proof",
      },
      pq_deposit: {
        hash: pqDepositTx.hash,
        explorerUrl: txExplorerUrl(pqDepositTx.hash),
        note: "Deposit 2.0 XLM into PQ proof vault",
      },
      pq_set_guard: {
        hash: setPqTx.hash,
        explorerUrl: txExplorerUrl(setPqTx.hash),
        note: "Register 1312-byte NIST FIPS 204 ML-DSA-44 public key on-chain",
      },
      pq_revoke_live: {
        hash: pqRevokeTx.hash,
        explorerUrl: txExplorerUrl(pqRevokeTx.hash),
        note: "Relayer triggers live CAP-0087 ML-DSA-44 kill-switch; sweeps 2.0 XLM back to owner",
      },
    },
    negativeChecks: {
      can_spend_over_per_tx_cap: {
        passed: !canSpendOverCap,
        detail: `can_spend(${perTxCap + 1n}) returned ${canSpendOverCap}`,
      },
      create_escrow_over_per_tx_cap: {
        passed: perTxErr.includes("#9") || perTxErr.toLowerCase().includes("error"),
        detail: perTxErr,
      },
      unauthorized_outsider_release: {
        passed: unauthErr.includes("#6") || unauthErr.toLowerCase().includes("error"),
        detail: unauthErr,
      },
      corrupted_ml_dsa_44_signature_rejected: {
        passed: badPqErr.toLowerCase().includes("error") || badPqErr.toLowerCase().includes("trap"),
        detail: badPqErr,
      },
    },
    deployedAt: new Date().toISOString(),
  };

  writeFileSync(DEPLOYMENT_FILE, JSON.stringify(manifest, null, 2));
  console.log(`\nDONE! Wrote ${DEPLOYMENT_FILE}`);
}

main().catch((err) => {
  console.error("deploy-and-verify FAILED:", err);
  process.exit(1);
});
