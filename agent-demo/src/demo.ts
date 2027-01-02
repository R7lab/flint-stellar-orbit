import { Keypair } from "@stellar/stellar-sdk";
import { CONFIG, contractExplorerUrl, loadDeployment } from "./config.js";
import { createX402Server } from "./server.js";
import { runAutonomousAgent } from "./agent.js";
import {
  addressToScVal,
  fundWithFriendbot,
  i128ToScVal,
  invokeContractTx,
  makeRpcServer,
  simulateRead,
  u64ToScVal,
} from "./stellar.js";

/**
 * Single-command reproducible judge demo (`npm run demo`).
 * - Starts a local x402 HTTP 402 Resource Server.
 * - Uses a fresh Friendbot-funded Testnet demo vault (OR your own AGENT_SECRET + VAULT_CONTRACT_ID if provided).
 * - Executes: HTTP 402 -> on-chain can_spend() -> create_escrow() -> verified HTTP 200 -> release_escrow().
 */
async function main() {
  const deployment = loadDeployment();
  const rpcServer = makeRpcServer();

  let vaultId = process.env.VAULT_CONTRACT_ID;
  let agentKeypair: Keypair;
  let payeePublicKey = process.env.PAYEE_PUBLIC_KEY;

  if (vaultId && process.env.AGENT_SECRET && payeePublicKey) {
    agentKeypair = Keypair.fromSecret(process.env.AGENT_SECRET);
    console.log(`[demo] Using configured vault ${vaultId}`);
  } else {
    if (!deployment?.wasmHash) {
      throw new Error("deployments/testnet.json missing wasmHash. Run deploy-testnet first.");
    }
    console.log("[demo] Zero-config mode: creating ephemeral Testnet-only demo accounts via Friendbot...");
    const owner = Keypair.random();
    const agent = Keypair.random();
    const payee = Keypair.random();
    await Promise.all([
      fundWithFriendbot(owner.publicKey()),
      fundWithFriendbot(agent.publicKey()),
      fundWithFriendbot(payee.publicKey()),
    ]);

    // Deploy a fresh AgentVault instance from the already-uploaded Protocol 30 WASM hash via stellar CLI.
    const { execFileSync } = await import("node:child_process");
    const deployOut = execFileSync(
      "stellar",
      [
        "contract",
        "deploy",
        "--wasm-hash",
        deployment.wasmHash,
        "--network",
        "testnet",
      ],
      {
        encoding: "utf8",
        env: { ...process.env, STELLAR_ACCOUNT: owner.secret() },
      }
    ).trim();
    vaultId = deployOut.split(/\s+/).pop()!;
    console.log(`[demo] Deployed ephemeral vault: ${vaultId}`);

    const leaseEnd = Math.floor(Date.now() / 1000) + 3600;
    await invokeContractTx(rpcServer, owner, vaultId, "init", [
      addressToScVal(owner.publicKey()),
      addressToScVal(agent.publicKey()),
      addressToScVal(CONFIG.tokenContractId),
      i128ToScVal(5_000_000n), // 0.5 XLM per-tx cap
      i128ToScVal(20_000_000n), // 2.0 XLM daily cap
      u64ToScVal(leaseEnd),
    ]);
    await invokeContractTx(rpcServer, owner, vaultId, "deposit", [
      addressToScVal(owner.publicKey()),
      i128ToScVal(10_000_000n), // 1.0 XLM
    ]);

    agentKeypair = agent;
    payeePublicKey = payee.publicKey();
  }

  const port = CONFIG.serverPort;
  const server = createX402Server({
    port,
    vaultContractId: vaultId,
    payeePublicKey,
    priceStroops: CONFIG.priceStroops,
  });

  await new Promise<void>((resolve) => server.listen(port, resolve));
  console.log(`[demo] x402 server listening at http://127.0.0.1:${port}/api/oracle/risk-score`);

  try {
    const result = await runAutonomousAgent({
      serverUrl: `http://127.0.0.1:${port}/api/oracle/risk-score`,
      agentKeypair,
      vaultContractId: vaultId,
    });

    const balances = await simulateRead<{ total: bigint; locked: bigint; unlocked: bigint }>(
      rpcServer,
      agentKeypair.publicKey(),
      vaultId,
      "get_balances"
    );

    console.log("\n=== FLINT ORBIT x402 LIVE TESTNET DEMO COMPLETE ===");
    console.log(`Vault Contract : ${vaultId}`);
    console.log(`Explorer       : ${contractExplorerUrl(vaultId)}`);
    console.log(`Step 1 (402)   : HTTP ${result.httpInitialStatus} Payment Required`);
    console.log(`Step 2 (Policy): can_spend() => ${result.canSpendBefore}`);
    console.log(`Step 3 (Lock)  : create_escrow -> ${result.createEscrowExplorer}`);
    console.log(`Step 4 (200)   : HTTP ${result.httpFinalStatus} Verified Payload Received`);
    console.log(`Step 5 (Pay)   : release_escrow -> ${result.releaseEscrowExplorer}`);
    console.log(`Final Vault    : total=${balances.total} locked=${balances.locked} unlocked=${balances.unlocked} stroops`);
    console.log(`Oracle Payload : ${JSON.stringify(result.payload)}`);
  } finally {
    server.close();
  }
}

main().catch((err) => {
  console.error("[demo] FAILED:", err);
  process.exit(1);
});
