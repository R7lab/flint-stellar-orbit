import http from "node:http";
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

function normalizeStatus(status: unknown): string {
  if (typeof status === "string") return status;
  if (Array.isArray(status) && status.length > 0) return String(status[0]);
  return String(status);
}

export interface X402ServerOptions {
  port?: number;
  vaultContractId?: string;
  payeePublicKey?: string;
  priceStroops?: bigint;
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

  const rpcServer = makeRpcServer();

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

      const taskIdBytes = Buffer.from(proof.taskIdHex, "hex");
      if (taskIdBytes.length !== 32) {
        throw new Error("Invalid taskIdHex length (expected 32 bytes)");
      }

      // Independently verify the escrow directly against live Stellar Testnet state!
      const record = await simulateRead<EscrowOnChain>(
        rpcServer,
        payeePublicKey,
        vaultContractId,
        "get_escrow",
        [bytesNToScVal(taskIdBytes)]
      );

      const status = normalizeStatus(record.status);
      if (record.payee !== payeePublicKey) {
        throw new Error(`Escrow payee mismatch: got ${record.payee}`);
      }
      if (BigInt(record.amount) < priceStroops) {
        throw new Error(
          `Escrow amount too low: got ${record.amount}, need ${priceStroops}`
        );
      }
      if (status !== "Open" && status !== "Released") {
        throw new Error(`Escrow status invalid for delivery: ${status}`);
      }

      // Also verify the submitted transaction exists & succeeded on Stellar Testnet.
      const txStatus = await rpcServer.getTransaction(proof.txHash);
      if (txStatus.status !== "SUCCESS") {
        throw new Error(`Transaction ${proof.txHash} status is ${txStatus.status}`);
      }

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          paidVia: "flint-orbit-agent-vault-x402",
          network: "stellar:testnet",
          verifiedEscrow: {
            vaultContractId,
            taskIdHex: proof.taskIdHex,
            txHash: proof.txHash,
            explorerUrl: txExplorerUrl(proof.txHash),
            amountStroops: BigInt(record.amount).toString(),
            status,
          },
          payload: {
            pair: "XLM/USDC",
            riskScore: 14,
            signal: "LOW_COUNTERPARTY_RISK",
            protocol: "Stellar Protocol 30 (Bell)",
            generatedAt: new Date().toISOString(),
          },
        })
      );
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
