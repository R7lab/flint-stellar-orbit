import { Networks } from "@stellar/stellar-sdk";
import { readFileSync, existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(__dirname, "../..");
export const DEPLOYMENT_FILE = resolve(REPO_ROOT, "deployments/testnet.json");

export interface TestnetDeployment {
  network: string;
  networkPassphrase: string;
  protocolVersion: number;
  rpcUrl: string;
  horizonUrl: string;
  explorerBase: string;
  tokenContractId: string;
  wasmHash: string;
  vaultContractId: string;
  pqDemoVaultContractId?: string;
  ownerPublicKey: string;
  agentPublicKey: string;
  payeePublicKey: string;
  perTxCapStroops: string;
  dailyCapStroops: string;
  depositStroops: string;
  leaseEndTs: number;
  transactions: Record<string, { hash: string; explorerUrl: string; note: string }>;
  negativeChecks: Record<string, { passed: boolean; detail: string }>;
  deployedAt: string;
}

export const CONFIG = {
  networkPassphrase:
    process.env.STELLAR_NETWORK_PASSPHRASE || Networks.TESTNET,
  rpcUrl: process.env.STELLAR_RPC_URL || "https://soroban-testnet.stellar.org",
  horizonUrl:
    process.env.STELLAR_HORIZON_URL || "https://horizon-testnet.stellar.org",
  friendbotUrl: "https://friendbot.stellar.org",
  tokenContractId:
    process.env.TOKEN_CONTRACT_ID ||
    "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
  explorerBase: "https://stellar.expert/explorer/testnet",
  serverPort: Number(process.env.X402_SERVER_PORT || 4020),
  priceStroops: BigInt(process.env.X402_PRICE_STROOPS || "1000000"), // 0.1 XLM
  pqContext: new TextEncoder().encode("flint-orbit-v1"),
};

export function loadDeployment(): TestnetDeployment | null {
  if (!existsSync(DEPLOYMENT_FILE)) return null;
  return JSON.parse(readFileSync(DEPLOYMENT_FILE, "utf8")) as TestnetDeployment;
}

export function txExplorerUrl(hash: string): string {
  return `${CONFIG.explorerBase}/tx/${hash}`;
}

export function contractExplorerUrl(id: string): string {
  return `${CONFIG.explorerBase}/contract/${id}`;
}
