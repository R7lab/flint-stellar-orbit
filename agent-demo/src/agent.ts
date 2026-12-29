import { Keypair } from "@stellar/stellar-sdk";
import { randomBytes } from "node:crypto";
import {
  addressToScVal,
  bytesNToScVal,
  i128ToScVal,
  invokeContractTx,
  makeRpcServer,
  sha256Bytes,
  simulateRead,
  u64ToScVal,
} from "./stellar.js";
import type { EscrowProofHeader, X402Requirement } from "./server.js";
import { txExplorerUrl } from "./config.js";

export interface AgentRunResult {
  httpInitialStatus: number;
  canSpendBefore: boolean;
  taskIdHex: string;
  createEscrowTxHash: string;
  createEscrowExplorer: string;
  httpFinalStatus: number;
  releaseEscrowTxHash: string;
  releaseEscrowExplorer: string;
  payload: unknown;
}

export async function runAutonomousAgent(params: {
  serverUrl: string;
  agentKeypair: Keypair;
  vaultContractId?: string;
}): Promise<AgentRunResult> {
  const rpcServer = makeRpcServer();

  // 1. Request protected resource -> expect HTTP 402 Payment Required.
  const firstRes = await fetch(params.serverUrl);
  if (firstRes.status !== 402) {
    throw new Error(`Expected HTTP 402, got ${firstRes.status}`);
  }
  const paymentReqHeader = firstRes.headers.get("payment-required");
  if (!paymentReqHeader) {
    throw new Error("Missing PAYMENT-REQUIRED header on 402 response");
  }
  const req = JSON.parse(
    Buffer.from(paymentReqHeader, "base64").toString("utf8")
  ) as X402Requirement;

  const vaultId = params.vaultContractId || req.vaultContractId;
  const amount = BigInt(req.amountStroops);

  // 2. Preflight policy check on-chain (respects per-tx cap, daily cap, lease clock, kill-switch!).
  const canSpend = await simulateRead<boolean>(
    rpcServer,
    params.agentKeypair.publicKey(),
    vaultId,
    "can_spend",
    [i128ToScVal(amount)]
  );
  if (!canSpend) {
    throw new Error(
      `AgentVault policy check refused spend of ${amount} stroops (cap, daily limit, lease, or kill-switch)`
    );
  }

  // 3. Create task escrow on Stellar Testnet inside AgentVault.
  const taskId = randomBytes(32);
  const specHash = sha256Bytes(`${req.resource}:${req.payTo}:${req.amountStroops}`);
  const deadlineTs = Math.floor(Date.now() / 1000) + 600;

  const created = await invokeContractTx(
    rpcServer,
    params.agentKeypair,
    vaultId,
    "create_escrow",
    [
      bytesNToScVal(taskId),
      addressToScVal(req.payTo),
      i128ToScVal(amount),
      u64ToScVal(deadlineTs),
      bytesNToScVal(specHash),
    ]
  );

  // 4. Replay HTTP request with verifiable on-chain escrow proof -> expect HTTP 200.
  const proof: EscrowProofHeader = {
    taskIdHex: taskId.toString("hex"),
    txHash: created.hash,
    vaultContractId: vaultId,
  };
  const proofHeader = Buffer.from(JSON.stringify(proof)).toString("base64");

  const paidRes = await fetch(params.serverUrl, {
    headers: { "X-PAYMENT-PROOF": proofHeader },
  });
  if (paidRes.status !== 200) {
    const errText = await paidRes.text();
    throw new Error(`Expected HTTP 200 after escrow proof, got ${paidRes.status}: ${errText}`);
  }
  const payload = await paidRes.json();

  // 5. Release escrow to payee upon verified HTTP 200 delivery.
  const released = await invokeContractTx(
    rpcServer,
    params.agentKeypair,
    vaultId,
    "release_escrow",
    [addressToScVal(params.agentKeypair.publicKey()), bytesNToScVal(taskId)]
  );

  return {
    httpInitialStatus: firstRes.status,
    canSpendBefore: canSpend,
    taskIdHex: taskId.toString("hex"),
    createEscrowTxHash: created.hash,
    createEscrowExplorer: txExplorerUrl(created.hash),
    httpFinalStatus: paidRes.status,
    releaseEscrowTxHash: released.hash,
    releaseEscrowExplorer: txExplorerUrl(released.hash),
    payload,
  };
}
