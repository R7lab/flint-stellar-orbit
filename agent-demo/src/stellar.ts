import {
  Address,
  Asset,
  Contract,
  Keypair,
  Memo,
  Operation,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { createHash } from "node:crypto";
import { CONFIG } from "./config.js";

export function makeRpcServer(): rpc.Server {
  return new rpc.Server(CONFIG.rpcUrl, { allowHttp: false });
}

export function sha256Bytes(input: string | Uint8Array): Buffer {
  return createHash("sha256").update(input).digest();
}

export function addressToScVal(addr: string): xdr.ScVal {
  return Address.fromString(addr).toScVal();
}

export function i128ToScVal(value: bigint): xdr.ScVal {
  return nativeToScVal(value, { type: "i128" });
}

export function u64ToScVal(value: bigint | number): xdr.ScVal {
  return nativeToScVal(BigInt(value), { type: "u64" });
}

export function bytesNToScVal(bytes: Uint8Array): xdr.ScVal {
  return nativeToScVal(Buffer.from(bytes), { type: "bytes" });
}

export async function fundWithFriendbot(publicKey: string): Promise<void> {
  const res = await fetch(
    `${CONFIG.friendbotUrl}?addr=${encodeURIComponent(publicKey)}`
  );
  if (!res.ok) {
    const body = await res.text();
    if (body.includes("createAccountAlreadyExist")) return;
    throw new Error(`Friendbot failed for ${publicKey}: ${res.status} ${body}`);
  }
}

export async function simulateRead<T = unknown>(
  server: rpc.Server,
  sourcePublicKey: string,
  contractId: string,
  method: string,
  args: xdr.ScVal[] = []
): Promise<T> {
  const account = await server.getAccount(sourcePublicKey);
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, {
    fee: "10000",
    networkPassphrase: CONFIG.networkPassphrase,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation error on ${method}: ${sim.error}`);
  }
  if (!sim.result?.retval) {
    throw new Error(`No return value from ${method}`);
  }
  return scValToNative(sim.result.retval) as T;
}

export async function expectSimulationError(
  server: rpc.Server,
  sourcePublicKey: string,
  contractId: string,
  method: string,
  args: xdr.ScVal[] = []
): Promise<string> {
  const account = await server.getAccount(sourcePublicKey);
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, {
    fee: "10000",
    networkPassphrase: CONFIG.networkPassphrase,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (!rpc.Api.isSimulationError(sim)) {
    throw new Error(`Expected simulation error on ${method}, but it succeeded`);
  }
  return sim.error;
}

export async function invokeContractTx(
  server: rpc.Server,
  signer: Keypair,
  contractId: string,
  method: string,
  args: xdr.ScVal[] = []
): Promise<{ hash: string; result?: unknown }> {
  const account = await server.getAccount(signer.publicKey());
  const contract = new Contract(contractId);
  const rawTx = new TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: CONFIG.networkPassphrase,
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
    throw new Error(
      `sendTransaction ERROR for ${method}: ${JSON.stringify(sent.errorResult)}`
    );
  }

  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const status = await server.getTransaction(sent.hash);
    if (status.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      const result = status.returnValue
        ? scValToNative(status.returnValue)
        : undefined;
      return { hash: sent.hash, result };
    }
    if (status.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction FAILED for ${method}: ${sent.hash}`);
    }
  }
  throw new Error(`Timed out waiting for tx ${sent.hash} (${method})`);
}

export async function sendClassicPayment(
  server: rpc.Server,
  signer: Keypair,
  destination: string,
  amountXlm: string,
  memoText: string
): Promise<string> {
  const account = await server.getAccount(signer.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: "1000",
    networkPassphrase: CONFIG.networkPassphrase,
  })
    .addOperation(
      Operation.payment({
        destination,
        asset: Asset.native(),
        amount: amountXlm,
      })
    )
    .addMemo(Memo.text(memoText.slice(0, 28)))
    .setTimeout(60)
    .build();
  tx.sign(signer);

  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") {
    throw new Error(`Payment send ERROR: ${JSON.stringify(sent.errorResult)}`);
  }
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const status = await server.getTransaction(sent.hash);
    if (status.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      return sent.hash;
    }
    if (status.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Payment FAILED: ${sent.hash}`);
    }
  }
  throw new Error(`Timed out waiting for payment ${sent.hash}`);
}
