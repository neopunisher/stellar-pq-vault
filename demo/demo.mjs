// End-to-end testnet demo: deploy a quantum-safe account and move XLM with
// an ML-DSA-44 signature, then show the policy rejecting bad transfers.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import {
  Keypair, rpc, TransactionBuilder, Networks, Operation, Asset, Address,
  xdr, hash, authorizeEntry, nativeToScVal, scValToNative, BASE_FEE,
} from '@stellar/stellar-sdk';

const RPC_URL = process.env.RPC_URL ?? 'https://soroban-testnet.stellar.org';
const PASSPHRASE = Networks.TESTNET;
const server = new rpc.Server(RPC_URL);
const here = path.dirname(fileURLToPath(import.meta.url));
const WASM = process.env.WASM ?? path.join(here, '../target/wasm32v1-none/release/pq_account.wasm');
const CAP = 50_0000000n; // 50 XLM per transfer (7 decimals)

const log = (...a) => console.log(...a);
const hex = (b) => Buffer.from(b).toString('hex');

async function send(tx, payer) {
  tx = await server.prepareTransaction(tx);
  tx.sign(payer);
  let res = await server.sendTransaction(tx);
  if (res.status === 'ERROR') throw new Error('send failed: ' + JSON.stringify(res.errorResult));
  for (let i = 0; i < 40; i++) {
    const r = await server.getTransaction(res.hash);
    if (r.status !== 'NOT_FOUND') {
      if (r.status !== 'SUCCESS') throw new Error('tx ' + res.hash + ' ' + r.status);
      return { hash: res.hash, result: r };
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error('timeout ' + res.hash);
}

const build = async (payer, op) =>
  new TransactionBuilder(await server.getAccount(payer.publicKey()), { fee: BASE_FEE, networkPassphrase: PASSPHRASE })
    .addOperation(op).setTimeout(120).build();

// Simulate a call whose source auth is a contract account, sign its auth entry
// with ML-DSA, and submit.
async function invokeAsPqAccount({ payer, op, accountId, secretKey, role = 'Spend' }) {
  const tx = await build(payer, op);
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new Error('simulation: ' + sim.error);
  const latest = (await server.getLatestLedger()).sequence;
  const signed = [];
  for (const entry of sim.result.auth) {
    signed.push(await authorizeEntry(entry, async (_preimage, payload) => ({
      // FIPS 204 pure ML-DSA-44, empty context: what ml_dsa_44_verify expects.
      signatureScVal: xdr.ScVal.scvVec([
        xdr.ScVal.scvSymbol(role), // which key signed: Spend or Admin
        xdr.ScVal.scvBytes(Buffer.from(ml_dsa44.sign(payload, secretKey))),
      ]),
    }), latest + 100, PASSPHRASE));
  }
  const body = tx.operations[0];
  const tx2 = TransactionBuilder.cloneFrom(tx, { fee: BASE_FEE, networkPassphrase: PASSPHRASE })
    .clearOperations()
    .addOperation(Operation.invokeHostFunction({ func: body.func, auth: signed }))
    .build();
  return send(tx2, payer);
}

async function main() {
  // 1. Accounts and keys
  const payer = Keypair.random();
  log('fee payer         ', payer.publicKey());
  await server.requestAirdrop(payer.publicKey());
  const { publicKey: pk, secretKey: sk } = ml_dsa44.keygen();
  log('spending pubkey   ', hex(pk).slice(0, 32) + '… (' + pk.length + ' bytes)');
  const { publicKey: apk, secretKey: ask } = ml_dsa44.keygen(); // admin key (keep it offline)
  log('admin pubkey      ', hex(apk).slice(0, 32) + '… (' + apk.length + ' bytes)');
  const friend = Keypair.random(); // recipient on the allowlist
  await server.requestAirdrop(friend.publicKey());
  const stranger = Keypair.random();
  await server.requestAirdrop(stranger.publicKey());

  // 2. Upload + deploy the account with its policy
  const wasm = fs.readFileSync(WASM);
  const up = await send(await build(payer, Operation.uploadContractWasm({ wasm })), payer);
  const wasmHashBytes = hash(wasm);
  log('wasm upload tx    ', up.hash);
  const salt = Buffer.from(hash(Buffer.from(String(Date.now()))));
  const ctorArgs = [
    xdr.ScVal.scvBytes(Buffer.from(pk)),
    xdr.ScVal.scvBytes(Buffer.from(apk)),
    nativeToScVal(CAP, { type: 'i128' }),
    xdr.ScVal.scvVec([new Address(friend.publicKey()).toScVal()]),
    xdr.ScVal.scvBool(false),
  ];
  const dep = await send(await build(payer, Operation.createCustomContract({
    address: new Address(payer.publicKey()), wasmHash: wasmHashBytes, salt, constructorArgs: ctorArgs,
  })), payer);
  const accountId = Address.fromScVal(dep.result.returnValue).toString();
  log('pq-account        ', accountId);
  log('deploy tx         ', dep.hash);

  // 3. Fund the account with 200 XLM via the native SAC
  const sac = Asset.native().contractId(PASSPHRASE);
  const sacCall = (from, to, amt) => Operation.invokeContractFunction({
    contract: sac, function: 'transfer',
    args: [new Address(from).toScVal(), new Address(to).toScVal(), nativeToScVal(amt, { type: 'i128' })],
  });
  const fund = await send(await build(payer, sacCall(payer.publicKey(), accountId, 200_0000000n)), payer);
  log('funding tx        ', fund.hash);

  // 4. Allowed transfer, signed with ML-DSA
  const ok = await invokeAsPqAccount({ payer, accountId, secretKey: sk, op: sacCall(accountId, friend.publicKey(), 10_0000000n) });
  log('PQ transfer OK    ', ok.hash, '(10 XLM to allowlisted recipient)');

  // 5. Policy rejections (simulation fails before anything is submitted)
  for (const [label, to, amt] of [
    ['over cap', friend.publicKey(), 60_0000000n],
    ['not allowlisted', stranger.publicKey(), 1_0000000n],
  ]) {
    try {
      await invokeAsPqAccount({ payer, accountId, secretKey: sk, op: sacCall(accountId, to, amt) });
      log('UNEXPECTED: ' + label + ' succeeded'); process.exitCode = 1;
    } catch (e) { log('rejected (' + label + ')  ', String(e.message).slice(0, 120)); }
  }

  // 6. Wrong key is rejected
  const other = ml_dsa44.keygen();
  try {
    await invokeAsPqAccount({ payer, accountId, secretKey: other.secretKey, op: sacCall(accountId, friend.publicKey(), 1_0000000n) });
    log('UNEXPECTED: wrong key succeeded'); process.exitCode = 1;
  } catch (e) { log('rejected (wrong key)   ', String(e.message).slice(0, 120)); }

  // 7. The spending key cannot rewrite its own policy; the admin key can.
  const setPolicy = (cap) => Operation.invokeContractFunction({
    contract: accountId, function: 'set_policy',
    args: [nativeToScVal(cap, { type: 'i128' }), xdr.ScVal.scvVec([new Address(friend.publicKey()).toScVal()]), xdr.ScVal.scvBool(false)],
  });
  try {
    await invokeAsPqAccount({ payer, accountId, secretKey: sk, op: setPolicy(1000_0000000n) });
    log('UNEXPECTED: spending key changed the policy'); process.exitCode = 1;
  } catch (e) { log('rejected (spending key set_policy)', String(e.message).slice(0, 120)); }
  const adm = await invokeAsPqAccount({ payer, accountId, secretKey: ask, role: 'Admin', op: setPolicy(5_0000000n) });
  log('admin set_policy  ', adm.hash, '(cap lowered to 5 XLM)');
  try {
    await invokeAsPqAccount({ payer, accountId, secretKey: sk, op: sacCall(accountId, friend.publicKey(), 10_0000000n) });
    log('UNEXPECTED: transfer above the new cap succeeded'); process.exitCode = 1;
  } catch (e) { log('rejected (new cap)      ', String(e.message).slice(0, 120)); }
}
main().catch((e) => { console.error(e); process.exit(1); });
