# pq-vault: a quantum-safe smart account for Stellar

A Soroban smart account whose **only signers are two ML-DSA-44 (FIPS 204, post-quantum) keys**, verified on-chain with the Protocol 30 "Bell" host function `ml_dsa_44_verify`: a **spending key** bound by a policy (per-transfer cap and recipient allowlist, enforced inside `__check_auth`) and a separate **admin key** that alone can change the policy or rotate keys.

Built for Stellar Hacks: Full Orbit (the "Quantum-safe account" prompt).

## Who it is for

Treasuries, DAOs and agent operators who hold value for years and do not want their custody to depend on Ed25519 staying unbroken. The account gives them a lattice-based signer today. The spending key can sit in an automated signer (for example an agent) and is held inside set limits; it cannot change those limits, because only the admin key (kept offline) can. If the admin key is stolen, the policy is gone, so it must be guarded like a cold key.

## What works (verified on testnet)

- `contracts/pq-account`: the account contract (about 18 KB wasm). Implements `CustomAccountInterface`; `Signature` is `Sig::Spend(BytesN<2420>)` or `Sig::Admin(BytesN<2420>)`, naming which key signed.
- ML-DSA-44 verification of the Soroban auth payload, empty context, pure FIPS 204 mode.
- Policy: `cap` (max single `transfer` amount), `allowed` recipients (empty means any), `open` flag (when false, any call other than `transfer` on another contract is refused).
- Admin-only calls on the account itself: `set_policy`, `rotate_key` (spending key), `rotate_admin`. The spending key is refused for any call on the account; the admin key is not bound by the spending policy.
- 16 unit tests (signature checks, cap boundary, allowlist, `open` flag, role separation, rotation of both keys) that sign with the independent `fips204` Rust crate.
- `demo/demo.mjs`: deploys the contract, funds it, makes a real XLM transfer authorized only by an ML-DSA signature (signed with `@noble/post-quantum`, an independent implementation), then shows rejections, including the spending key failing to change the policy and the admin key lowering the cap on-chain.

### Testnet proof (run of 2026-12-23)

| Item | Value |
| --- | --- |
| pq-account contract | `CADZLNQSRWIQZXT6SKOEJ4O6FLEGLPH5HUPPA4GY2ZN23JEFZFRZ24MT` |
| Deploy tx | `185a10c627bd17fd6d3246353d9c282573585bf8b6b149964eedb145b4eda81b` |
| Wasm upload tx | `f1d877eb2465b9d850e6a4caa41e61bd3c509da8875c35633e6527dbe29f5162` |
| Funding tx (200 XLM in) | `b04fddf1ae91a613c11c9d99dbbf34fa0abca4abf8ae88782816f6b4d31fa445` |
| PQ-signed transfer, 10 XLM to allowlisted recipient | `8b7a13aa7dadc8d1e89d4e50128539b7ce6c2c098b517d08e3528b607860636f` |
| Admin-signed `set_policy` (cap lowered to 5 XLM) | `8f61e1428f1e3c789e2ba20adebf98f97658c6c2a98b1389b751f7f2d71851cb` |

Over-cap, non-allowlisted, wrong-key and spending-key `set_policy` calls, and a 10 XLM transfer after the cap was lowered, are refused at simulation (`Error(Auth, InvalidAction)`).

## How to run

**One command:** `make demo` (builds, installs dependencies and runs the demo; needs Rust and Node 22.12+; `make test` runs the unit tests only). The step-by-step version is below.

Requirements: Rust (stable) with the `wasm32v1-none` target, Node 22.12+. Soroban SDK 30 refuses to build outside the Stellar CLI unless told which CLI version built it, so the commands below set `STELLAR_CLI_VERSION`. With Stellar CLI 30 installed you can use `stellar contract build` instead.

```sh
rustup target add wasm32v1-none
export STELLAR_CLI_VERSION=30.0.1

# unit tests
cargo test

# build the contract
cargo build --release --target wasm32v1-none

# end-to-end testnet demo (creates and friendbot-funds throwaway accounts)
cd demo && npm install && node demo.mjs
```

No secrets or environment variables are required. Optional: `RPC_URL` (default `https://soroban-testnet.stellar.org`), `WASM` (path to the built wasm).

## How it works

1. The constructor stores the two 1312-byte ML-DSA-44 public keys (spending and admin) and the policy.
2. When a transaction needs the account's authorization, the host calls `__check_auth(payload, signature, contexts)`.
3. The signature names its role. The contract verifies the 2420-byte signature over the 32-byte payload against that role's key with `env.crypto().ml_dsa_44_verify`.
4. An admin signature passes. A spending signature is checked against the policy for each authorized call: any call on the account itself is refused, `transfer` is checked against `cap` and `allowed`, anything else needs `open = true`.

## Honest limits

- The policy is **stateless**: a per-transfer cap, not a daily budget, and any number of capped transfers can be signed back to back. A rolling budget would need state updated on each spend; not built.
- **The admin key is all-powerful.** It is not bound by the policy, so whoever holds it can move everything. There is no timelock or multisig on it; not built.
- The cap is a raw number applied to any token's `transfer`, not scaled per token (a cap sized for 7-decimal XLM is much looser for a 2-decimal token).
- `rotate_key`, `rotate_admin` and the constructor accept any 1312 bytes, so a typo in a new key would lock the account. There is no TTL extension, so a long-idle account may need its entries restored.
- `open = true` also allows calls such as `approve`, which sidestep the cap.
- The testnet demo shows three rejections that all report the same generic auth error; the unit tests show which rule fires.
- ML-DSA signatures are large (about 2.4 KB), so these transactions cost more than Ed25519 ones.
- The **transaction fee payer is still an Ed25519 account**. Only the smart account's authorization is post-quantum.
- The demo keeps the ML-DSA secret key in memory. No key storage or wallet integration is included.
- Unaudited. Testnet only.
- Only ML-DSA-44 is wired in; ML-DSA-65/87 verifiers exist in the SDK and would need different key and signature sizes.
