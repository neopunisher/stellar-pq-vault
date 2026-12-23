# pq-vault: a quantum-safe smart account for Stellar

A Soroban smart account whose **only signer is an ML-DSA-44 (FIPS 204, post-quantum) key**, verified on-chain with the Protocol 30 "Bell" host function `ml_dsa_44_verify`, plus a spending policy (per-transfer cap and recipient allowlist) enforced inside `__check_auth`.

Built for Stellar Hacks: Full Orbit (the "Quantum-safe account" prompt).

## Who it is for

Treasuries, DAOs and agent operators who hold value for years and do not want their custody to depend on Ed25519 staying unbroken. The account gives them a lattice-based signer today, and the policy keeps an automated signer (for example an agent) inside set limits. It does **not** protect against a stolen owner key: that key can also rewrite the policy or rotate itself, so the policy is a guardrail for day-to-day use, not custody protection.

## What works (verified on testnet)

- `contracts/pq-account`: the account contract (about 18 KB wasm). Implements `CustomAccountInterface`; `Signature = BytesN<2420>`.
- ML-DSA-44 verification of the Soroban auth payload, empty context, pure FIPS 204 mode.
- Policy: `cap` (max single `transfer` amount), `allowed` recipients (empty means any), `open` flag (when false, any call other than `transfer` on another contract is refused).
- Owner-only admin through the same PQ signature: `set_policy`, `rotate_key` (covered by unit tests; not shown in the testnet demo).
- 7 unit tests (valid signature, tampered signature, wrong payload, wrong key, over cap, recipient not allowed, non-transfer calls) that sign with the independent `fips204` Rust crate.
- `demo/demo.mjs`: deploys the contract, funds it, makes a real XLM transfer authorized only by an ML-DSA signature (signed with `@noble/post-quantum`, an independent implementation), then shows three rejections.

### Testnet proof (run of 2026-12-20)

| Item | Value |
| --- | --- |
| pq-account contract | `CDDCW42VTWEPJMHO4GNSB6A2YVSP4YCHOU5EGEBAP62NQFIRY3R5ZRYJ` |
| Deploy tx | `7be04da03135458408ffb5713d6256db88262fba1a6655c92ac776c3af0ab3ec` |
| Wasm upload tx | `631752e82634964529aec702acd4c386cfdc78a2062327ed52142c543fd1ced7` |
| Funding tx (200 XLM in) | `4037f10c0fa4918dff638ec1613306e9b12fb48de88b904d2f09e03a2929444a` |
| PQ-signed transfer, 10 XLM to allowlisted recipient | `450af6fc5dbd63895d6cf126677180c592c8925e48e6ca25edcf69359240ccec` |

Over-cap, non-allowlisted and wrong-key transfers are refused at simulation (`Error(Auth, InvalidAction)`).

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

1. The constructor stores the 1312-byte ML-DSA-44 public key and the policy.
2. When a transaction needs the account's authorization, the host calls `__check_auth(payload, signature, contexts)`.
3. The contract verifies the 2420-byte signature over the 32-byte payload with `env.crypto().ml_dsa_44_verify`.
4. For each authorized call it enforces the policy: calls on the account itself pass (they are owner-signed), `transfer` is checked against `cap` and `allowed`, anything else needs `open = true`.

## Honest limits

- The policy is **stateless**: a per-transfer cap, not a daily budget, and any number of capped transfers can be signed back to back. A rolling budget would need state updated on each spend; not built.
- **The owner key can change the policy and rotate itself.** Anyone holding it can raise the cap and move everything. Protecting against key theft would need a second key, a timelock or an immutable policy; not built.
- The cap is a raw number applied to any token's `transfer`, not scaled per token (a cap sized for 7-decimal XLM is much looser for a 2-decimal token).
- `rotate_key` and the constructor accept any 1312 bytes, so a typo in a new key would lock the account. There is no TTL extension, so a long-idle account may need its entries restored.
- `open = true` also allows calls such as `approve`, which sidestep the cap.
- The testnet demo shows three rejections that all report the same generic auth error; the unit tests show which rule fires.
- ML-DSA signatures are large (about 2.4 KB), so these transactions cost more than Ed25519 ones.
- The **transaction fee payer is still an Ed25519 account**. Only the smart account's authorization is post-quantum.
- The demo keeps the ML-DSA secret key in memory. No key storage or wallet integration is included.
- Unaudited. Testnet only.
- Only ML-DSA-44 is wired in; ML-DSA-65/87 verifiers exist in the SDK and would need different key and signature sizes.
