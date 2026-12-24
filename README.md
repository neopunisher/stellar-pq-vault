<p align="center"><img src=".github/banner.png" alt="stellar-pq-vault" width="100%"></p>

# pq-vault: a quantum-safe smart account for Stellar

A Soroban smart account whose **only signers are two ML-DSA-44 (FIPS 204, post-quantum) keys**, verified on-chain with the Protocol 30 "Bell" host function `ml_dsa_44_verify`: a **spending key** bound by a policy (per-transfer cap and recipient allowlist, enforced inside `__check_auth`) and a separate **admin key** that alone can change the policy or rotate keys.

Built for Stellar Hacks: Full Orbit (the "Quantum-safe account" prompt).

## Who it is for

Treasuries, DAOs and agent operators who hold value for years and do not want their custody to depend on Ed25519 staying unbroken. The account gives them a lattice-based signer today. The spending key can sit in an automated signer (for example an agent) and is held inside set limits; it cannot change those limits, because only the admin key (kept offline) can. If the admin key is stolen, the policy is gone, so it must be guarded like a cold key.

## What works (verified on testnet)

- `contracts/pq-account`: the account contract (about 20 KB wasm). Implements `CustomAccountInterface`; `Signature` is `Sig::Spend(BytesN<2420>)` or `Sig::Admin(BytesN<2420>)`, naming which key signed.
- ML-DSA-44 verification of the Soroban auth payload, empty context, pure FIPS 204 mode.
- Policy: `cap` (max single `transfer` amount), `allowed` recipients (empty means any), `open` flag (when false, any call other than `transfer` is refused).
- Admin-only calls on the account itself: `set_policy`, `rotate_key` (spending key), `rotate_admin`. The spending key is refused for any call on the account; the admin key is not bound by the spending policy.
- 19 unit tests (signature checks, cap boundary, allowlist, `open` flag, role separation, rotation of both keys) that sign with the independent `fips204` Rust crate.
- `demo/demo.mjs`: deploys the contract, funds it, makes a real XLM transfer authorized only by an ML-DSA signature (signed with `@noble/post-quantum`, an independent implementation), then shows rejections, including the spending key failing to change the policy and the admin key lowering the cap on-chain.

### Testnet proof (run of 2026-12-23)

| Item | Value |
| --- | --- |
| pq-account contract | `CCX7IY47B4OIPO2W2XY57DRMAM3LEQNTH227JOCIEORSLMTHSEFXIR6U` |
| Deploy tx | `bd1b64c9a6583678a47debb73e97bab73ab1d7e4c551bf4ce67aa3b7d9b832e8` |
| Wasm upload tx | `504058226b89d37f6e7be19262911c3f91bc4a73bb012e23dc7005215ba67683` |
| Funding tx (200 XLM in) | `b8591f201bb27a6f78b55527da7785297476c78f293444b8249c1ee626c8370b` |
| PQ-signed transfer, 10 XLM to allowlisted recipient | `2f5435b73dda5792b0e0f30fc9b394081eddb171dcad259bb2f25e69768f7308` |
| Admin-signed `set_policy` (cap lowered to 5 XLM) | `db512fb83910582e8f05668ad4d5bf4de41870e819f64c716b4bc392918707aa` |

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
- The two keys must differ (enforced). `rotate_key`, `rotate_admin` and the constructor accept any other 1312 bytes, so a typo in a new key would lock the account. There is no TTL extension, so a long-idle account may need its entries restored.
- `open = true` also allows calls such as `approve`, which sidestep the cap.
- The testnet demo shows five rejections that all report the same generic auth error; the unit tests show which rule fires.
- ML-DSA signatures are large (about 2.4 KB), so these transactions cost more than Ed25519 ones.
- The **transaction fee payer is still an Ed25519 account**. Only the smart account's authorization is post-quantum.
- The demo keeps the ML-DSA secret key in memory. No key storage or wallet integration is included.
- Unaudited. Testnet only.
- Only ML-DSA-44 is wired in; ML-DSA-65/87 verifiers exist in the SDK and would need different key and signature sizes.
