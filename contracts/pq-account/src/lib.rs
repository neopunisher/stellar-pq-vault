#![no_std]
//! pq-account: a Soroban smart account whose only signer is an ML-DSA-44
//! (FIPS 204) key, verified on-chain with the Protocol 30 host function, plus a
//! read-only spending policy (per-transfer cap and recipient allowlist) that
//! is checked inside `__check_auth`.

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    symbol_short, Address, Bytes, BytesN, Env, TryFromVal, Vec,
};

pub const PK_LEN: usize = 1312;
pub const SIG_LEN: usize = 2420;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    NotAllowedCall = 1,
    BadTransferArgs = 2,
    OverCap = 3,
    RecipientNotAllowed = 4,
}

#[contracttype]
#[derive(Clone)]
enum Key {
    PubKey,
    Cap,
    Allowed,
    Open,
}

#[contract]
pub struct PqAccount;

#[contractimpl]
impl PqAccount {
    /// `cap` is the max amount of any single token `transfer` (stroops-style
    /// base units). `allowed` is the recipient allowlist; empty means any
    /// recipient. If `open` is true, calls other than `transfer` on other
    /// contracts are also allowed (signed by the PQ key); otherwise denied.
    pub fn __constructor(
        env: Env,
        pubkey: BytesN<1312>,
        cap: i128,
        allowed: Vec<Address>,
        open: bool,
    ) {
        let s = env.storage().instance();
        s.set(&Key::PubKey, &pubkey);
        s.set(&Key::Cap, &cap);
        s.set(&Key::Allowed, &allowed);
        s.set(&Key::Open, &open);
    }

    /// Replace the policy. Needs a valid ML-DSA signature from the owner key
    /// (it goes through `__check_auth` like every other call).
    pub fn set_policy(env: Env, cap: i128, allowed: Vec<Address>, open: bool) {
        env.current_contract_address().require_auth();
        let s = env.storage().instance();
        s.set(&Key::Cap, &cap);
        s.set(&Key::Allowed, &allowed);
        s.set(&Key::Open, &open);
    }

    /// Rotate to a new ML-DSA key (e.g. after migrating parameter sets).
    pub fn rotate_key(env: Env, new_pubkey: BytesN<1312>) {
        env.current_contract_address().require_auth();
        env.storage().instance().set(&Key::PubKey, &new_pubkey);
    }

    pub fn pubkey(env: Env) -> BytesN<1312> {
        env.storage().instance().get(&Key::PubKey).unwrap()
    }

    pub fn policy(env: Env) -> (i128, Vec<Address>, bool) {
        let s = env.storage().instance();
        (
            s.get(&Key::Cap).unwrap(),
            s.get(&Key::Allowed).unwrap(),
            s.get(&Key::Open).unwrap(),
        )
    }
}

#[contractimpl]
impl CustomAccountInterface for PqAccount {
    type Signature = BytesN<2420>;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: BytesN<2420>,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        let s = env.storage().instance();
        let pk: BytesN<1312> = s.get(&Key::PubKey).unwrap();
        let msg = Bytes::from_array(&env, &signature_payload.to_array());
        // Panics (fails the auth) if the signature is invalid.
        env.crypto()
            .ml_dsa_44_verify(&pk, &msg, &signature, &Bytes::new(&env));

        let cap: i128 = s.get(&Key::Cap).unwrap();
        let allowed: Vec<Address> = s.get(&Key::Allowed).unwrap();
        let open: bool = s.get(&Key::Open).unwrap();
        let me = env.current_contract_address();

        for ctx in auth_contexts.iter() {
            match ctx {
                Context::Contract(ContractContext { contract, fn_name, args }) => {
                    if contract == me {
                        continue; // owner-signed admin calls on this account
                    }
                    if fn_name == symbol_short!("transfer") {
                        if args.len() != 3 {
                            return Err(Error::BadTransferArgs);
                        }
                        let to = Address::try_from_val(&env, &args.get(1).unwrap())
                            .map_err(|_| Error::BadTransferArgs)?;
                        let amount = i128::try_from_val(&env, &args.get(2).unwrap())
                            .map_err(|_| Error::BadTransferArgs)?;
                        if amount > cap {
                            return Err(Error::OverCap);
                        }
                        if !allowed.is_empty() && !allowed.contains(&to) {
                            return Err(Error::RecipientNotAllowed);
                        }
                    } else if !open {
                        return Err(Error::NotAllowedCall);
                    }
                }
                _ => {
                    if !open {
                        return Err(Error::NotAllowedCall);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod test;
