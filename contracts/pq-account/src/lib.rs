#![no_std]
//! pq-account: a Soroban smart account whose only signer is an ML-DSA-44
//! (FIPS 204) key, verified on-chain with the Protocol 30 host function, plus a
//! spending policy (per-transfer cap and recipient allowlist) checked inside
//! `__check_auth`. Two ML-DSA keys with separate roles: a spending key that is
//! bound by the policy, and an admin key that alone can change the policy or
//! rotate keys (and is not bound by it).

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
    AdminKey,
    Cap,
    Allowed,
    Open,
}

/// Signature wrapper that says which key signed.
#[contracttype]
#[derive(Clone)]
pub enum Sig {
    Spend(BytesN<2420>),
    Admin(BytesN<2420>),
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
        admin_pubkey: BytesN<1312>,
        cap: i128,
        allowed: Vec<Address>,
        open: bool,
    ) {
        // The role wrapper in the signature is not itself signed, so the two keys must differ.
        assert!(pubkey != admin_pubkey, "keys must differ");
        let s = env.storage().instance();
        s.set(&Key::PubKey, &pubkey);
        s.set(&Key::AdminKey, &admin_pubkey);
        s.set(&Key::Cap, &cap);
        s.set(&Key::Allowed, &allowed);
        s.set(&Key::Open, &open);
    }

    /// Replace the policy. Only the admin key can authorize this: the spending
    /// key is refused for any call on the account itself.
    pub fn set_policy(env: Env, cap: i128, allowed: Vec<Address>, open: bool) {
        env.current_contract_address().require_auth();
        let s = env.storage().instance();
        s.set(&Key::Cap, &cap);
        s.set(&Key::Allowed, &allowed);
        s.set(&Key::Open, &open);
    }

    /// Rotate the spending key. Admin-only.
    pub fn rotate_key(env: Env, new_pubkey: BytesN<1312>) {
        env.current_contract_address().require_auth();
        let admin: BytesN<1312> = env.storage().instance().get(&Key::AdminKey).unwrap();
        assert!(new_pubkey != admin, "keys must differ");
        env.storage().instance().set(&Key::PubKey, &new_pubkey);
    }

    /// Rotate the admin key. Admin-only.
    pub fn rotate_admin(env: Env, new_admin_pubkey: BytesN<1312>) {
        env.current_contract_address().require_auth();
        let spend: BytesN<1312> = env.storage().instance().get(&Key::PubKey).unwrap();
        assert!(new_admin_pubkey != spend, "keys must differ");
        env.storage()
            .instance()
            .set(&Key::AdminKey, &new_admin_pubkey);
    }

    pub fn admin_pubkey(env: Env) -> BytesN<1312> {
        env.storage().instance().get(&Key::AdminKey).unwrap()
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
    type Signature = Sig;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: Sig,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        let s = env.storage().instance();
        let msg = Bytes::from_array(&env, &signature_payload.to_array());
        let (pk, sig, is_admin): (BytesN<1312>, BytesN<2420>, bool) = match signature {
            Sig::Spend(sig) => (s.get(&Key::PubKey).unwrap(), sig, false),
            Sig::Admin(sig) => (s.get(&Key::AdminKey).unwrap(), sig, true),
        };
        // Panics (fails the auth) if the signature is invalid.
        env.crypto()
            .ml_dsa_44_verify(&pk, &msg, &sig, &Bytes::new(&env));
        if is_admin {
            return Ok(()); // admin key is not bound by the spending policy
        }

        let cap: i128 = s.get(&Key::Cap).unwrap();
        let allowed: Vec<Address> = s.get(&Key::Allowed).unwrap();
        let open: bool = s.get(&Key::Open).unwrap();
        let me = env.current_contract_address();

        for ctx in auth_contexts.iter() {
            match ctx {
                Context::Contract(ContractContext {
                    contract,
                    fn_name,
                    args,
                }) => {
                    if contract == me {
                        return Err(Error::NotAllowedCall); // admin-only
                    }
                    if fn_name == symbol_short!("transfer") {
                        if args.len() != 3 {
                            return Err(Error::BadTransferArgs);
                        }
                        let to = Address::try_from_val(&env, &args.get(1).unwrap())
                            .map_err(|_| Error::BadTransferArgs)?;
                        let amount = i128::try_from_val(&env, &args.get(2).unwrap())
                            .map_err(|_| Error::BadTransferArgs)?;
                        if amount < 0 {
                            return Err(Error::BadTransferArgs);
                        }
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
