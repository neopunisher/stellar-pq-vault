#![cfg(test)]
extern crate std;

use super::*;
use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer};
use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::Address as _,
    vec, Address, BytesN, Env, IntoVal, Val,
};

struct Keys {
    pk: [u8; PK_LEN],
    sk: ml_dsa_44::PrivateKey,
}

fn keys() -> Keys {
    let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
    Keys { pk: pk.into_bytes(), sk }
}

fn sign(k: &Keys, payload: &[u8; 32]) -> [u8; SIG_LEN] {
    k.sk.try_sign(payload, &[]).unwrap()
}

fn transfer_ctx(env: &Env, token: &Address, from: &Address, to: &Address, amt: i128) -> Context {
    let args: Vec<Val> = vec![env, from.into_val(env), to.into_val(env), amt.into_val(env)];
    Context::Contract(ContractContext {
        contract: token.clone(),
        fn_name: symbol_short!("transfer"),
        args,
    })
}

struct Setup {
    env: Env,
    acct: Address,
    token: Address,
    friend: Address,
    keys: Keys,
}

fn setup(cap: i128, restrict: bool, open: bool) -> Setup {
    let env = Env::default();
    let keys = keys();
    let friend = Address::generate(&env);
    let allowed = if restrict { vec![&env, friend.clone()] } else { vec![&env] };
    let acct = env.register(
        PqAccount,
        (BytesN::<1312>::from_array(&env, &keys.pk), cap, allowed, open),
    );
    let token = Address::generate(&env);
    Setup { env, acct, token, friend, keys }
}

fn check(s: &Setup, payload: [u8; 32], sig: [u8; SIG_LEN], ctx: Context) -> Result<(), Result<Error, soroban_sdk::InvokeError>> {
    s.env
        .try_invoke_contract_check_auth::<Error>(
            &s.acct,
            &BytesN::from_array(&s.env, &payload),
            BytesN::<2420>::from_array(&s.env, &sig).into_val(&s.env),
            &vec![&s.env, ctx],
        )
}

#[test]
fn valid_signature_within_policy_passes() {
    let s = setup(1_000, true, false);
    let p = [7u8; 32];
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 500);
    assert!(check(&s, p, sign(&s.keys, &p), ctx).is_ok());
}

#[test]
fn tampered_signature_fails() {
    let s = setup(1_000, false, false);
    let p = [7u8; 32];
    let mut sig = sign(&s.keys, &p);
    sig[10] ^= 1;
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 5);
    assert!(check(&s, p, sig, ctx).is_err());
}

#[test]
fn signature_for_other_payload_fails() {
    let s = setup(1_000, false, false);
    let sig = sign(&s.keys, &[1u8; 32]);
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 5);
    assert!(check(&s, [2u8; 32], sig, ctx).is_err());
}

#[test]
fn wrong_key_fails() {
    let s = setup(1_000, false, false);
    let other = keys();
    let p = [3u8; 32];
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 5);
    assert!(check(&s, p, sign(&other, &p), ctx).is_err());
}

#[test]
fn over_cap_rejected() {
    let s = setup(1_000, false, false);
    let p = [4u8; 32];
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 1_001);
    assert_eq!(check(&s, p, sign(&s.keys, &p), ctx), Err(Ok(Error::OverCap)));
}

#[test]
fn recipient_not_on_allowlist_rejected() {
    let s = setup(1_000, true, false);
    let p = [5u8; 32];
    let stranger = Address::generate(&s.env);
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &stranger, 1);
    assert_eq!(check(&s, p, sign(&s.keys, &p), ctx), Err(Ok(Error::RecipientNotAllowed)));
}

#[test]
fn non_transfer_calls_denied_unless_open() {
    let p = [6u8; 32];
    for (open, ok) in [(false, false), (true, true)] {
        let s = setup(1_000, false, open);
        let ctx = Context::Contract(ContractContext {
            contract: s.token.clone(),
            fn_name: symbol_short!("approve"),
            args: vec![&s.env],
        });
        assert_eq!(check(&s, p, sign(&s.keys, &p), ctx).is_ok(), ok);
    }
}
