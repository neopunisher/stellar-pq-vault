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

fn keys_new() -> Keys {
    let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
    Keys {
        pk: pk.into_bytes(),
        sk,
    }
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
    admin: Keys,
}

fn setup(cap: i128, restrict: bool, open: bool) -> Setup {
    let env = Env::default();
    let keys = keys_new();
    let admin = keys_new();
    let friend = Address::generate(&env);
    let allowed = if restrict {
        vec![&env, friend.clone()]
    } else {
        vec![&env]
    };
    let acct = env.register(
        PqAccount,
        (
            BytesN::<1312>::from_array(&env, &keys.pk),
            BytesN::<1312>::from_array(&env, &admin.pk),
            cap,
            allowed,
            open,
        ),
    );
    let token = Address::generate(&env);
    Setup {
        env,
        acct,
        token,
        friend,
        keys,
        admin,
    }
}

fn check(
    s: &Setup,
    payload: [u8; 32],
    sig: [u8; SIG_LEN],
    ctx: Context,
) -> Result<(), Result<Error, soroban_sdk::InvokeError>> {
    s.env.try_invoke_contract_check_auth::<Error>(
        &s.acct,
        &BytesN::from_array(&s.env, &payload),
        Sig::Spend(BytesN::<2420>::from_array(&s.env, &sig)).into_val(&s.env),
        &vec![&s.env, ctx],
    )
}

fn check_admin(
    s: &Setup,
    payload: [u8; 32],
    sig: [u8; SIG_LEN],
    ctx: Context,
) -> Result<(), Result<Error, soroban_sdk::InvokeError>> {
    s.env.try_invoke_contract_check_auth::<Error>(
        &s.acct,
        &BytesN::from_array(&s.env, &payload),
        Sig::Admin(BytesN::<2420>::from_array(&s.env, &sig)).into_val(&s.env),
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
    let other = keys_new();
    let p = [3u8; 32];
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 5);
    assert!(check(&s, p, sign(&other, &p), ctx).is_err());
}

#[test]
fn over_cap_rejected() {
    let s = setup(1_000, false, false);
    let p = [4u8; 32];
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 1_001);
    assert_eq!(
        check(&s, p, sign(&s.keys, &p), ctx),
        Err(Ok(Error::OverCap))
    );
}

#[test]
fn recipient_not_on_allowlist_rejected() {
    let s = setup(1_000, true, false);
    let p = [5u8; 32];
    let stranger = Address::generate(&s.env);
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &stranger, 1);
    assert_eq!(
        check(&s, p, sign(&s.keys, &p), ctx),
        Err(Ok(Error::RecipientNotAllowed))
    );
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

#[test]
fn transfer_exactly_at_cap_passes() {
    let s = setup(1_000, false, false);
    let p = [8u8; 32];
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 1_000);
    assert!(check(&s, p, sign(&s.keys, &p), ctx).is_ok());
}

#[test]
fn set_policy_and_rotate_key_update_state() {
    let s = setup(1_000, false, false);
    s.env.mock_all_auths();
    let c = PqAccountClient::new(&s.env, &s.acct);
    let stranger = Address::generate(&s.env);
    c.set_policy(&5_000, &vec![&s.env, stranger.clone()], &true);
    assert_eq!(c.policy(), (5_000, vec![&s.env, stranger], true));
    let new_keys = keys_new();
    c.rotate_key(&BytesN::<1312>::from_array(&s.env, &new_keys.pk));
    assert_eq!(c.pubkey().to_array(), new_keys.pk);
}

#[test]
fn old_key_stops_working_after_rotation() {
    let s = setup(1_000, false, false);
    s.env.mock_all_auths();
    let c = PqAccountClient::new(&s.env, &s.acct);
    let new_keys = keys_new();
    c.rotate_key(&BytesN::<1312>::from_array(&s.env, &new_keys.pk));
    let p = [9u8; 32];
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 1);
    assert!(check(&s, p, sign(&s.keys, &p), ctx.clone()).is_err());
    assert!(check(&s, p, sign(&new_keys, &p), ctx).is_ok());
}

#[test]
fn malformed_transfer_args_rejected() {
    let s = setup(1_000, false, false);
    let p = [10u8; 32];
    let ctx = Context::Contract(ContractContext {
        contract: s.token.clone(),
        fn_name: symbol_short!("transfer"),
        args: vec![&s.env, 1u32.into_val(&s.env)],
    });
    assert_eq!(
        check(&s, p, sign(&s.keys, &p), ctx),
        Err(Ok(Error::BadTransferArgs))
    );
}

#[test]
fn multiple_contexts_all_must_pass() {
    let s = setup(1_000, true, false);
    let p = [11u8; 32];
    let stranger = Address::generate(&s.env);
    let ok = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 1);
    let bad = transfer_ctx(&s.env, &s.token, &s.acct, &stranger, 1);
    let r = s.env.try_invoke_contract_check_auth::<Error>(
        &s.acct,
        &BytesN::from_array(&s.env, &p),
        Sig::Spend(BytesN::<2420>::from_array(&s.env, &sign(&s.keys, &p))).into_val(&s.env),
        &vec![&s.env, ok, bad],
    );
    assert_eq!(r, Err(Ok(Error::RecipientNotAllowed)));
}

fn self_ctx(s: &Setup, f: &str) -> Context {
    Context::Contract(ContractContext {
        contract: s.acct.clone(),
        fn_name: soroban_sdk::Symbol::new(&s.env, f),
        args: vec![&s.env],
    })
}

#[test]
fn spending_key_cannot_change_policy_or_rotate() {
    let s = setup(1_000, false, true);
    let p = [12u8; 32];
    for f in ["set_policy", "rotate_key", "rotate_admin"] {
        let ctx = self_ctx(&s, f);
        assert_eq!(
            check(&s, p, sign(&s.keys, &p), ctx),
            Err(Ok(Error::NotAllowedCall))
        );
    }
}

#[test]
fn admin_key_can_change_policy_and_rotate() {
    let s = setup(1_000, true, false);
    let p = [13u8; 32];
    for f in ["set_policy", "rotate_key", "rotate_admin"] {
        let ctx = self_ctx(&s, f);
        assert!(check_admin(&s, p, sign(&s.admin, &p), ctx).is_ok());
    }
}

#[test]
fn admin_signature_must_come_from_admin_key() {
    let s = setup(1_000, false, false);
    let p = [14u8; 32];
    // spending key presented under the Admin role is rejected
    let ctx = self_ctx(&s, "set_policy");
    assert!(check_admin(&s, p, sign(&s.keys, &p), ctx).is_err());
    // admin key presented under the Spend role is rejected
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, 1);
    assert!(check(&s, p, sign(&s.admin, &p), ctx).is_err());
}

#[test]
fn rotate_admin_replaces_admin_key() {
    let s = setup(1_000, false, false);
    s.env.mock_all_auths();
    let c = PqAccountClient::new(&s.env, &s.acct);
    let new_admin = keys_new();
    c.rotate_admin(&BytesN::<1312>::from_array(&s.env, &new_admin.pk));
    assert_eq!(c.admin_pubkey().to_array(), new_admin.pk);
    let p = [15u8; 32];
    let ctx = self_ctx(&s, "set_policy");
    assert!(check_admin(&s, p, sign(&s.admin, &p), ctx.clone()).is_err());
    assert!(check_admin(&s, p, sign(&new_admin, &p), ctx).is_ok());
}

#[test]
fn negative_amount_is_rejected() {
    let s = setup(1_000, false, false);
    let p = [16u8; 32];
    let ctx = transfer_ctx(&s.env, &s.token, &s.acct, &s.friend, -1);
    assert_eq!(
        check(&s, p, sign(&s.keys, &p), ctx),
        Err(Ok(Error::BadTransferArgs))
    );
}

#[test]
#[should_panic]
fn constructor_rejects_identical_keys() {
    let env = Env::default();
    let k = keys_new();
    let pk = BytesN::<1312>::from_array(&env, &k.pk);
    env.register(
        PqAccount,
        (pk.clone(), pk, 1_000i128, Vec::<Address>::new(&env), false),
    );
}

#[test]
#[should_panic]
fn rotation_to_the_other_roles_key_is_rejected() {
    let s = setup(1_000, false, false);
    s.env.mock_all_auths();
    let c = PqAccountClient::new(&s.env, &s.acct);
    c.rotate_key(&BytesN::<1312>::from_array(&s.env, &s.admin.pk));
}
