//! A tunnel's admission at the exit: an anonymous v7 token when it has one,
//! walking past the tokens the exit refuses, and the wallet-signed request only
//! where the policy allows it. Against the in-process fake exit, over the real
//! HPKE setup exchange.

use std::net::SocketAddr;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use warren_test_support::{
    MultihopExitKeys, SeenSetup, StaticTokens, TokenExit, fake_session_token as token,
    spawn_token_multihop_exit,
};
use warren_transport::{
    MultihopClientTunnel, MultihopError, MultihopSession, NoSessionTokenCause, SessionAdmission,
};

async fn exit() -> (SocketAddr, MultihopExitKeys, TokenExit) {
    spawn_token_multihop_exit(SigningKey::from_bytes(&[9u8; 32])).await
}

fn tunnel() -> MultihopClientTunnel {
    MultihopClientTunnel::new(SigningKey::from_bytes(&[1u8; 32]))
        .with_min_suite(warren_transport::KemSuite::Dhkem)
}

/// A tunnel whose caller opted into the wallet-signed request as the
/// fallback, which no tunnel sends by default.
fn wallet_tunnel() -> MultihopClientTunnel {
    tunnel().with_session_admission(SessionAdmission::TokensOrWallet)
}

async fn dial(
    tunnel: &MultihopClientTunnel,
    addr: SocketAddr,
    keys: &MultihopExitKeys,
) -> Result<MultihopSession, MultihopError> {
    tunnel
        .connect(keys.ed25519_pubkey, keys.x25519_pubkey, keys.exit_id, addr)
        .await
}

/// The request a token dial sends an exit that decodes the detailed one.
fn tokens_led_by(fill: u8) -> SeenSetup {
    SeenSetup::DetailedTokens(vec![token(fill)])
}

/// The request a token dial sends plainly: to an exit that predates the
/// detailed request.
fn tokens_plainly_led_by(fill: u8) -> SeenSetup {
    SeenSetup::Tokens(vec![token(fill)])
}

fn admitted_token(session: &MultihopSession) -> Option<warren_wire::SessionToken> {
    session.admission().token().copied()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_with_tokens_presents_one_and_never_the_wallet() {
    let (addr, keys, exit) = exit().await;
    let tokens = StaticTokens::new(vec![token(1), token(2)]);
    let tunnel = tunnel().with_session_tokens(Arc::new(tokens.clone()));

    let session = dial(&tunnel, addr, &keys)
        .await
        .expect("admitted on a token");

    assert_eq!(exit.seen(), [tokens_led_by(1)]);
    assert_eq!(admitted_token(&session), Some(token(1)));
    assert!(session.admission().is_anonymous());
    assert_eq!(tokens.held(), [token(1)], "the session holds its token");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_token_is_followed_by_the_next_one_on_a_fresh_dial() {
    let (addr, keys, exit) = exit().await;
    exit.hold_elsewhere(token(1));
    let tokens = StaticTokens::new(vec![token(1), token(2), token(3)]);
    let tunnel = tunnel().with_session_tokens(Arc::new(tokens.clone()));

    let session = dial(&tunnel, addr, &keys)
        .await
        .expect("admitted on the next token");

    assert_eq!(exit.seen(), [tokens_led_by(1), tokens_led_by(2)]);
    assert_eq!(admitted_token(&session), Some(token(2)));
    assert_eq!(tokens.held(), [token(2)], "the refused token is released");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_token_refused_falls_back_to_the_wallet_once_opted_in() {
    // A wallet shared by more people than it has tokens keeps its service when
    // its caller opted in: the wallet-signed request is what admitted every
    // one of them before.
    let (addr, keys, exit) = exit().await;
    exit.hold_elsewhere(token(1));
    exit.hold_elsewhere(token(2));
    let tokens = StaticTokens::new(vec![token(1), token(2)]);
    let tunnel = wallet_tunnel().with_session_tokens(Arc::new(tokens.clone()));

    let session = dial(&tunnel, addr, &keys)
        .await
        .expect("admitted on the wallet");

    assert_eq!(
        exit.seen(),
        [
            tokens_led_by(1),
            tokens_led_by(2),
            SeenSetup::Wallet { names_pubkey: true }
        ]
    );
    assert!(!session.admission().is_anonymous());
    assert!(tokens.held().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn every_token_refused_ends_without_the_wallet_by_default() {
    let (addr, keys, exit) = exit().await;
    exit.hold_elsewhere(token(1));
    exit.hold_elsewhere(token(2));
    let tokens = StaticTokens::new(vec![token(1), token(2)]);
    let tunnel = tunnel().with_session_tokens(Arc::new(tokens.clone()));

    let result = dial(&tunnel, addr, &keys).await;

    assert!(
        matches!(
            result,
            Err(MultihopError::NoSessionToken(NoSessionTokenCause::AllInUse))
        ),
        "got {:?}",
        result.map(|_| ())
    );
    assert_eq!(
        exit.seen(),
        [tokens_led_by(1), tokens_led_by(2)],
        "the exit receives the two tokens and never a request naming the wallet"
    );
    assert!(tokens.held().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_only_with_every_token_refused_fails_typed_and_never_names_the_wallet() {
    let (addr, keys, exit) = exit().await;
    exit.hold_elsewhere(token(1));
    exit.refuse_as_invalid(token(2));
    let tunnel = tunnel()
        .with_session_tokens(Arc::new(StaticTokens::new(vec![token(1), token(2)])))
        .with_session_admission(SessionAdmission::TokensOnly);

    let result = dial(&tunnel, addr, &keys).await;

    assert!(
        matches!(
            result,
            Err(MultihopError::NoSessionToken(
                NoSessionTokenCause::AllRefused
            ))
        ),
        "got {:?}",
        result.map(|_| ())
    );
    assert_eq!(exit.seen(), [tokens_led_by(1), tokens_led_by(2)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_only_with_every_token_in_use_reports_the_device_limit() {
    let (addr, keys, exit) = exit().await;
    exit.hold_elsewhere(token(1));
    exit.hold_elsewhere(token(2));
    let tunnel = tunnel()
        .with_session_tokens(Arc::new(StaticTokens::new(vec![token(1), token(2)])))
        .with_session_admission(SessionAdmission::TokensOnly);

    let error = dial(&tunnel, addr, &keys)
        .await
        .err()
        .expect("no token is free");

    assert!(
        matches!(
            error,
            MultihopError::NoSessionToken(NoSessionTokenCause::AllInUse)
        ),
        "got {error:?}"
    );
    assert_eq!(
        error.retryability(),
        warren_transport::Retryability::Fatal(warren_transport::FatalCause::DeviceLimit),
        "the wallet's other devices hold every slot: the device limit, not an expired subscription"
    );
    assert_eq!(exit.seen(), [tokens_led_by(1), tokens_led_by(2)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exit_that_predates_the_detailed_request_gets_the_same_token_plainly() {
    let (addr, keys, exit) = exit().await;
    exit.predate_token_detail();
    let tokens = StaticTokens::new(vec![token(1), token(2)]);
    let tunnel = tunnel().with_session_tokens(Arc::new(tokens.clone()));

    let session = dial(&tunnel, addr, &keys)
        .await
        .expect("admitted on the first token, asked plainly");

    assert_eq!(exit.seen(), [tokens_led_by(1), tokens_plainly_led_by(1)]);
    assert_eq!(admitted_token(&session), Some(token(1)));
    drop(session);

    let again = dial(&tunnel, addr, &keys).await.expect("admitted again");
    assert_eq!(
        exit.seen()[2],
        tokens_plainly_led_by(1),
        "the tunnel remembers the exit and asks it plainly from then on"
    );
    drop(again);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exit_that_predates_the_detailed_request_keeps_the_generic_walk() {
    // Its refusals do not say why, so the walk ends as it always did: here
    // without the wallet, under tokens only.
    let (addr, keys, exit) = exit().await;
    exit.predate_token_detail();
    exit.hold_elsewhere(token(1));
    exit.hold_elsewhere(token(2));
    let tunnel = tunnel()
        .with_session_tokens(Arc::new(StaticTokens::new(vec![token(1), token(2)])))
        .with_session_admission(SessionAdmission::TokensOnly);

    let result = dial(&tunnel, addr, &keys).await;

    assert!(
        matches!(
            result,
            Err(MultihopError::NoSessionToken(
                NoSessionTokenCause::AllRefused
            ))
        ),
        "got {:?}",
        result.map(|_| ())
    );
    assert_eq!(
        exit.seen(),
        [
            tokens_led_by(1),
            tokens_plainly_led_by(1),
            tokens_plainly_led_by(2)
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_only_without_a_token_fails_before_any_dial() {
    let (addr, keys, exit) = exit().await;
    let tunnel = tunnel()
        .with_session_tokens(Arc::new(StaticTokens::new(Vec::new())))
        .with_session_admission(SessionAdmission::TokensOnly);

    let result = dial(&tunnel, addr, &keys).await;

    assert!(
        matches!(
            result,
            Err(MultihopError::NoSessionToken(NoSessionTokenCause::Empty))
        ),
        "got {:?}",
        result.map(|_| ())
    );
    assert!(exit.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_only_without_a_token_source_fails_before_any_dial() {
    let (addr, keys, exit) = exit().await;
    let tunnel = tunnel().with_session_admission(SessionAdmission::TokensOnly);

    let result = dial(&tunnel, addr, &keys).await;

    assert!(
        matches!(
            result,
            Err(MultihopError::NoSessionToken(NoSessionTokenCause::Empty))
        ),
        "got {:?}",
        result.map(|_| ())
    );
    assert!(exit.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_default_tunnel_without_tokens_sends_no_setup_naming_the_wallet() {
    let (addr, keys, exit) = exit().await;

    let result = dial(&tunnel(), addr, &keys).await;

    assert!(
        matches!(
            result,
            Err(MultihopError::NoSessionToken(NoSessionTokenCause::Empty))
        ),
        "got {:?}",
        result.map(|_| ())
    );
    assert!(
        exit.seen().is_empty(),
        "the exit receives no setup at all, so none that names the wallet"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_opted_into_the_wallet_without_tokens_sends_the_wallet_request() {
    let (addr, keys, exit) = exit().await;

    let session = dial(&wallet_tunnel(), addr, &keys)
        .await
        .expect("admitted on the wallet");

    assert_eq!(exit.seen(), [SeenSetup::Wallet { names_pubkey: true }]);
    assert!(!session.admission().is_anonymous());
    assert!(session.admission().token().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_session_of_the_process_leads_with_a_token_the_first_does_not_hold() {
    let (addr, keys, exit) = exit().await;
    let tokens = Arc::new(StaticTokens::new(vec![token(1), token(2)]));
    let tunnel = tunnel().with_session_tokens(tokens.clone());

    let first = dial(&tunnel, addr, &keys).await.expect("first session");
    let second = dial(&tunnel, addr, &keys).await.expect("second session");

    assert_eq!(exit.seen(), [tokens_led_by(1), tokens_led_by(2)]);
    assert_eq!(admitted_token(&first), Some(token(1)));
    assert_eq!(admitted_token(&second), Some(token(2)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joining_leg_presents_the_token_its_session_was_admitted_on() {
    // Bonded legs share one serial, hence one sticky tunnel address.
    let (addr, keys, exit) = exit().await;
    let tokens = StaticTokens::new(vec![token(1), token(2)]);
    let first = dial(
        &tunnel().with_session_tokens(Arc::new(tokens.clone())),
        addr,
        &keys,
    )
    .await
    .expect("first leg");

    let joined = dial(&tunnel().joining(&first), addr, &keys)
        .await
        .expect("joined leg");

    assert_eq!(
        exit.seen(),
        [tokens_led_by(1), tokens_led_by(1)],
        "a joining leg presents its session's token, dated like every setup"
    );
    assert_eq!(admitted_token(&joined), Some(token(1)));
    drop(first);
    assert_eq!(tokens.held(), [token(1)], "the joined leg keeps the hold");
    drop(joined);
    assert!(tokens.held().is_empty(), "released with the last leg");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_leg_joining_a_wallet_session_presents_the_wallet() {
    // The leg joins what its session got, even when it could claim a token of
    // its own: a token would land it on another serial and another address.
    let (addr, keys, exit) = exit().await;
    let first = dial(&wallet_tunnel(), addr, &keys)
        .await
        .expect("first leg");
    let joining = wallet_tunnel()
        .with_session_tokens(Arc::new(StaticTokens::new(vec![token(1)])))
        .joining(&first);

    dial(&joining, addr, &keys).await.expect("joined leg");

    assert_eq!(
        exit.seen(),
        [
            SeenSetup::Wallet { names_pubkey: true },
            SeenSetup::Wallet { names_pubkey: true }
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_releases_its_token_when_it_ends() {
    let (addr, keys, _exit) = exit().await;
    let tokens = StaticTokens::new(vec![token(1)]);
    let session = dial(
        &tunnel().with_session_tokens(Arc::new(tokens.clone())),
        addr,
        &keys,
    )
    .await
    .expect("admitted");

    drop(session);

    assert!(tokens.held().is_empty());
}

#[test]
fn a_missing_token_is_retried_and_never_an_account_verdict() {
    for cause in [NoSessionTokenCause::Empty, NoSessionTokenCause::AllRefused] {
        assert_eq!(
            MultihopError::NoSessionToken(cause).retryability(),
            warren_transport::Retryability::RetrySameTarget,
            "{cause}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_live_snapshot_says_whether_the_exit_learned_the_wallet() {
    let (addr, keys, _exit) = exit().await;
    let anonymous = dial(
        &tunnel().with_session_tokens(Arc::new(StaticTokens::new(vec![token(1)]))),
        addr,
        &keys,
    )
    .await
    .expect("admitted on a token");
    let named = dial(&wallet_tunnel(), addr, &keys)
        .await
        .expect("admitted on the wallet");

    assert!(anonymous.metrics_snapshot().anonymous);
    assert!(
        anonymous.metrics().snapshot().anonymous,
        "a detached counters handle answers too"
    );
    assert!(!named.metrics_snapshot().anonymous);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_independent_dial_asks_for_an_address_no_other_session_holds() {
    // The exit keys a v7 session by its serial and renews a serial leased on
    // itself, so two devices leading with one token on one exit are both
    // admitted: the hint is what keeps them off one inner address.
    let (addr, keys, exit) = exit().await;

    dial(
        &tunnel().with_session_tokens(Arc::new(StaticTokens::new(vec![token(1)]))),
        addr,
        &keys,
    )
    .await
    .expect("admitted on a token");
    dial(&wallet_tunnel(), addr, &keys)
        .await
        .expect("admitted on the wallet");

    assert_eq!(exit.placements(), [Some([0, 0, 0, 0]), Some([0, 0, 0, 0])]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resuming_token_dial_names_the_address_its_predecessor_held_and_the_wallet_never_does() {
    // A client back after its session died without a close (a killed process,
    // a tunnel silent past its patience) names the address its predecessor
    // held: on the predecessor's own serial the exit places it there, with the
    // forwarded ports bound to it. The wallet request is one key for every
    // session of the account, so it never names one.
    let (addr, keys, exit) = exit().await;
    let held = std::net::Ipv4Addr::new(10, 66, 4, 7);

    dial(
        &tunnel()
            .with_session_tokens(Arc::new(StaticTokens::new(vec![token(1)])))
            .resuming(held),
        addr,
        &keys,
    )
    .await
    .expect("admitted on a token");
    dial(&wallet_tunnel().resuming(held), addr, &keys)
        .await
        .expect("admitted on the wallet");

    assert_eq!(
        exit.placements(),
        [Some(held.octets()), Some([0, 0, 0, 0])],
        "the token dial names its predecessor's address, the wallet dial an independent start"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joining_leg_asks_for_its_session_address() {
    let (addr, keys, exit) = exit().await;
    let first = dial(
        &tunnel().with_session_tokens(Arc::new(StaticTokens::new(vec![token(1)]))),
        addr,
        &keys,
    )
    .await
    .expect("first leg");

    dial(&tunnel().joining(&first), addr, &keys)
        .await
        .expect("joined leg");

    assert_eq!(
        exit.placements()[1],
        Some(first.assigned_ipv4().octets()),
        "the leg names the address its session holds"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_another_token_cannot_change_ends_the_walk_without_the_wallet() {
    let (addr, keys, exit) = exit().await;
    exit.hold_elsewhere(token(1));
    exit.exhaust_for(token(2));
    let tokens = StaticTokens::new(vec![token(1), token(2), token(3)]);
    let tunnel = tunnel().with_session_tokens(Arc::new(tokens.clone()));

    let result = dial(&tunnel, addr, &keys).await;

    assert!(
        matches!(
            result,
            Err(MultihopError::Setup(
                warren_transport::SetupError::IpExhausted
            ))
        ),
        "got {:?}",
        result.map(|_| ())
    );
    assert_eq!(exit.seen(), [tokens_led_by(1), tokens_led_by(2)]);
    assert!(tokens.held().is_empty(), "no token stays held");
}
