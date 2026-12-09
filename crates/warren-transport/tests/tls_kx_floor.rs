//! The TLS key-exchange floor of a tunnel dial. An exit follows the client's
//! group order, so the client, which lists the post-quantum hybrid first, is
//! the only place the hybrid can be required: it reads the group the
//! handshake settled on and closes a connection below its floor before the
//! setup exchange. The default floor admits every group until the signed
//! floor of an environment raises it.

use ed25519_dalek::SigningKey;
use warren_test_support::{spawn_classical_multihop_exit, spawn_fake_multihop_exit};
use warren_transport::{
    FatalCause, KxFloor, MultihopClientTunnel, MultihopError, Retryability, SessionAdmission,
};

fn tunnel(floor: Option<KxFloor>) -> MultihopClientTunnel {
    let tunnel = MultihopClientTunnel::new(SigningKey::from_bytes(&[1u8; 32]))
        .with_min_suite(warren_transport::KemSuite::Dhkem)
        .with_session_admission(SessionAdmission::TokensOrWallet);
    match floor {
        Some(floor) => tunnel.with_min_tls_kx(floor),
        None => tunnel,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_exit_without_the_hybrid_is_refused_with_a_named_reason() {
    let (exit_addr, keys) = spawn_classical_multihop_exit(SigningKey::from_bytes(&[9u8; 32])).await;
    let Err(error) = tunnel(Some(KxFloor::Hybrid))
        .connect(
            keys.ed25519_pubkey,
            keys.x25519_pubkey,
            keys.exit_id,
            exit_addr,
        )
        .await
    else {
        panic!(
            "an exit that settles on a classical group must not be admitted under the hybrid floor"
        );
    };
    assert!(
        matches!(error, MultihopError::TlsKeyExchangeBelowFloor),
        "got {error:?}"
    );
    assert_eq!(
        error.retryability(),
        Retryability::Fatal(FatalCause::ExitUpdateRequired),
        "only the exit's owner can fix it: the app renders an update of that exit"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_hybrid_floor_admits_an_exit_that_negotiates_the_hybrid() {
    let (exit_addr, keys) = spawn_fake_multihop_exit(SigningKey::from_bytes(&[9u8; 32])).await;
    tunnel(Some(KxFloor::Hybrid))
        .connect(
            keys.ed25519_pubkey,
            keys.x25519_pubkey,
            keys.exit_id,
            exit_addr,
        )
        .await
        .expect("an exit that accepts the hybrid passes the floor");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_floor_raise_reaches_the_next_dial_and_a_later_drop_does_not() {
    let floors =
        warren_transport::SharedClientFloors::new(warren_transport::ClientFloors::compiled(
            warren_transport::KemSuite::Dhkem,
            KxFloor::Classical,
        ));
    let tunnel = tunnel(None).with_signed_floors(floors.clone());
    // A fresh classical exit per dial: the test exit serves one session.
    let dial = || async {
        let (exit_addr, keys) =
            spawn_classical_multihop_exit(SigningKey::from_bytes(&[9u8; 32])).await;
        tunnel
            .connect(
                keys.ed25519_pubkey,
                keys.x25519_pubkey,
                keys.exit_id,
                exit_addr,
            )
            .await
    };
    dial()
        .await
        .expect("before any signed floor a classical exit is dialed");

    assert!(floors.apply_signed(None, Some("hybrid")).raised());
    assert_eq!(tunnel.dial_floors().1, KxFloor::Hybrid);
    let Err(error) = dial().await else {
        panic!("the raise reaches the next dial of the tunnel built before it");
    };
    assert!(
        matches!(error, MultihopError::TlsKeyExchangeBelowFloor),
        "got {error:?}"
    );

    assert!(!floors.apply_signed(None, Some("classical")).raised());
    assert_eq!(tunnel.dial_floors().1, KxFloor::Hybrid);
    let Err(error) = dial().await else {
        panic!("a later directory naming the classical floor lowers nothing");
    };
    assert!(
        matches!(error, MultihopError::TlsKeyExchangeBelowFloor),
        "got {error:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_default_floor_still_dials_an_exit_built_before_the_hybrid() {
    assert_eq!(tunnel(None).min_tls_kx(), KxFloor::Classical);
    let (exit_addr, keys) = spawn_classical_multihop_exit(SigningKey::from_bytes(&[9u8; 32])).await;
    tunnel(None)
        .connect(
            keys.ed25519_pubkey,
            keys.x25519_pubkey,
            keys.exit_id,
            exit_addr,
        )
        .await
        .expect("the default floor admits a classical exit");
}
