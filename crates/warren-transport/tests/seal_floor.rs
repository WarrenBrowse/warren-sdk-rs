//! The seal floor of a multihop tunnel: a dial whose exit offers no suite at
//! or above it is refused before a packet leaves, and the refusals of both
//! sides read as the same "below the seal floor" condition.

use std::net::UdpSocket;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use warren_transport::{KemSuite, MultihopClientTunnel, MultihopError, Retryability, SetupError};
use warrenguard_multihop::SetupRefusalCode;

#[tokio::test]
async fn a_default_tunnel_refuses_an_exit_without_mlkem_key_before_any_packet() {
    let exit = UdpSocket::bind("127.0.0.1:0").expect("bind a silent exit");
    exit.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("read timeout");
    let tunnel = MultihopClientTunnel::new(SigningKey::from_bytes(&[1u8; 32]));

    let result = tokio::time::timeout(
        Duration::from_secs(2),
        tunnel.connect(
            [7u8; 32],
            [8u8; 32],
            [9u8; 16],
            exit.local_addr().expect("addr"),
        ),
    )
    .await
    .expect("a refusal before the dial answers at once");

    assert!(
        matches!(result, Err(MultihopError::PostQuantumUnavailable)),
        "a default floor must refuse an exit that offers no ML-KEM key"
    );
    let mut buf = [0u8; 2048];
    assert!(
        exit.recv(&mut buf).is_err(),
        "the refusal must come before the first Initial reaches the exit"
    );
}

#[test]
fn the_default_seal_floor_is_xwing() {
    let tunnel = MultihopClientTunnel::new(SigningKey::from_bytes(&[1u8; 32]));

    assert_eq!(tunnel.min_suite(), KemSuite::XWing768);
}

#[test]
fn both_sides_refusing_the_suite_read_as_below_the_seal_floor() {
    let exit_refused = MultihopError::Setup(SetupError::SetupRefused(
        SetupRefusalCode::SealSuiteBelowFloor.code(),
    ));
    let clock_refused =
        MultihopError::Setup(SetupError::SetupRefused(SetupRefusalCode::ClockSkew.code()));

    assert!(MultihopError::PostQuantumUnavailable.is_below_seal_floor());
    assert!(exit_refused.is_below_seal_floor());
    assert!(!clock_refused.is_below_seal_floor());
}

/// With the post-quantum seal, another exit may offer a key: reselect.
#[cfg(feature = "pq-hpke")]
#[test]
fn a_build_with_the_post_quantum_seal_reselects_on_a_seal_floor_refusal() {
    assert_eq!(
        MultihopError::PostQuantumUnavailable.retryability(),
        Retryability::RetryReselect
    );
}

/// Without it, no exit can ever be reached at the default floor: only an
/// update ends it.
#[cfg(not(feature = "pq-hpke"))]
#[test]
fn a_build_without_the_post_quantum_seal_needs_an_update() {
    assert_eq!(
        MultihopError::PostQuantumUnavailable.retryability(),
        Retryability::Fatal(warren_transport::FatalCause::UpdateRequired)
    );
}
