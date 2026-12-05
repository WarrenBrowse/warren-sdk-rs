//! In-process end-to-end test of the multihop datapath: a client completes the
//! HPKE-sealed setup exchange (inner `IpRequest`/`IpAssign`) against a fake exit
//! that re-derives the per-frame crypto independently, then exchanges a sealed
//! data datagram. This validates the handshake real exits require (a sealed
//! `WarrenMultihopFrame` first) without any real network.

use std::net::Ipv4Addr;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use warren_test_support::{spawn_fake_multihop_exit, spawn_migratable_multihop_exit};
use warren_transport::{MultihopClientTunnel, MultihopError};

#[tokio::test(flavor = "multi_thread")]
async fn multihop_setup_assigns_ip_and_sealed_datagram_echoes() {
    let exit_key = SigningKey::from_bytes(&[9u8; 32]);
    let (exit_addr, keys) = spawn_fake_multihop_exit(exit_key).await;

    let tunnel = MultihopClientTunnel::new(SigningKey::from_bytes(&[1u8; 32]))
        .with_min_suite(warren_transport::KemSuite::Dhkem)
        .with_session_admission(warren_transport::SessionAdmission::TokensOrWallet);
    let session = tunnel
        .connect(
            keys.ed25519_pubkey,
            keys.x25519_pubkey,
            keys.exit_id,
            exit_addr,
        )
        .await
        .expect("multihop setup must succeed");

    assert_eq!(session.assigned_ipv4(), Ipv4Addr::new(10, 66, 0, 2));
    assert_eq!(session.assignment().prefix_len, 24);
    assert_eq!(session.assigned_ipv6(), None);

    // A minimal IPv4-shaped packet (first nibble 4): the exit opens it, re-seals
    // it in the reverse direction, and the client decrypts the echo.
    let packet = {
        let mut p = vec![0x45u8, 0, 0, 20];
        p.extend_from_slice(b"warren-multihop-data");
        p
    };
    session.send_packet(&packet).expect("send sealed packet");
    let echoed = session.recv_packet().await.expect("recv sealed echo");
    assert_eq!(
        echoed, packet,
        "the sealed round-trip must preserve the packet"
    );

    // The metrics counters reflect the one packet each way.
    let m = session.metrics_snapshot();
    assert_eq!(m.packets_sent, 1, "one packet sent");
    assert_eq!(m.packets_recv, 1, "one packet received");
    assert_eq!(m.bytes_sent, packet.len() as u64);
    assert_eq!(m.bytes_recv, echoed.len() as u64);
    assert_eq!(m.epoch, 0);

    session.disconnect();
}

#[tokio::test(flavor = "multi_thread")]
async fn cover_traffic_is_sent_then_a_real_packet_still_round_trips() {
    // DAITA cover traffic: a dummy frame is sent (and dropped by the exit), then a
    // real packet still echoes correctly (the dummy advanced the seq without
    // desyncing the datapath), and only the real packet counts as app data.
    let exit_key = SigningKey::from_bytes(&[9u8; 32]);
    let (exit_addr, keys) = spawn_fake_multihop_exit(exit_key).await;
    let session = MultihopClientTunnel::new(SigningKey::from_bytes(&[1u8; 32]))
        .with_min_suite(warren_transport::KemSuite::Dhkem)
        .with_session_admission(warren_transport::SessionAdmission::TokensOrWallet)
        .connect(
            keys.ed25519_pubkey,
            keys.x25519_pubkey,
            keys.exit_id,
            exit_addr,
        )
        .await
        .expect("multihop setup");
    let cover_before = session.metrics_snapshot().cover_packets_sent;

    session.send_cover_traffic(64).expect("send cover traffic");

    let packet = {
        let mut p = vec![0x45u8, 0, 0, 20];
        p.extend_from_slice(b"warren-multihop-data");
        p
    };
    session.send_packet(&packet).expect("send real packet");
    let echoed = session.recv_packet().await.expect("recv real echo");
    assert_eq!(echoed, packet, "the real packet round-trips past the dummy");

    let m = session.metrics_snapshot();
    assert_eq!(
        m.packets_sent, 1,
        "cover traffic is not counted as app data"
    );
    assert_eq!(
        m.cover_packets_sent,
        cover_before + 1,
        "one cover frame was sent"
    );
    session.disconnect();
}

/// A fresh session puts a frame on its connection as soon as its setup
/// completes, before the caller has anything to send. An exit that refreshes a
/// `/v2` session only from the connection's own traffic forgets a session that
/// stays silent for five seconds after its setup, and drops every later frame
/// of it until the next rekey.
#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_session_puts_a_frame_on_its_connection_before_any_traffic() {
    let exit_key = SigningKey::from_bytes(&[9u8; 32]);
    let (exit_addr, keys, observer) = spawn_migratable_multihop_exit(exit_key, true).await;
    let session = MultihopClientTunnel::new(SigningKey::from_bytes(&[1u8; 32]))
        .with_min_suite(warren_transport::KemSuite::Dhkem)
        .with_session_admission(warren_transport::SessionAdmission::TokensOrWallet)
        .connect(
            keys.ed25519_pubkey,
            keys.x25519_pubkey,
            keys.exit_id,
            exit_addr,
        )
        .await
        .expect("multihop setup");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while observer.client_addrs().is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let m = session.metrics_snapshot();
    session.disconnect();
    assert!(
        !observer.client_addrs().is_empty(),
        "the exit received no datagram within a second of the setup"
    );
    assert_eq!(m.packets_sent, 0, "the first frame is never app data");
    assert_eq!(m.cover_packets_sent, 1, "it is counted as the cover it is");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_exit_pubkey_is_rejected() {
    // The TLS peer cannot present a cert matching the wrong pinned identity, so
    // the connect must fail rather than seal traffic to an impostor.
    let exit_key = SigningKey::from_bytes(&[9u8; 32]);
    let (exit_addr, keys) = spawn_fake_multihop_exit(exit_key).await;

    let wrong = SigningKey::from_bytes(&[7u8; 32])
        .verifying_key()
        .to_bytes();
    let tunnel = MultihopClientTunnel::new(SigningKey::from_bytes(&[1u8; 32]))
        .with_min_suite(warren_transport::KemSuite::Dhkem)
        .with_session_admission(warren_transport::SessionAdmission::TokensOrWallet);
    // MultihopSession is intentionally not Debug (it holds secret key material),
    // so assert on the Result shape directly instead of `expect_err`.
    match tunnel
        .connect(wrong, keys.x25519_pubkey, keys.exit_id, exit_addr)
        .await
    {
        Ok(_) => panic!("a mismatched pin must be rejected"),
        // The rejection must come from the identity defense specifically: the TLS
        // raw-public-key pin mismatch fails the QUIC connect, or (had TLS passed)
        // the post-handshake key check trips. Anything else (bind, setup, frame)
        // would mean the impostor was not caught for the right reason.
        Err(err @ (MultihopError::Quic { .. } | MultihopError::ExitIdentityMismatch)) => {
            assert!(
                !err.to_string().is_empty(),
                "the error stays redacted but non-empty"
            );
        }
        Err(other) => panic!("expected an identity-defense rejection, got {other:?}"),
    }
}
