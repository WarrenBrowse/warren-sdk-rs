//! Test-only helpers shared across the Warren SDK workspace.
//!
//! This crate is `publish = false` and is only ever a dev-dependency. It exists
//! so the in-process fake exit lives in one place instead of being copy-pasted
//! into every crate's integration tests.

pub mod issuer;
pub mod natpmp;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use ed25519_dalek::SigningKey;
use hpke::aead::ChaCha20Poly1305 as HpkeChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, Serializable, setup_receiver};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::sync::mpsc;
use warren_transport::{default_crypto_provider, make_server_config};
use warren_wire::multihop::{EXIT_ID_LEN, WarrenMultihopFrame};
use warren_wire::{
    SessionToken, TokenRejectCode, WARREN_HPKE_AAD_V1, WARREN_HPKE_VERSION_V1,
    WarrenControlMessage, encode_control, try_decode_control,
};
// The fake exit accepts the same single-home ALPN the real client offers.
use warrenguard_config::ALPN_H3;

/// TCP port the netstack exit echoes on.
pub const NETSTACK_EXIT_PORT: u16 = 9;
/// The exit-side gateway/listen address of the netstack exit.
pub const NETSTACK_EXIT_IP: [u8; 4] = [10, 66, 0, 1];

/// A channel-backed smoltcp device for the exit-side stack.
struct ExitDevice {
    rx: VecDeque<Vec<u8>>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx(mpsc::UnboundedSender<Vec<u8>>);
impl smoltcp::phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl smoltcp::phy::TxToken for Tx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        let _ = self.0.send(buf);
        r
    }
}
impl Device for ExitDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx;
    fn receive(&mut self, _t: SmolInstant) -> Option<(Rx, Tx)> {
        let f = self.rx.pop_front()?;
        Some((Rx(f), Tx(self.tx.clone())))
    }
    fn transmit(&mut self, _t: SmolInstant) -> Option<Tx> {
        Some(Tx(self.tx.clone()))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1280;
        caps.checksum.ipv4 = Checksum::Both;
        caps.checksum.tcp = Checksum::Both;
        caps
    }
}

// ---- Fake multihop exit ----

const WARREN_HPKE_INFO_V1: &[u8] = b"warren/multihop/v1/hpke-info";

type ExitAead = HpkeChaCha20Poly1305;
type ExitKdf = HkdfSha256;
type ExitKem = X25519HkdfSha256;

/// The public half of the key a fake exit opens setups with.
pub type SealPublicKey = [u8; warrenguard_suite::seal::classical::KEY_LEN];

/// The keys a [`spawn_fake_multihop_exit`] publishes, as a client would read
/// them from a verified multihop directory.
pub struct MultihopExitKeys {
    /// Ed25519 TLS / raw-public-key identity (pinned by the client).
    pub ed25519_pubkey: [u8; 32],
    /// X25519 HPKE recipient key the client seals setup + data frames to.
    pub x25519_pubkey: SealPublicKey,
    /// 16-byte cleartext routing tag.
    pub exit_id: [u8; EXIT_ID_LEN],
}

fn exit_aad(exit_id: &[u8; EXIT_ID_LEN], epoch: u32, seq: u64) -> Vec<u8> {
    let mut a = Vec::with_capacity(WARREN_HPKE_AAD_V1.len() + EXIT_ID_LEN + 4 + 8);
    a.extend_from_slice(WARREN_HPKE_AAD_V1);
    a.extend_from_slice(exit_id);
    a.extend_from_slice(&epoch.to_be_bytes());
    a.extend_from_slice(&seq.to_be_bytes());
    a
}

fn exit_export_info(epoch: u32, seq: u64, reverse: bool) -> Vec<u8> {
    let mut i = Vec::with_capacity(WARREN_HPKE_AAD_V1.len() + 4 + 8 + 1);
    i.extend_from_slice(WARREN_HPKE_AAD_V1);
    i.extend_from_slice(&epoch.to_be_bytes());
    i.extend_from_slice(&seq.to_be_bytes());
    if reverse {
        i.push(0x02);
    }
    i
}

/// Open one client->exit frame with the established HPKE receiver context.
fn exit_open(
    ctx: &hpke::aead::AeadCtxR<ExitAead, ExitKdf, ExitKem>,
    exit_id: &[u8; EXIT_ID_LEN],
    frame: &WarrenMultihopFrame,
) -> Option<Vec<u8>> {
    let mut key = [0u8; 32];
    ctx.export(&exit_export_info(frame.epoch, frame.seq, false), &mut key)
        .ok()?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let mut buf = frame.ciphertext.clone();
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&[0u8; 12]),
            &exit_aad(exit_id, frame.epoch, frame.seq),
            &mut buf,
            Tag::from_slice(&frame.aead_tag),
        )
        .ok()?;
    Some(buf)
}

/// Seal one exit->client reply with the reverse-direction key.
fn exit_seal(
    ctx: &hpke::aead::AeadCtxR<ExitAead, ExitKdf, ExitKem>,
    exit_id: &[u8; EXIT_ID_LEN],
    encapsulated_key: [u8; 32],
    plaintext: &[u8],
    epoch: u32,
    seq: u64,
) -> WarrenMultihopFrame {
    let mut key = [0u8; 32];
    ctx.export(&exit_export_info(epoch, seq, true), &mut key)
        .expect("export reverse key");
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&[0u8; 12]),
            &exit_aad(exit_id, epoch, seq),
            &mut buf,
        )
        .expect("seal reverse");
    let mut aead_tag = [0u8; 16];
    aead_tag.copy_from_slice(tag.as_slice());
    WarrenMultihopFrame {
        version: WARREN_HPKE_VERSION_V1,
        exit_id: warren_wire::multihop::ExitId::from_bytes(*exit_id),
        epoch,
        seq,
        encapsulated_key,
        aead_tag,
        ciphertext: buf,
    }
}

/// Spawns an in-process QUIC "exit" that speaks the real multihop handshake:
/// it reads the HPKE-sealed setup frame (inner wallet request, dated or not)
/// off a bidi stream, replies with a sealed `IpAssign` (tunnel IPv4
/// `10.66.0.2`, gateway `10.66.0.1`), then echoes every sealed data datagram
/// back (opening the client frame and re-sealing the same IP packet in the
/// reverse direction).
///
/// Returns the bound address and the exit's published keys. The exit-side HPKE
/// is re-implemented independently of `warren-multihop`, so a green round-trip
/// proves wire interop, not just internal consistency.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_fake_multihop_exit(exit_key: SigningKey) -> (SocketAddr, MultihopExitKeys) {
    spawn_fake_multihop_exit_with(exit_key, default_crypto_provider(), None).await
}

/// [`spawn_fake_multihop_exit`] that proves `node_key` in band, with the
/// node proof `/v2` over its one connection, as an upgraded node does. The
/// proof stream opens once the handshake is done; a client reads it after
/// sending its setup frame, as it reads a real node's.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_proving_multihop_exit(
    exit_key: SigningKey,
    node_key: warrenguard_suite::signature::SigningKey,
) -> (SocketAddr, MultihopExitKeys) {
    spawn_fake_multihop_exit_with(exit_key, default_crypto_provider(), Some(node_key)).await
}

/// [`spawn_fake_multihop_exit`] whose TLS server accepts only the classical
/// groups an exit built before the post-quantum hybrid accepted: the rustls
/// ring default provider, which carries no hybrid, so a dial to it settles on
/// a classical group.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_classical_multihop_exit(exit_key: SigningKey) -> (SocketAddr, MultihopExitKeys) {
    let classical = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    spawn_fake_multihop_exit_with(exit_key, classical, None).await
}

async fn spawn_fake_multihop_exit_with(
    exit_key: SigningKey,
    tls_provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
    node_proof: Option<warrenguard_suite::signature::SigningKey>,
) -> (SocketAddr, MultihopExitKeys) {
    let ed25519_pubkey = exit_key.verifying_key().to_bytes();
    let (recipient_priv, recipient_pub) =
        ExitKem::gen_keypair(&mut rand_core::UnwrapErr(rand_core::OsRng));
    let x25519_pubkey: SealPublicKey = recipient_pub.to_bytes().into();
    let exit_id = [0x11u8; EXIT_ID_LEN];

    let cfg = make_server_config(&exit_key, tls_provider, &[ALPN_H3]).expect("server config");
    let endpoint = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap())
        .expect("server endpoint binds");
    let addr = endpoint.local_addr().expect("local addr");

    tokio::spawn(async move {
        let conn = endpoint
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("conn");
        if let Some(node_key) = &node_proof {
            warrenguard_tls::node_proof::send_node_proof(&conn, &[(node_key, [7; 32])])
                .await
                .expect("node proof sent");
        }
        serve_echo_connection(conn, &recipient_priv, exit_id, None, None).await;
        drop(endpoint);
    });

    (
        addr,
        MultihopExitKeys {
            ed25519_pubkey,
            x25519_pubkey,
            exit_id,
        },
    )
}

/// What a [`spawn_token_multihop_exit`] exit read from one setup request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeenSetup {
    /// A wallet-path `IpRequest` or `IpRequestDated`, and whether it named an
    /// account pubkey.
    Wallet {
        /// `client_pubkey` was present.
        names_pubkey: bool,
    },
    /// A v7 `IpRequestV7`, its tokens in presentation order.
    Tokens(Vec<SessionToken>),
    /// A v7 `IpRequestV7Detailed` or `IpRequestV7Dated` (the detailed request
    /// with a time), its tokens in presentation order.
    DetailedTokens(Vec<SessionToken>),
}

/// The setup requests a [`spawn_token_multihop_exit`] exit read, and the
/// tokens it treats as leased to a session elsewhere in the fleet.
#[derive(Clone)]
pub struct TokenExit {
    seen: Arc<std::sync::Mutex<Vec<SeenSetup>>>,
    placements: Arc<std::sync::Mutex<Vec<Option<[u8; 4]>>>>,
    held_elsewhere: Arc<std::sync::Mutex<Vec<SessionToken>>>,
    invalid: Arc<std::sync::Mutex<Vec<SessionToken>>>,
    exhausted_for: Arc<std::sync::Mutex<Vec<SessionToken>>>,
    /// Set: the exit predates `IpRequestV7Detailed` and answers every one with
    /// the plain `Rejected`, as a deployed exit that cannot decode it does.
    predates_token_detail: Arc<std::sync::atomic::AtomicBool>,
    /// Set: the exit predates the dated setup requests and answers every one
    /// with the plain `Rejected`, as a deployed exit that cannot decode them
    /// does.
    predates_dated_setup: Arc<std::sync::atomic::AtomicBool>,
    /// Set: the exit requires bound sessions and refuses every legacy
    /// (undated) request the way its sender already reads as a policy one.
    requires_bound: Arc<std::sync::atomic::AtomicBool>,
    /// The `SetupRefused` code every dated request is answered with, if any.
    dated_refusal: Arc<std::sync::Mutex<Option<u8>>>,
    /// The time every setup request read carried, in arrival order: `None`
    /// for a legacy request. A dated request the exit could not decode counts
    /// too, unlike in [`TokenExit::seen`].
    dated: Arc<std::sync::Mutex<Vec<Option<u64>>>>,
    /// Every `LeaseRefresh` datagram read, in arrival order: the token it
    /// carried, or `None` for the announcement.
    lease_requests: Arc<std::sync::Mutex<Vec<Option<SessionToken>>>>,
    /// Answers to the next lease refresh requests, one per request: a
    /// `LeaseRefreshAck` status, or `None` to stay silent. Empty: silent.
    lease_script: Arc<std::sync::Mutex<VecDeque<Option<u8>>>>,
    /// A sealed control datagram for every admitted connection, optionally
    /// followed by a close with the given application code.
    downlink: tokio::sync::broadcast::Sender<(WarrenControlMessage, Option<u32>)>,
    /// Accepted connections not closed yet, as the exit sees them.
    open: Arc<AtomicUsize>,
}

impl Default for TokenExit {
    fn default() -> Self {
        Self {
            seen: Arc::default(),
            placements: Arc::default(),
            held_elsewhere: Arc::default(),
            invalid: Arc::default(),
            exhausted_for: Arc::default(),
            predates_token_detail: Arc::default(),
            predates_dated_setup: Arc::default(),
            requires_bound: Arc::default(),
            dated_refusal: Arc::default(),
            dated: Arc::default(),
            lease_requests: Arc::default(),
            lease_script: Arc::default(),
            downlink: tokio::sync::broadcast::channel(16).0,
            open: Arc::default(),
        }
    }
}

/// How a [`TokenExit`] answers one setup request.
enum TokenExitReply {
    Assign,
    Rejected,
    TokenRejected(TokenRejectCode),
    IpExhausted,
    SetupRefused(u8),
}

impl TokenExit {
    /// Every setup request read so far, in arrival order.
    #[must_use]
    pub fn seen(&self) -> Vec<SeenSetup> {
        self.seen.lock().expect("seen-setup lock").clone()
    }

    /// From now on, a v7 request leading with `token` is refused the way a
    /// real exit refuses a serial another session holds: with the sealed
    /// `TokenRejected` (serial in use) for an `IpRequestV7Detailed`, the plain
    /// `Rejected` for an `IpRequestV7`.
    pub fn hold_elsewhere(&self, token: SessionToken) {
        self.held_elsewhere
            .lock()
            .expect("held-token lock")
            .push(token);
    }

    /// From now on, a v7 request leading with `token` is refused as a token
    /// that does not verify: the sealed `TokenRejected` (unspecified) for an
    /// `IpRequestV7Detailed`, the plain `Rejected` for an `IpRequestV7`.
    pub fn refuse_as_invalid(&self, token: SessionToken) {
        self.invalid.lock().expect("invalid-token lock").push(token);
    }

    /// From now on, the exit answers every `IpRequestV7Detailed` with the
    /// plain `Rejected`, as a deployed exit that predates it does.
    pub fn predate_token_detail(&self) {
        self.predates_token_detail
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// From now on, the exit answers every dated setup request with the plain
    /// `Rejected`, as a deployed exit that predates them does.
    pub fn predate_dated_setup(&self) {
        self.predates_dated_setup
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// From now on, the exit decodes the dated setup requests (it was
    /// upgraded) and refuses every legacy one, as an exit that requires bound
    /// sessions does.
    pub fn require_bound_sessions(&self) {
        self.predates_dated_setup
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.requires_bound
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// From now on, the exit answers every dated setup request with the
    /// sealed `SetupRefused` carrying `reason_code` (`1` the clock, `2` a
    /// replay, `3` busy).
    pub fn refuse_dated_setups(&self, reason_code: u8) {
        *self.dated_refusal.lock().expect("dated-refusal lock") = Some(reason_code);
    }

    /// The time every setup request read so far carried, in arrival order:
    /// `None` for a legacy request.
    #[must_use]
    pub fn setup_times(&self) -> Vec<Option<u64>> {
        self.dated.lock().expect("dated-setup lock").clone()
    }

    /// The placement hint (`prefer_ipv4`) of every setup request read so far,
    /// in arrival order.
    #[must_use]
    pub fn placements(&self) -> Vec<Option<[u8; 4]>> {
        self.placements.lock().expect("placement lock").clone()
    }

    /// From now on, a v7 request leading with `token` is answered with the
    /// sealed `IpExhausted`, a refusal that says nothing about the token.
    pub fn exhaust_for(&self, token: SessionToken) {
        self.exhausted_for
            .lock()
            .expect("exhausted-token lock")
            .push(token);
    }

    /// Every `LeaseRefresh` read so far, in arrival order: the token it
    /// carried, or `None` for the capability announcement.
    #[must_use]
    pub fn lease_requests(&self) -> Vec<Option<SessionToken>> {
        self.lease_requests
            .lock()
            .expect("lease-request lock")
            .clone()
    }

    /// Answers the next lease refresh requests in order, one `statuses` item
    /// per request: `Some(status)` sends a `LeaseRefreshAck` with it, `None`
    /// stays silent. A request past the script is not answered.
    pub fn answer_lease_requests(&self, statuses: impl IntoIterator<Item = Option<u8>>) {
        self.lease_script
            .lock()
            .expect("lease-script lock")
            .extend(statuses);
    }

    /// How many accepted connections are still open, as the exit sees them.
    #[must_use]
    pub fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }

    /// Sends `message`, sealed, to every admitted connection, and closes each
    /// one right after with application code `close` when it is `Some`.
    pub fn send_control(&self, message: WarrenControlMessage, close: Option<u32>) {
        let _ = self.downlink.send((message, close));
    }

    /// Records a lease refresh request and picks its answer.
    fn lease_answer(&self, session_token: Option<SessionToken>) -> Option<u8> {
        self.lease_requests
            .lock()
            .expect("lease-request lock")
            .push(session_token);
        self.lease_script
            .lock()
            .expect("lease-script lock")
            .pop_front()
            .flatten()
    }

    /// Records `request` and picks the answer.
    fn answer(&self, request: &WarrenControlMessage) -> TokenExitReply {
        let dated_at = request.setup_unix_secs();
        self.dated.lock().expect("dated-setup lock").push(dated_at);
        let dated = dated_at.is_some();
        // An exit that predates the detailed token request predates the dated
        // requests too, which came later.
        if dated
            && (self
                .predates_dated_setup
                .load(std::sync::atomic::Ordering::Relaxed)
                || self
                    .predates_token_detail
                    .load(std::sync::atomic::Ordering::Relaxed))
        {
            return TokenExitReply::Rejected;
        }
        // A dated request reads as its legacy kind: a dated token request is
        // answered as a detailed one.
        let (seen, placement, lead) = match request {
            WarrenControlMessage::IpRequest {
                client_pubkey,
                prefer_ipv4,
                ..
            }
            | WarrenControlMessage::IpRequestDated {
                client_pubkey,
                prefer_ipv4,
                ..
            } => (
                SeenSetup::Wallet {
                    names_pubkey: client_pubkey.is_some(),
                },
                *prefer_ipv4,
                None,
            ),
            WarrenControlMessage::IpRequestV7 {
                session_tokens,
                prefer_ipv4,
                ..
            } => (
                SeenSetup::Tokens(session_tokens.clone()),
                *prefer_ipv4,
                session_tokens.first().copied(),
            ),
            WarrenControlMessage::IpRequestV7Detailed {
                session_tokens,
                prefer_ipv4,
                ..
            }
            | WarrenControlMessage::IpRequestV7Dated {
                session_tokens,
                prefer_ipv4,
                ..
            } => (
                SeenSetup::DetailedTokens(session_tokens.clone()),
                *prefer_ipv4,
                session_tokens.first().copied(),
            ),
            other => panic!("expected a setup request, got {other:?}"),
        };
        let detailed = matches!(seen, SeenSetup::DetailedTokens(_));
        self.seen.lock().expect("seen-setup lock").push(seen);
        self.placements
            .lock()
            .expect("placement lock")
            .push(placement);
        if !dated
            && self
                .requires_bound
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return if detailed {
                TokenExitReply::TokenRejected(TokenRejectCode::Unspecified)
            } else {
                TokenExitReply::Rejected
            };
        }
        if let (true, Some(code)) = (
            dated,
            *self.dated_refusal.lock().expect("dated-refusal lock"),
        ) {
            return TokenExitReply::SetupRefused(code);
        }
        let Some(lead) = lead else {
            return TokenExitReply::Assign;
        };
        let refusal = |code: TokenRejectCode| {
            if detailed {
                TokenExitReply::TokenRejected(code)
            } else {
                TokenExitReply::Rejected
            }
        };
        if detailed
            && self
                .predates_token_detail
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            TokenExitReply::Rejected
        } else if self
            .held_elsewhere
            .lock()
            .expect("held-token lock")
            .contains(&lead)
        {
            refusal(TokenRejectCode::SerialInUse)
        } else if self
            .invalid
            .lock()
            .expect("invalid-token lock")
            .contains(&lead)
        {
            refusal(TokenRejectCode::Unspecified)
        } else if self
            .exhausted_for
            .lock()
            .expect("exhausted-token lock")
            .contains(&lead)
        {
            TokenExitReply::IpExhausted
        } else {
            TokenExitReply::Assign
        }
    }
}

/// Spawns a loopback multihop exit that serves every connection, admits both
/// the v6 wallet request and the v7 token request, records each one in the
/// returned [`TokenExit`], and refuses a v7 request whose lead token it was
/// told is held elsewhere ([`TokenExit::hold_elsewhere`]).
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_token_multihop_exit(
    exit_key: SigningKey,
) -> (SocketAddr, MultihopExitKeys, TokenExit) {
    spawn_token_multihop_exit_with_id(exit_key, [0x11u8; EXIT_ID_LEN]).await
}

/// [`spawn_token_multihop_exit`] under the routing tag `exit_id`, for a test
/// that needs two exits a client tells apart.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_token_multihop_exit_with_id(
    exit_key: SigningKey,
    exit_id: [u8; EXIT_ID_LEN],
) -> (SocketAddr, MultihopExitKeys, TokenExit) {
    let (addr, keys, exit, _) = spawn_token_exit(exit_key, exit_id).await;
    (addr, keys, exit)
}

/// [`spawn_token_multihop_exit`] whose seal key the test rotates, as an exit
/// that draws its seal keys at random erases each set at the end of its
/// window. The returned [`MultihopExitKeys`] carry the first key.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_rotating_multihop_exit(
    exit_key: SigningKey,
) -> (SocketAddr, MultihopExitKeys, TokenExit, SealKeyRotation) {
    spawn_token_exit(exit_key, [0x11u8; EXIT_ID_LEN]).await
}

type ExitSealKey = <ExitKem as KemTrait>::PrivateKey;

/// The seal key a [`spawn_rotating_multihop_exit`] exit holds, and the
/// sessions it serves.
#[derive(Clone)]
pub struct SealKeyRotation {
    held: Arc<std::sync::Mutex<Arc<ExitSealKey>>>,
    sessions: Arc<std::sync::Mutex<Vec<quinn::Connection>>>,
}

impl SealKeyRotation {
    fn drawn() -> (Self, SealPublicKey) {
        let (private, public) = ExitKem::gen_keypair(&mut rand_core::UnwrapErr(rand_core::OsRng));
        let rotation = Self {
            held: Arc::new(std::sync::Mutex::new(Arc::new(private))),
            sessions: Arc::default(),
        };
        (rotation, public.to_bytes().into())
    }

    fn held(&self) -> Arc<ExitSealKey> {
        Arc::clone(&self.held.lock().expect("seal key lock"))
    }

    /// Draws a new seal key and erases the one held until now: a setup
    /// sealed to the erased key no longer opens. Returns the new public key.
    ///
    /// # Panics
    ///
    /// Panics if a holder of the lock panicked (test helper).
    #[must_use]
    pub fn rotate(&self) -> SealPublicKey {
        let (private, public) = ExitKem::gen_keypair(&mut rand_core::UnwrapErr(rand_core::OsRng));
        *self.held.lock().expect("seal key lock") = Arc::new(private);
        public.to_bytes().into()
    }

    /// Closes every session the exit serves, which a supervised client
    /// redials.
    ///
    /// # Panics
    ///
    /// Panics if a holder of the lock panicked (test helper).
    pub fn drop_sessions(&self) {
        for session in self.sessions.lock().expect("sessions lock").drain(..) {
            session.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

async fn spawn_token_exit(
    exit_key: SigningKey,
    exit_id: [u8; EXIT_ID_LEN],
) -> (SocketAddr, MultihopExitKeys, TokenExit, SealKeyRotation) {
    let ed25519_pubkey = exit_key.verifying_key().to_bytes();
    let (rotation, x25519_pubkey) = SealKeyRotation::drawn();

    let cfg = make_server_config(&exit_key, default_crypto_provider(), &[ALPN_H3])
        .expect("server config");
    let endpoint = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap())
        .expect("server endpoint binds");
    let addr = endpoint.local_addr().expect("local addr");

    let exit = TokenExit::default();
    let served = exit.clone();
    let keys = rotation.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                continue;
            };
            served.open.fetch_add(1, Ordering::SeqCst);
            let open = Arc::clone(&served.open);
            let closing = conn.clone();
            tokio::spawn(async move {
                closing.closed().await;
                open.fetch_sub(1, Ordering::SeqCst);
            });
            keys.sessions
                .lock()
                .expect("sessions lock")
                .push(conn.clone());
            let recipient_priv = keys.held();
            let served = served.clone();
            tokio::spawn(async move {
                serve_echo_connection(conn, &recipient_priv, exit_id, None, Some(&served)).await;
            });
        }
    });

    (
        addr,
        MultihopExitKeys {
            ed25519_pubkey,
            x25519_pubkey,
            exit_id,
        },
        exit,
        rotation,
    )
}

/// Serves ONE accepted multihop connection: reads the HPKE-sealed setup frame
/// (inner setup request), replies with a sealed `IpAssign`, then echoes every
/// sealed data datagram back.
///
/// `seen_addrs`, when wired, records the client source address quinn currently
/// attributes to this connection on each datagram, so a test can observe a QUIC
/// path MIGRATION (the address moves under one connection) as something
/// distinct from a redial (a second accept). `tokens`, when wired, records the
/// setup request and may refuse it (see [`TokenExit`]); without it only the v6
/// request is accepted.
///
/// # Panics
///
/// Panics on any handshake failure (test helper).
async fn serve_echo_connection(
    conn: quinn::Connection,
    recipient_priv: &<ExitKem as KemTrait>::PrivateKey,
    exit_id: [u8; EXIT_ID_LEN],
    seen_addrs: Option<Arc<std::sync::Mutex<Vec<SocketAddr>>>>,
    tokens: Option<&TokenExit>,
) {
    let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
    let request_bytes = recv.read_to_end(65536).await.expect("read setup request");
    let request = WarrenMultihopFrame::decode(&request_bytes).expect("decode request frame");
    assert_eq!(
        request.exit_id.as_bytes(),
        &exit_id,
        "setup frame exit_id must match"
    );

    let encapped =
        <ExitKem as KemTrait>::EncappedKey::from_bytes(&request.encapsulated_key).unwrap();
    let ctx = setup_receiver::<ExitAead, ExitKdf, ExitKem>(
        &OpModeR::Base,
        recipient_priv,
        &encapped,
        WARREN_HPKE_INFO_V1,
    )
    .expect("setup_receiver");

    let Some(plaintext) = exit_open(&ctx, &exit_id, &request) else {
        // Sealed to a key this exit does not hold, or no longer holds.
        conn.close(quinn::VarInt::from_u32(0), b"");
        return;
    };
    let setup = try_decode_control(&plaintext)
        .expect("decode control")
        .expect("control present");
    let refusal = match tokens.map(|tokens| tokens.answer(&setup)) {
        Some(TokenExitReply::Rejected) => Some(WarrenControlMessage::Rejected),
        Some(TokenExitReply::TokenRejected(code)) => Some(WarrenControlMessage::TokenRejected {
            reason_code: code.code(),
        }),
        Some(TokenExitReply::IpExhausted) => Some(WarrenControlMessage::IpExhausted),
        Some(TokenExitReply::SetupRefused(reason_code)) => {
            Some(WarrenControlMessage::SetupRefused { reason_code })
        }
        Some(TokenExitReply::Assign) => None,
        None => match setup {
            WarrenControlMessage::IpRequest { .. }
            | WarrenControlMessage::IpRequestDated { .. } => None,
            other => panic!("expected a wallet request, got {other:?}"),
        },
    };
    if let Some(refusal) = refusal {
        let reply = encode_control(&refusal).expect("encode the refusal");
        let frame = exit_seal(
            &ctx,
            &exit_id,
            request.encapsulated_key,
            &reply,
            request.epoch,
            0,
        );
        send.write_all(&frame.encode().expect("encode reply"))
            .await
            .expect("write reply");
        send.finish().expect("finish reply");
        conn.closed().await;
        return;
    }

    let assign = WarrenControlMessage::IpAssign {
        ipv4: [10, 66, 0, 2],
        prefix_len: 24,
        gateway_ipv4: [10, 66, 0, 1],
        ipv6: None,
        prefix_len_v6: 0,
        gateway_ipv6: None,
        daita_spec: None,
    };
    let reply_plaintext = encode_control(&assign).expect("encode IpAssign");
    // Reverse seq starts at 0 for the setup reply; data replies use 1, 2, ...
    let reply_frame = exit_seal(
        &ctx,
        &exit_id,
        request.encapsulated_key,
        &reply_plaintext,
        request.epoch,
        0,
    );
    send.write_all(&reply_frame.encode().expect("encode reply"))
        .await
        .expect("write reply");
    send.finish().expect("finish reply");

    let mut reverse_seq: u64 = 1;
    let mut downlink = tokens.map(|tokens| tokens.downlink.subscribe());
    loop {
        let dg = tokio::select! {
            dg = conn.read_datagram() => match dg {
                Ok(dg) => dg,
                Err(_) => break,
            },
            Some((message, close)) = next_downlink(downlink.as_mut()) => {
                let plaintext = encode_control(&message).expect("encode downlink control");
                let frame = exit_seal(
                    &ctx,
                    &exit_id,
                    request.encapsulated_key,
                    &plaintext,
                    request.epoch,
                    reverse_seq,
                );
                reverse_seq += 1;
                let _ = conn.send_datagram(frame.encode().expect("encode downlink").into());
                if let Some(code) = close {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    conn.close(quinn::VarInt::from_u32(code), &[]);
                    return;
                }
                continue;
            }
        };
        if let Some(seen) = seen_addrs.as_ref() {
            let remote = conn.remote_address();
            let mut seen = seen.lock().expect("seen-address lock");
            if seen.last() != Some(&remote) {
                seen.push(remote);
            }
        }
        let Ok(frame) = WarrenMultihopFrame::decode(&dg) else {
            continue;
        };
        if frame.exit_id.as_bytes() != &exit_id {
            continue;
        }
        let Some(ip_packet) = exit_open(&ctx, &exit_id, &frame) else {
            continue;
        };
        if let (Some(tokens), Ok(Some(WarrenControlMessage::LeaseRefresh { session_token }))) =
            (tokens, try_decode_control(&ip_packet))
        {
            if let Some(status) = tokens.lease_answer(session_token.map(|token| *token)) {
                let ack = encode_control(&WarrenControlMessage::LeaseRefreshAck { status })
                    .expect("encode LeaseRefreshAck");
                let frame = exit_seal(
                    &ctx,
                    &exit_id,
                    request.encapsulated_key,
                    &ack,
                    frame.epoch,
                    reverse_seq,
                );
                reverse_seq += 1;
                let _ = conn.send_datagram(frame.encode().expect("encode ack").into());
            }
            continue;
        }
        let echo = exit_seal(
            &ctx,
            &exit_id,
            request.encapsulated_key,
            &ip_packet,
            frame.epoch,
            reverse_seq,
        );
        reverse_seq += 1;
        if send_ends_session(&conn.send_datagram(echo.encode().expect("encode echo").into())) {
            break;
        }
    }
}

/// Whether a datagram the fake exit failed to send ends its session. As on a
/// real exit, only a connection that can no longer carry datagrams does: a
/// datagram larger than this side's current path MTU estimate is dropped. The
/// client can send one in the first round trips, its own estimate rising
/// before the exit's, and an echo of it that closed the session made the
/// client redial a healthy tunnel.
fn send_ends_session(sent: &Result<(), quinn::SendDatagramError>) -> bool {
    !matches!(sent, Ok(()) | Err(quinn::SendDatagramError::TooLarge))
}

/// The next downlink control message a test queued, or never when the exit
/// has no downlink.
async fn next_downlink(
    rx: Option<&mut tokio::sync::broadcast::Receiver<(WarrenControlMessage, Option<u32>)>>,
) -> Option<(WarrenControlMessage, Option<u32>)> {
    match rx {
        Some(rx) => rx.recv().await.ok(),
        None => std::future::pending().await,
    }
}

/// What a [`spawn_migratable_multihop_exit`] exit observed, shared with the
/// test that spawned it.
#[derive(Clone, Default)]
pub struct ExitObserver {
    accepts: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    client_addrs: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
}

impl ExitObserver {
    /// How many QUIC handshakes the exit has accepted. A client that migrated
    /// its path shows ONE; a client that redialed shows one per dial.
    #[must_use]
    pub fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }

    /// How many accepted connections are still open, as the exit sees them:
    /// a client that left an exit and still holds its session keeps it here.
    #[must_use]
    pub fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }

    /// The successive client source addresses seen on the accepted
    /// connection(s), in order and without immediate repeats. Two entries with
    /// a single accept is a QUIC path migration.
    #[must_use]
    pub fn client_addrs(&self) -> Vec<SocketAddr> {
        self.client_addrs.lock().expect("seen-address lock").clone()
    }
}

/// Spawns a loopback multihop exit that serves EVERY incoming connection (not
/// only the first, unlike [`spawn_fake_multihop_exit`]) and reports what it saw
/// through an [`ExitObserver`]: accept count and client source addresses.
///
/// `migration` mirrors the relay's `quinn::ServerConfig::migration`. With
/// `false`, quinn drops datagrams arriving from a moved client, which is how a
/// test models a migration that dead-ends and must fall back to a redial.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_migratable_multihop_exit(
    exit_key: SigningKey,
    migration: bool,
) -> (SocketAddr, MultihopExitKeys, ExitObserver) {
    spawn_observed_multihop_exit(exit_key, [0x11u8; EXIT_ID_LEN], migration).await
}

/// [`spawn_migratable_multihop_exit`] under the exit id `exit_id`, so a test
/// can list several exits the client tells apart.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_observed_multihop_exit(
    exit_key: SigningKey,
    exit_id: [u8; EXIT_ID_LEN],
    migration: bool,
) -> (SocketAddr, MultihopExitKeys, ExitObserver) {
    let ed25519_pubkey = exit_key.verifying_key().to_bytes();
    let (recipient_priv, recipient_pub) =
        ExitKem::gen_keypair(&mut rand_core::UnwrapErr(rand_core::OsRng));
    let x25519_pubkey: SealPublicKey = recipient_pub.to_bytes().into();

    let mut cfg = make_server_config(&exit_key, default_crypto_provider(), &[ALPN_H3])
        .expect("server config");
    cfg.migration(migration);
    let endpoint = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap())
        .expect("server endpoint binds");
    let addr = endpoint.local_addr().expect("local addr");

    let observer = ExitObserver::default();
    let spawned = observer.clone();
    tokio::spawn(async move {
        let recipient_priv = Arc::new(recipient_priv);
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                continue;
            };
            spawned.accepts.fetch_add(1, Ordering::SeqCst);
            spawned.open.fetch_add(1, Ordering::SeqCst);
            let open = Arc::clone(&spawned.open);
            let closing = conn.clone();
            tokio::spawn(async move {
                closing.closed().await;
                open.fetch_sub(1, Ordering::SeqCst);
            });
            let recipient_priv = Arc::clone(&recipient_priv);
            let addrs = Arc::clone(&spawned.client_addrs);
            tokio::spawn(async move {
                serve_echo_connection(conn, &recipient_priv, exit_id, Some(addrs), None).await;
            });
        }
    });

    (
        addr,
        MultihopExitKeys {
            ed25519_pubkey,
            x25519_pubkey,
            exit_id,
        },
        observer,
    )
}

/// Spawns a loopback multihop exit drained for maintenance: it completes every
/// QUIC handshake, reads the setup request, then closes the connection with
/// the engine's drain code (`WARREN_MH_DRAINING`) instead of answering it.
/// The client always sees its setup round-trip closed by the peer, whatever
/// the scheduling. The [`ExitObserver`] counts the dials it refused.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_draining_multihop_exit(
    exit_key: SigningKey,
    exit_id: [u8; EXIT_ID_LEN],
) -> (SocketAddr, MultihopExitKeys, ExitObserver) {
    let ed25519_pubkey = exit_key.verifying_key().to_bytes();
    let (_recipient_priv, recipient_pub) =
        ExitKem::gen_keypair(&mut rand_core::UnwrapErr(rand_core::OsRng));
    let x25519_pubkey: SealPublicKey = recipient_pub.to_bytes().into();

    let cfg = make_server_config(&exit_key, default_crypto_provider(), &[ALPN_H3])
        .expect("server config");
    let endpoint = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap())
        .expect("server endpoint binds");
    let addr = endpoint.local_addr().expect("local addr");

    let observer = ExitObserver::default();
    let spawned = observer.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                continue;
            };
            spawned.accepts.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                // The send half outlives the close, as on a real exit: quinn
                // finishes a send stream dropped before `close`, and a client
                // that reads that empty reply ahead of the close decodes it
                // instead of seeing the drain code.
                let mut send_half = None;
                if let Ok((send, mut recv)) = conn.accept_bi().await {
                    send_half = Some(send);
                    let _ = recv.read_to_end(65536).await;
                }
                conn.close(
                    quinn::VarInt::from_u32(warrenguard_multihop::WARREN_MH_DRAINING),
                    &[],
                );
                drop(send_half);
            });
        }
    });

    (
        addr,
        MultihopExitKeys {
            ed25519_pubkey,
            x25519_pubkey,
            exit_id,
        },
        observer,
    )
}

/// Spawns a loopback endpoint that refuses every QUIC connection at the
/// handshake (`CONNECTION_REFUSED`), as an exit whose server is restarting
/// does. The [`ExitObserver`] counts the attempts it refused.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_refusing_multihop_exit(
    exit_key: SigningKey,
    exit_id: [u8; EXIT_ID_LEN],
) -> (SocketAddr, MultihopExitKeys, ExitObserver) {
    let ed25519_pubkey = exit_key.verifying_key().to_bytes();
    let (_recipient_priv, recipient_pub) =
        ExitKem::gen_keypair(&mut rand_core::UnwrapErr(rand_core::OsRng));
    let x25519_pubkey: SealPublicKey = recipient_pub.to_bytes().into();
    let cfg = make_server_config(&exit_key, default_crypto_provider(), &[ALPN_H3])
        .expect("server config");
    let endpoint = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap())
        .expect("server endpoint binds");
    let addr = endpoint.local_addr().expect("local addr");
    let observer = ExitObserver::default();
    let spawned = observer.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            spawned.accepts.fetch_add(1, Ordering::SeqCst);
            incoming.refuse();
        }
    });
    (
        addr,
        MultihopExitKeys {
            ed25519_pubkey,
            x25519_pubkey,
            exit_id,
        },
        observer,
    )
}

/// Spawns a multihop QUIC "exit" that completes the HPKE-sealed setup exchange
/// and then terminates inner TCP with a real server-side smoltcp stack at
/// `10.66.0.1:9`, echoing the payload. Every data datagram is opened on the way
/// in and re-sealed on the way out, so this exercises the full non-root proxy
/// datapath over the handshake real exits require.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_netstack_multihop_exit(exit_key: SigningKey) -> (SocketAddr, MultihopExitKeys) {
    let (addr, keys, _control) =
        spawn_netstack_exit_with_control(exit_key, [0x11u8; EXIT_ID_LEN]).await;
    (addr, keys)
}

/// What a test does to a [`spawn_draining_netstack_exit`] exit, and sees of it.
#[derive(Clone)]
pub struct NetstackExitControl {
    drain: Arc<tokio::sync::watch::Sender<Option<u64>>>,
    open: Arc<AtomicUsize>,
}

impl NetstackExitControl {
    /// Sends the session a sealed `ExitDraining` advisory with this deadline,
    /// and keeps serving it, as a real exit does until its deadline.
    pub fn drain(&self, deadline_unix_secs: u64) {
        let _ = self.drain.send(Some(deadline_unix_secs));
    }

    /// Whether the session is still open, as the exit sees it (0 or 1).
    #[must_use]
    pub fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }
}

/// [`spawn_netstack_multihop_exit`] under `exit_id`, which a test can drain
/// while its TCP echo keeps answering.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_draining_netstack_exit(
    exit_key: SigningKey,
    exit_id: [u8; EXIT_ID_LEN],
) -> (SocketAddr, MultihopExitKeys, NetstackExitControl) {
    spawn_netstack_exit_with_control(exit_key, exit_id).await
}

/// The advisory deadline a test asked for next, or never without one.
async fn next_drain(rx: &mut tokio::sync::watch::Receiver<Option<u64>>) -> u64 {
    loop {
        if rx.changed().await.is_err() {
            return std::future::pending().await;
        }
        if let Some(deadline) = *rx.borrow_and_update() {
            return deadline;
        }
    }
}

async fn spawn_netstack_exit_with_control(
    exit_key: SigningKey,
    exit_id: [u8; EXIT_ID_LEN],
) -> (SocketAddr, MultihopExitKeys, NetstackExitControl) {
    let ed25519_pubkey = exit_key.verifying_key().to_bytes();
    let (recipient_priv, recipient_pub) =
        ExitKem::gen_keypair(&mut rand_core::UnwrapErr(rand_core::OsRng));
    let x25519_pubkey: SealPublicKey = recipient_pub.to_bytes().into();
    let (drain_tx, mut drain_rx) = tokio::sync::watch::channel(None);
    let control = NetstackExitControl {
        drain: Arc::new(drain_tx),
        open: Arc::default(),
    };
    let open = Arc::clone(&control.open);

    let cfg = make_server_config(&exit_key, default_crypto_provider(), &[ALPN_H3])
        .expect("server config");
    let endpoint = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap())
        .expect("server endpoint binds");
    let addr = endpoint.local_addr().expect("local addr");

    tokio::spawn(async move {
        let conn = endpoint
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("conn");
        open.fetch_add(1, Ordering::SeqCst);
        let closing = conn.clone();
        tokio::spawn(async move {
            closing.closed().await;
            open.fetch_sub(1, Ordering::SeqCst);
        });
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
        let request_bytes = recv.read_to_end(65536).await.expect("read setup request");
        let request = WarrenMultihopFrame::decode(&request_bytes).expect("decode request");
        let encapped =
            <ExitKem as KemTrait>::EncappedKey::from_bytes(&request.encapsulated_key).unwrap();
        let ctx = setup_receiver::<ExitAead, ExitKdf, ExitKem>(
            &OpModeR::Base,
            &recipient_priv,
            &encapped,
            WARREN_HPKE_INFO_V1,
        )
        .expect("setup_receiver");
        let _ = exit_open(&ctx, &exit_id, &request).expect("open setup request");

        let assign = WarrenControlMessage::IpAssign {
            ipv4: [10, 66, 0, 2],
            prefix_len: 24,
            gateway_ipv4: [10, 66, 0, 1],
            ipv6: None,
            prefix_len_v6: 0,
            gateway_ipv6: None,
            daita_spec: None,
        };
        let reply = exit_seal(
            &ctx,
            &exit_id,
            request.encapsulated_key,
            &encode_control(&assign).expect("encode IpAssign"),
            request.epoch,
            0,
        );
        send.write_all(&reply.encode().expect("encode reply"))
            .await
            .expect("write reply");
        send.finish().expect("finish reply");

        // Outbound IP packets from the smoltcp stack are queued here, then sealed
        // and sent in the main loop (single task: keeps the HPKE ctx local).
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut device = ExitDevice {
            rx: VecDeque::new(),
            tx: out_tx,
        };
        let base = tokio::time::Instant::now();
        let now = || {
            SmolInstant::from_micros(i64::try_from(base.elapsed().as_micros()).unwrap_or(i64::MAX))
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x4558_4954_0002;
        let mut iface = Interface::new(config, &mut device, now());
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 66, 0, 1), 16));
        });
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        ));
        sockets
            .get_mut::<tcp::Socket<'_>>(handle)
            .listen(NETSTACK_EXIT_PORT)
            .expect("listen");

        let epoch = request.epoch;
        let mut reverse_seq: u64 = 1;
        loop {
            let _ = iface.poll(now(), &mut device, &mut sockets);
            let sock = sockets.get_mut::<tcp::Socket<'_>>(handle);
            let mut buf = [0u8; 4096];
            while sock.can_recv() && sock.can_send() {
                match sock.recv_slice(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = sock.send_slice(&buf[..n]);
                    }
                }
            }
            // Seal and send everything smoltcp produced this turn.
            while let Ok(ip_packet) = out_rx.try_recv() {
                let frame = exit_seal(
                    &ctx,
                    &exit_id,
                    request.encapsulated_key,
                    &ip_packet,
                    epoch,
                    reverse_seq,
                );
                reverse_seq += 1;
                if send_ends_session(
                    &conn.send_datagram(frame.encode().expect("encode out frame").into()),
                ) {
                    return;
                }
            }
            let delay = iface
                .poll_delay(now(), &sockets)
                .map(|d| std::time::Duration::from_micros(d.total_micros()))
                .unwrap_or_else(|| std::time::Duration::from_millis(5));
            tokio::select! {
                dg = conn.read_datagram() => match dg {
                    Ok(datagram) => {
                        if let Ok(frame) = WarrenMultihopFrame::decode(&datagram)
                            && frame.exit_id.as_bytes() == &exit_id
                            && let Some(ip) = exit_open(&ctx, &exit_id, &frame)
                        {
                            device.rx.push_back(ip);
                        }
                    }
                    Err(_) => break,
                },
                deadline_unix_secs = next_drain(&mut drain_rx) => {
                    let advisory = WarrenControlMessage::ExitDraining {
                        deadline_unix_secs,
                        reason_code: 0,
                    };
                    let frame = exit_seal(
                        &ctx,
                        &exit_id,
                        request.encapsulated_key,
                        &encode_control(&advisory).expect("encode advisory"),
                        epoch,
                        reverse_seq,
                    );
                    reverse_seq += 1;
                    let _ = conn.send_datagram(frame.encode().expect("encode advisory").into());
                }
                _ = tokio::time::sleep(delay) => {}
            }
        }
        drop(endpoint);
    });

    (
        addr,
        MultihopExitKeys {
            ed25519_pubkey,
            x25519_pubkey,
            exit_id,
        },
        control,
    )
}

/// Spawns a multihop exit that, after the sealed setup, REPLAYS each data reply:
/// it seals the echo once and sends it twice with the SAME `(epoch, seq)`. A
/// correct client returns each opened packet exactly once (the duplicate is
/// dropped by the reverse-direction anti-replay window). Used to regression-test
/// the data-plane verify-then-record ordering.
///
/// # Panics
///
/// Panics on any setup failure (test helper).
pub async fn spawn_replaying_multihop_exit(exit_key: SigningKey) -> (SocketAddr, MultihopExitKeys) {
    let ed25519_pubkey = exit_key.verifying_key().to_bytes();
    let (recipient_priv, recipient_pub) =
        ExitKem::gen_keypair(&mut rand_core::UnwrapErr(rand_core::OsRng));
    let x25519_pubkey: SealPublicKey = recipient_pub.to_bytes().into();
    let exit_id = [0x11u8; EXIT_ID_LEN];

    let cfg = make_server_config(&exit_key, default_crypto_provider(), &[ALPN_H3])
        .expect("server config");
    let endpoint = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap())
        .expect("server endpoint binds");
    let addr = endpoint.local_addr().expect("local addr");

    tokio::spawn(async move {
        let conn = endpoint
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("conn");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
        let request_bytes = recv.read_to_end(65536).await.expect("read setup request");
        let request = WarrenMultihopFrame::decode(&request_bytes).expect("decode request");
        let encapped =
            <ExitKem as KemTrait>::EncappedKey::from_bytes(&request.encapsulated_key).unwrap();
        let ctx = setup_receiver::<ExitAead, ExitKdf, ExitKem>(
            &OpModeR::Base,
            &recipient_priv,
            &encapped,
            WARREN_HPKE_INFO_V1,
        )
        .expect("setup_receiver");
        let _ = exit_open(&ctx, &exit_id, &request).expect("open setup request");

        let assign = WarrenControlMessage::IpAssign {
            ipv4: [10, 66, 0, 2],
            prefix_len: 24,
            gateway_ipv4: [10, 66, 0, 1],
            ipv6: None,
            prefix_len_v6: 0,
            gateway_ipv6: None,
            daita_spec: None,
        };
        let reply = exit_seal(
            &ctx,
            &exit_id,
            request.encapsulated_key,
            &encode_control(&assign).expect("encode IpAssign"),
            request.epoch,
            0,
        );
        send.write_all(&reply.encode().expect("encode reply"))
            .await
            .expect("write reply");
        send.finish().expect("finish reply");

        let mut reverse_seq: u64 = 1;
        while let Ok(datagram) = conn.read_datagram().await {
            let Ok(frame) = WarrenMultihopFrame::decode(&datagram) else {
                continue;
            };
            if frame.exit_id.as_bytes() != &exit_id {
                continue;
            }
            let Some(ip) = exit_open(&ctx, &exit_id, &frame) else {
                continue;
            };
            let echo = exit_seal(
                &ctx,
                &exit_id,
                request.encapsulated_key,
                &ip,
                frame.epoch,
                reverse_seq,
            );
            reverse_seq += 1;
            let bytes = echo.encode().expect("encode echo");
            // Send the identical sealed frame TWICE (same seq): the client must
            // accept it once and drop the replay.
            if send_ends_session(&conn.send_datagram(bytes.clone().into())) {
                break;
            }
            let _ = conn.send_datagram(bytes.into());
        }
        drop(endpoint);
    });

    (
        addr,
        MultihopExitKeys {
            ed25519_pubkey,
            x25519_pubkey,
            exit_id,
        },
    )
}

/// A token whose every byte is `fill`: opaque to the transport, told apart by
/// the fake exit by value.
#[must_use]
pub fn fake_session_token(fill: u8) -> SessionToken {
    SessionToken([fill; warren_wire::SESSION_TOKEN_LEN])
}

/// A [`warren_transport::SessionTokenSource`] over a fixed stack, holding
/// tokens the way the SDK's lease registry does: a held token leaves the stack
/// and cannot be claimed again until its last hold drops.
#[derive(Clone, Default)]
pub struct StaticTokens {
    stack: Vec<SessionToken>,
    held: Arc<std::sync::Mutex<Vec<SessionToken>>>,
}

impl StaticTokens {
    /// A source handing out `stack`, in that order.
    #[must_use]
    pub fn new(stack: Vec<SessionToken>) -> Self {
        Self {
            stack,
            held: Arc::default(),
        }
    }

    /// The tokens a live hold keeps right now.
    #[must_use]
    pub fn held(&self) -> Vec<SessionToken> {
        self.held.lock().expect("held-token lock").clone()
    }
}

struct Release {
    token: SessionToken,
    held: Arc<std::sync::Mutex<Vec<SessionToken>>>,
}

impl Drop for Release {
    fn drop(&mut self) {
        let mut held = self.held.lock().expect("held-token lock");
        if let Some(at) = held.iter().position(|t| *t == self.token) {
            held.remove(at);
        }
    }
}

impl warren_transport::SessionTokenSource for StaticTokens {
    fn stack(&self) -> Vec<SessionToken> {
        let held = self.held.lock().expect("held-token lock");
        self.stack
            .iter()
            .filter(|t| !held.contains(t))
            .copied()
            .collect()
    }

    fn claim(&self, token: &SessionToken) -> Option<warren_transport::TokenHold> {
        let mut held = self.held.lock().expect("held-token lock");
        if held.contains(token) {
            return None;
        }
        held.push(*token);
        Some(warren_transport::TokenHold::new(Release {
            token: *token,
            held: Arc::clone(&self.held),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::send_ends_session;

    #[test]
    fn an_echo_too_large_for_the_path_keeps_the_session() {
        assert!(!send_ends_session(&Ok(())));
        assert!(
            !send_ends_session(&Err(quinn::SendDatagramError::TooLarge)),
            "a transient path MTU estimate drops the echo, not the session"
        );
        assert!(send_ends_session(&Err(
            quinn::SendDatagramError::ConnectionLost(quinn::ConnectionError::LocallyClosed)
        )));
        assert!(send_ends_session(&Err(quinn::SendDatagramError::Disabled)));
    }
}
