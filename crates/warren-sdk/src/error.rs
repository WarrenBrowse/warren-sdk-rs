use warren_api::ClientError;
use warren_discovery::{DirectoryError, SelectorError, SignedError};
use warren_transport::{MultihopError, TunnelError};

/// Errors surfaced by the facade.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SdkError {
    /// An account API call failed.
    #[error(transparent)]
    Api(#[from] ClientError),
    /// The signed exit list failed verification.
    #[error(transparent)]
    Discovery(#[from] SignedError),
    /// No exit matched the selection query.
    #[error(transparent)]
    Selector(#[from] SelectorError),
    /// Establishing the tunnel failed.
    #[error(transparent)]
    Tunnel(#[from] TunnelError),
    /// The signed multihop directory failed verification.
    #[error(transparent)]
    MultihopDirectory(#[from] DirectoryError),
    /// Establishing the multihop tunnel failed (handshake, policy, or datapath).
    #[error(transparent)]
    Multihop(#[from] MultihopError),
    /// The API has no multihop directory published (`404`).
    #[error("no multihop directory is published")]
    NoMultihopDirectory,
    /// The multihop directory is past its `expires_at` (anti-freeze / replay).
    #[error("multihop directory is expired")]
    StaleMultihopDirectory,
    /// The multihop directory's `generation` regressed below the trusted floor.
    #[error("multihop directory rolled back: generation {got} < trusted floor {floor}")]
    RolledBackMultihopDirectory {
        /// Generation in the fetched directory.
        got: u64,
        /// Highest generation previously trusted.
        floor: u64,
    },
    /// No multihop exit matched the selection.
    #[error("no multihop exit matched the selection")]
    NoMultihopExit,
    /// The chosen exit runs no in-tunnel DNS forwarder and no override resolver
    /// was configured, so name resolution over the tunnel would fail closed.
    /// Set [`ProxyConfig::dns_server`](warren_net::ProxyConfig) to a reachable
    /// resolver, or pick an exit that resolves DNS.
    #[error("exit runs no DNS forwarder and no resolver was configured")]
    ExitDnsDisabled,
    /// Binding the local proxy listener failed.
    #[error("proxy listener bind failed")]
    Proxy(#[source] std::io::Error),
    /// The privileged TUN datapath could not be set up (device open, routing or
    /// killswitch application). EXPERIMENTAL, only from `start_tun_multihop`.
    #[error("tun datapath setup failed")]
    Tun(#[source] std::io::Error),
    /// DAITA was enabled with a named machine that is not in the curated pool.
    /// The machine name is a public protocol label, not identity material.
    #[error("unknown DAITA machine: {name}")]
    UnknownDaitaMachine {
        /// The requested machine name (a curated-pool label).
        name: String,
    },
    /// DAITA was enabled but the curated machine pool was empty (should not
    /// happen with the built-in pool; surfaced rather than panicking).
    #[error("the DAITA machine pool is empty")]
    EmptyDaitaPool,
    /// DAITA was enabled but the maybenot framework rejected the configuration.
    #[error("DAITA framework configuration failed")]
    DaitaConfig(#[source] warren_daita::DaitaError),
    /// The signed exit list is past its `expires_at` (anti-freeze / replay).
    #[error("signed exit list is expired")]
    StaleRelayList,
    /// The signed exit list's `generation` is below the highest already trusted
    /// (anti-rollback).
    #[error("signed exit list rolled back: generation {got} < trusted floor {floor}")]
    RolledBackRelayList {
        /// Generation in the fetched list.
        got: u64,
        /// Highest generation previously trusted.
        floor: u64,
    },
    /// A port-forwarding (NAT-PMP) operation failed.
    #[error(transparent)]
    PortForward(#[from] warren_net::PortForwardError),
    /// The selected exit does not advertise an enabled NAT-PMP port-forwarding
    /// gateway (doc 79), so the SDK refuses to attempt a mapping up front rather
    /// than emitting one the exit would reject. Warren is mono-IP: this reflects
    /// the exit's `--enable-natpmp` toggle, not a per-client restriction. Pick a
    /// capable exit (e.g. `ExitQuery::with_require_port_forward(true)`).
    #[error("the selected exit does not support port forwarding (NAT-PMP is disabled on it)")]
    PortForwardUnsupported,
    /// The exit refused the port-forward mapping as not authorized (NAT-PMP
    /// result code 2). An exit enforcing warren-core doc 105 refuses a Map
    /// request that presents no port entitlement, or one it will not spend.
    /// `entitlement_presented` is `false` when the wallet held none for this
    /// epoch (its batch is spent on other rules, or the issuer has not
    /// answered). A banned wallet surfaces as
    /// [`ClientError::Banned`] through [`SdkError::Api`] instead, because the
    /// ban is the reason.
    #[error("the exit refused the port forward: no port entitlement it would spend")]
    PortForwardRefused {
        /// Whether the refused request carried an entitlement envelope.
        entitlement_presented: bool,
    },
    /// The client builder was misconfigured.
    #[error(transparent)]
    Build(#[from] BuildError),
    /// A supervised datapath that only answers once its first session is up
    /// (the privileged TUN datapath, which captures the host only then) did
    /// not get one: refused for good, not within its bound, or stopped.
    #[error(transparent)]
    FirstSession(#[from] crate::supervisor::FirstSessionError),
}

impl SdkError {
    /// True when the failure is the NAT-PMP gateway's strict refusal of an
    /// explicit external-port suggestion (the port is held by another client).
    /// The port-follow policy branches on this: an auto rule degrades to a
    /// server pick, a pinned rule holds without a mapping.
    #[must_use]
    pub fn is_port_conflict(&self) -> bool {
        matches!(self, Self::PortForward(e) if e.is_suggested_port_conflict())
    }

    /// Whether a node of the circuit refused the dial with the exit's
    /// maintenance-drain code. See
    /// [`MultihopError::is_drain_refusal`](warren_transport::MultihopError::is_drain_refusal).
    #[must_use]
    pub fn is_drain_refusal(&self) -> bool {
        matches!(self, SdkError::Multihop(e) if e.is_drain_refusal())
    }

    /// Whether this client and the exit share no seal suite at the client's
    /// floor. See
    /// [`MultihopError::is_below_seal_floor`](warren_transport::MultihopError::is_below_seal_floor).
    #[must_use]
    pub fn is_below_seal_floor(&self) -> bool {
        matches!(self, SdkError::Multihop(e) if e.is_below_seal_floor())
    }

    /// Whether only an update of the app ends this failure: the engine's
    /// verdict is [`FatalCause::UpdateRequired`](warren_transport::FatalCause::UpdateRequired),
    /// which a build without the post-quantum seal meets on every exit whose
    /// floor or whose client's floor asks for it. A binding renders it as
    /// "update required".
    #[must_use]
    pub fn is_update_required(&self) -> bool {
        self.retryability()
            == warren_transport::Retryability::Fatal(warren_transport::FatalCause::UpdateRequired)
    }

    /// Whether only an update of the dialed exit ends this failure: the
    /// engine's verdict is
    /// [`FatalCause::ExitUpdateRequired`](warren_transport::FatalCause::ExitUpdateRequired),
    /// which an exit built before the post-quantum key exchange meets under a
    /// hybrid floor ([`MultihopError::TlsKeyExchangeBelowFloor`](warren_transport::MultihopError::TlsKeyExchangeBelowFloor)).
    /// A binding renders it as an update of that exit, never of the app.
    #[must_use]
    pub fn is_exit_update_required(&self) -> bool {
        self.retryability()
            == warren_transport::Retryability::Fatal(
                warren_transport::FatalCause::ExitUpdateRequired,
            )
    }

    /// The engine's reconnect verdict for a (re)connect failure, mapped (never
    /// re-decided) from the transport error the engine classified. A supervisor
    /// consults it to STOP on a fatal business rejection, reselect a different
    /// exit on a drain/exhaustion refusal, or retry the same target on a
    /// transient loss. Non-transport failures (pre-dial API/discovery/config
    /// errors) retry the same target: they are the connect step's own transient
    /// failures, not an exit-driven verdict.
    #[must_use]
    pub fn retryability(&self) -> warren_transport::Retryability {
        match self {
            SdkError::Multihop(e) => e.retryability(),
            SdkError::Tunnel(e) => e.retryability(),
            // A tokens-only dial left without a token by the account's own
            // standing, which the token refresh latched (the issuer or the
            // device registry said so): no exit was contacted, and no redial
            // helps until the user acts (subscribes, frees a device, fixes
            // the clock, or the ban lapses). The supervisor stops, and
            // `first_session` reports the cause at once; the consumer starts a
            // new datapath once the user acted. A revoked device has no cause
            // of its own in the engine's verdicts: it stops as not authorized,
            // and `WarrenClient::device_revoked` tells it apart.
            SdkError::Api(
                warren_api::ClientError::NotSubscribed
                | warren_api::ClientError::DeviceRevoked { .. },
            ) => warren_transport::Retryability::Fatal(warren_transport::FatalCause::NotAuthorized),
            SdkError::Api(warren_api::ClientError::DeviceLimitReached) => {
                warren_transport::Retryability::Fatal(warren_transport::FatalCause::DeviceLimit)
            }
            SdkError::Api(warren_api::ClientError::ClockSkew { .. }) => {
                warren_transport::Retryability::Fatal(warren_transport::FatalCause::ClockSkew)
            }
            SdkError::Api(warren_api::ClientError::Banned { .. }) => {
                warren_transport::Retryability::Fatal(warren_transport::FatalCause::Banned)
            }
            // The supervisor's own verdict, carried as it gave it.
            SdkError::FirstSession(crate::supervisor::FirstSessionError::Refused(cause)) => {
                warren_transport::Retryability::Fatal(*cause)
            }
            _ => warren_transport::Retryability::RetrySameTarget,
        }
    }
}

/// Reasons [`WarrenClientBuilder::build`](crate::WarrenClientBuilder::build) can
/// reject a configuration.
///
/// Returned instead of panicking so an FFI embedder gets a recoverable error
/// rather than an unwind across the language boundary.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// No identity was provided.
    #[error("a Warren identity is required")]
    MissingIdentity,
    /// No server pubkey pin was set and pinning was not explicitly waived.
    #[error("no server pubkey pin set; call server_pubkey_pin(..) or allow_any_server_key()")]
    UnpinnedServerKey,
    /// The default reqwest transport could not initialize its TLS/HTTP stack.
    /// Surfaced instead of panicking so an FFI embedder gets a recoverable error.
    #[error("the default HTTP transport could not be initialized")]
    TransportInit,
    /// The blinding key handed to
    /// [`WarrenClientBuilder::session_blinding_key`](crate::WarrenClientBuilder::session_blinding_key)
    /// derives another credential class than session tokens: it would mint
    /// credentials no exit admits a tunnel on.
    #[error("the blinding key does not derive session tokens")]
    NotASessionBlindingKey,
    /// The blinding key handed to
    /// [`WarrenClientBuilder::port_entitlement_blinding_key`](crate::WarrenClientBuilder::port_entitlement_blinding_key)
    /// derives another credential class than port entitlements: it would mint
    /// credentials no exit forwards a port on.
    #[error("the blinding key does not derive port entitlements")]
    NotAPortEntitlementBlindingKey,
}
