//! Signed Warren account API client.
//!
//! [`WarrenApiClient`] builds and signs requests to the Warren API (`/v1/*`),
//! attaching the four `X-Warren-*` headers from
//! [`warren_identity::WarrenIdentity`]. The path (including any query) is part
//! of the signed canonical message, matching warren-core byte-for-byte.
//!
//! The client is generic over an [`HttpTransport`] so the request logic is
//! testable without a network. A batteries-included reqwest transport ships
//! behind the `reqwest-transport` feature.

pub mod client;
pub mod clock;
pub mod device;
pub mod dto;
pub mod followed;
pub mod route_admission;
pub mod token_blinding;
pub mod tokens;
pub mod transport;

#[cfg(feature = "reqwest-transport")]
pub mod reqwest_transport;

#[cfg(feature = "marked-transport")]
pub mod marked_transport;

pub use client::{
    ClientError, DEFAULT_CLIENT_LABEL, HEADER_CLIENT, REGISTRATION_RETRY_FIRST_SECS,
    REGISTRATION_RETRY_MAX_SECS, V3Document, WarrenApiClient,
};
pub use clock::ServerClock;
pub use device::DeviceIdentity;
pub use dto::{
    AbuseCategory, AccountBan, AccountStandingResponse, AccountStrike, BanReasonCode,
    CampaignVoucherResponse, CheckApplePaymentRequest, CheckResponse, DEVICE_ID_LEN, DeviceId,
    DeviceListResponse, DevicePlatform, DeviceRegistration, DeviceRename, DeviceRevocation,
    DeviceRevocationV2, DeviceView, IncidentExitDownRequest, IncidentPubkeyMismatchRequest,
    IncidentReason, InitApplePaymentResponse, IssuanceRefusal, MobilePaymentResponse, PubkeyHex,
    PubkeySs58, RegisterAccountRequest, RegisterAccountResponse, SessionCloseRequest,
    SessionOpenRequest, SessionOpenResponse, SessionRejectReason, SubscriptionResponse,
    TokenEpochRequest, TokenEpochResponse, TokenIssueRequest, TokenIssueResponse,
    TokenIssuerDirectory, TokenIssuerKey,
};
pub use followed::{AnchorStore, FollowedAnchors, InMemoryAnchorStore};
pub use route_admission::{CompositeServer, RouteAdmission, RouteAdmissionError};
pub use token_blinding::{
    BLINDING_PURPOSE_BROWSER_PROXY, BLINDING_PURPOSE_PORT_ENTITLEMENT, BLINDING_PURPOSE_SESSION,
    BLINDING_SALT, BlindingKey,
};
pub use tokens::{
    CredentialClass, MintedEpoch, PersistedTokens, PortEntitlementManager, SerialLease,
    TokenClientError, TokenManager, TokenStore, current_epoch, mint_tokens,
};
pub use transport::{HttpRequest, HttpResponse, HttpTransport, Method, TransportError};
/// Why a revoked device must keep its identity (warren-core doc 115).
pub use warren_contract::device_revocation::DeviceRevocationError;
/// The port-forward attribution tag and the entitlement envelope a
/// [`PortEntitlementManager`] slot presents (warren-core doc 105).
pub use warren_contract::pf_attribution::{AttributionTag, EntitlementEnvelope};
/// The `/v3` routes a client verified a document from, as an
/// [`AnchorStore`] keeps them.
pub use warren_contract::v3_read::V3Seen;

#[cfg(feature = "reqwest-transport")]
pub use reqwest_transport::ReqwestTransport;

#[cfg(feature = "marked-transport")]
pub use marked_transport::MarkedTransport;
