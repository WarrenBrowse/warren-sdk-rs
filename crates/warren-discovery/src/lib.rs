//! Warren exit discovery: verify the signed relay list and select an exit.
//!
//! Two pure, portable concerns (the HTTP fetch lives in `warren-api`):
//! - [`verify_signed_relay_list`]: check the Ed25519 signature of the exit list
//!   against a pinned (or TOFU) server pubkey, with anti-rollback
//!   (`generation`) and anti-freeze (`expires_at`) metadata surfaced to the
//!   caller via [`VerifiedRelayList`].
//! - [`ExitSelector`]: weighted random selection over the resolved relays,
//!   filtered by geography ([`LocationConstraint`]) and IP availability
//!   ([`IpAvailability`]).
//!
//! Wire-compatible with warren-core (`SignedRelayList` v7).

pub mod exit_id;
pub mod multihop_directory;
pub mod proximity;
pub mod query;
pub mod relay;
pub mod selector;
pub mod signed;

pub use exit_id::{EXIT_ID_LEN, ExitId, ExitIdError};
pub use multihop_directory::{
    CircuitPolicy, DirectoryError, DirectoryTrustV3, DirectoryV3Error, NodeIdentityKeys,
    VerifiedDirectory, VerifiedEntry, VerifiedExit, verify_multihop_directory,
    verify_multihop_directory_v3,
};
pub use proximity::{DEFAULT_RTT_TTL_SECS, RttCache};
pub use query::{ExitQuery, IpAvailability, LocationConstraint};
pub use relay::{Location, Relay, RelayList};
pub use selector::{ExitSelector, SelectorError};
/// Test-only signed-list minting (off in production; see [`signed::sign_relay_list`]).
#[cfg(any(test, feature = "test-helpers"))]
pub use signed::sign_relay_list;
pub use signed::{
    JsonEgress, JsonEndpoint, JsonListener, JsonLocation, JsonNode, SIGNED_VERSION, SignedError,
    SignedRelayList, VerifiedRelayList, verify_signed_relay_list, verify_signed_relay_list_any,
};
/// The signed client floor a `/v3` directory carries
/// ([`VerifiedDirectory::client_floor`]).
pub use warren_discovery_core::ClientFloorV3;
/// The contract's rule for sealing to the keys an exit certifies with its
/// node key, applied to the exits of a verified directory.
pub use warren_discovery_core::apply_seal_rotations;
/// Wire identity types (ExitId, WarrenPubkey) for building test fixtures.
pub use warren_discovery_core::warren_types;
/// The contract's rule for whether a selection may dial a listed exit.
pub use warren_discovery_core::{
    Candidacy, ListJudge, ListRead, ListVersion, NodeMarks, STALE_MARK_MAX_AGE_SECS,
};
/// The deterministic exit and entry picks promoted from the app daemon, so an
/// embedding that ranks candidates itself (a geo pre-filter, a bindings layer)
/// lands on the same node as the daemon on the same directory.
pub use warren_discovery_core::{
    Continent, EntryCandidate, ExitCandidate, continent_of_country, pick_entry, pick_exit,
    prefer_client_continent,
};
pub use warren_discovery_core::{
    EntryPathQuality, LegQuality, PATH_QUALITY_DEGRADED_RTT_MS, PATH_QUALITY_VERSION,
    PathAwareParams, PathQualityAdvisory, entry_rtt_from, select_entry_path_aware,
};
