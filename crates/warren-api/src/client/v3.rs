//! The `/v3` signed documents: each read from its `/v3` route and verified
//! under the anchors this client follows, the legacy route read only when
//! the `/v3` route answers `404` (`warren_contract::v3_read`).

use warren_contract::envelope::MAX_ENVELOPE_LEN;
use warren_contract::product::{ANCHOR_SUCCESSION_PATH_V3, Anchor, AnchorSuccessionChain};
use warren_contract::v3_read::{V3Read, V3Refusal, read_v3};
use warren_discovery_core::{
    BROWSER_PROXY_DIRECTORY_PATH_V3, DirectoryTrustV3, MULTIHOP_DIRECTORY_PATH_V3,
    PORT_ENTITLEMENT_DIRECTORY_PATH_V3, RELAY_LIST_PATH_V3, SESSION_TOKEN_DIRECTORY_PATH_V3,
    VerifiedIssuerDirectory, VerifiedRelayList, verify_issuer_directory_v3, verify_relay_list_v3,
};

use super::{ClientError, WarrenApiClient};
use crate::followed::FollowedAnchors;
use crate::tokens::CredentialClass;
use crate::transport::{HttpTransport, Method};

/// The reason of a [`ClientError::DocumentRefused`] when the anchors held
/// give no trust for the route any more: never the case of the anchors
/// this crate builds, which only ever move to a later generation.
#[derive(Debug, thiserror::Error)]
#[error("no anchor to verify under")]
struct NoAnchorToVerifyUnder;

/// The `/v3` route of the issuer directory of `class`.
const fn issuer_directory_path_v3(class: CredentialClass) -> &'static str {
    match class {
        CredentialClass::Session => SESSION_TOKEN_DIRECTORY_PATH_V3,
        CredentialClass::PortEntitlement => PORT_ENTITLEMENT_DIRECTORY_PATH_V3,
        CredentialClass::BrowserProxy => BROWSER_PROXY_DIRECTORY_PATH_V3,
    }
}

impl<T: HttpTransport> WarrenApiClient<T> {
    /// The same client reading every signed document from its `/v3` route,
    /// verified under `anchors`: the relay list ([`Self::relay_list_v3`]),
    /// the issuer directories ([`Self::token_keys_for`]) and any document
    /// read through [`Self::read_v3`]. Clones of `anchors` share one state,
    /// so an anchor followed by one reader is the anchor every reader of
    /// every client holding a clone verifies under.
    #[must_use]
    pub fn with_followed_anchors(mut self, anchors: FollowedAnchors) -> Self {
        self.followed = Some(anchors);
        self
    }

    /// The anchors the `/v3` documents are verified under, `None` for a
    /// client that reads the legacy routes only.
    #[must_use]
    pub fn followed_anchors(&self) -> Option<&FollowedAnchors> {
        self.followed.as_ref()
    }

    /// Public `GET /v3/anchors/{anchor}/succession`: the succession
    /// statements the operator published for `anchor`, oldest first, or
    /// `None` on `404` (the anchor never rotated). Each statement is signed
    /// by the generation it replaces, so the route carries no signature of
    /// its own: [`FollowedAnchors::apply_chain`] verifies them.
    ///
    /// The route is public and says nothing about the account: a `401` is
    /// a status like any other, never [`ClientError::AccountClosed`] or
    /// [`ClientError::UpdateRequired`].
    ///
    /// # Errors
    ///
    /// [`ClientError`] on transport failure, a status other than `200` and
    /// `404`, or a body that is not a chain. A body longer than an envelope
    /// (`warren_contract::envelope::MAX_ENVELOPE_LEN`) is
    /// [`ClientError::ResponseTooLarge`], never parsed.
    pub async fn anchor_succession(
        &self,
        anchor: Anchor,
    ) -> Result<Option<AnchorSuccessionChain>, ClientError> {
        let path = ANCHOR_SUCCESSION_PATH_V3.replace("{anchor}", anchor.name());
        let request = self.unsigned_request(Method::Get, &path, Vec::new());
        let response = self.send_through_fallback(request).await?;
        match response.status {
            200 if response.body.len() > MAX_ENVELOPE_LEN => Err(ClientError::ResponseTooLarge {
                limit: MAX_ENVELOPE_LEN,
            }),
            200 => serde_json::from_slice(&response.body)
                .map(Some)
                .map_err(ClientError::ResponseJson),
            404 => Ok(None),
            status => Err(ClientError::ServerStatus {
                status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }),
        }
    }

    /// Fetches the succession chain of every anchor this client follows and
    /// applies it, keeping each generation verified (and handing it to the
    /// anchors' store). `true` when an anchor advanced. A chain the route
    /// does not serve, or one the follower refuses, leaves that anchor as
    /// it is held. Runs by itself before the first `/v3` read and after a
    /// refused document; an app may call it at start.
    ///
    /// # Errors
    ///
    /// The transport error when no API host answers.
    pub async fn follow_anchors(&self) -> Result<bool, ClientError> {
        let Some(anchors) = self.followed.as_ref().filter(|a| a.follows()) else {
            return Ok(false);
        };
        let mut advanced = false;
        for anchor in anchors.anchors() {
            let chain = match self.anchor_succession(anchor).await {
                Ok(Some(chain)) => chain,
                // Never rotated, or a route that answers nothing usable:
                // the anchor held stays, and the documents decide.
                Ok(None)
                | Err(
                    ClientError::ServerStatus { .. }
                    | ClientError::ResponseJson(_)
                    | ClientError::ResponseTooLarge { .. }
                    | ClientError::ResponseEncoding(_),
                ) => continue,
                Err(e) => return Err(e),
            };
            let followed = anchors.apply_chain(anchor, &chain);
            if let Some(refusal) = &followed.refusal {
                // A rollback, a fork or a statement that does not verify:
                // the anchor held stays, and only this says why.
                tracing::warn!(
                    anchor = anchor.name(),
                    %refusal,
                    "succession chain refused"
                );
            }
            advanced |= followed.advanced;
        }
        anchors.mark_started();
        Ok(advanced)
    }

    /// Follows the anchors once before the first `/v3` read of this
    /// client: reads that start together wait for the first one.
    async fn follow_at_start(&self, anchors: &FollowedAnchors) -> Result<(), ClientError> {
        if anchors.started() {
            return Ok(());
        }
        let _starting = anchors.starting().await;
        if !anchors.started() {
            self.follow_anchors().await?;
        }
        Ok(())
    }

    /// Reads the document at the `/v3` route `path` under the anchors this
    /// client follows, the contract's rule (`warren_contract::v3_read`):
    ///
    /// - `Ok(Some(document))`: a `200` that `verify` accepted under the
    ///   trust `trust` picks from the anchors.
    /// - `Ok(None)`: a `404` (the API does not serve the route), or a
    ///   client with no anchors or none `trust` can use. Read the legacy
    ///   route.
    /// - `Err`: anything else, never a reason to read the legacy route. A
    ///   document `verify` refuses makes the client follow its anchors'
    ///   succession and, when one advanced, verify the same document once
    ///   more ([`ClientError::DocumentRefused`] if still refused). Another
    ///   status is [`ClientError::ServerStatus`].
    ///
    /// The first read of a client follows the anchors before it asks.
    ///
    /// # Errors
    ///
    /// As above, and the transport error when no API host answers.
    pub async fn read_v3<K, D, E>(
        &self,
        path: &str,
        trust: impl Fn(&FollowedAnchors) -> Option<K>,
        verify: impl Fn(&str, &K) -> Result<D, E>,
    ) -> Result<Option<D>, ClientError>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        let Some(anchors) = self.followed.as_ref() else {
            return Ok(None);
        };
        if trust(anchors).is_none() {
            return Ok(None);
        }
        self.follow_at_start(anchors).await?;
        let request = self.unsigned_request(Method::Get, path, Vec::new());
        let response = self.send_through_fallback(request).await?;
        let status = response.status;
        let body = String::from_utf8_lossy(&response.body).into_owned();
        let verify_now = |raw: &str| match trust(anchors) {
            Some(trust) => verify(raw, &trust).map_err(Some),
            None => Err(None),
        };
        let refused = |reason: Option<E>| ClientError::DocumentRefused {
            route: path.to_owned(),
            reason: match reason {
                Some(reason) => Box::new(reason),
                None => Box::new(NoAnchorToVerifyUnder),
            },
        };
        let verified_under = anchors.generations();
        let first = match read_v3(status, &body, verify_now) {
            V3Read::Verified(document) => return Ok(Some(document)),
            V3Read::FallBack => return Ok(None),
            V3Read::Refused(V3Refusal::Status(status)) => {
                return Err(ClientError::ServerStatus { status, body });
            }
            V3Read::Refused(V3Refusal::Document(reason)) => reason,
            V3Read::Refused(_) => None,
        };
        // A document refused under the anchors held may be signed by a
        // generation they have not reached yet: follow, and when an anchor
        // advanced, by this read or by another reader meanwhile, verify the
        // same document once more. A succession route that cannot be
        // reached leaves the refusal as it is.
        let advanced = self.follow_anchors().await.unwrap_or(false);
        if advanced || anchors.generations() != verified_under {
            return verify_now(&body).map(Some).map_err(refused);
        }
        Err(refused(first))
    }

    /// Public `GET /v3/exits`: the relay list verified under the server
    /// anchor this client follows, or `None` to read `/v2/exits` (a `404`,
    /// or a client without followed anchors). The caller still enforces the
    /// list's expiry and its generation floor, which `/v2/exits` shares.
    ///
    /// # Errors
    ///
    /// As [`Self::read_v3`].
    pub async fn relay_list_v3(&self) -> Result<Option<VerifiedRelayList>, ClientError> {
        self.read_v3(
            RELAY_LIST_PATH_V3,
            |anchors| Some(anchors.server_trust()),
            verify_relay_list_v3,
        )
        .await
    }

    /// Public `GET /v3/multihop/directory`, verified by `verify` (the
    /// discovery crate's `verify_multihop_directory_v3`) under the server
    /// and root anchors this client follows, or `None` to read the `/v2`
    /// directory (a `404`, or a client without a followed root anchor). The
    /// caller still enforces the directory's expiry and generation floor.
    ///
    /// # Errors
    ///
    /// As [`Self::read_v3`].
    pub async fn multihop_directory_v3<D, E>(
        &self,
        verify: impl Fn(&str, &DirectoryTrustV3) -> Result<D, E>,
    ) -> Result<Option<D>, ClientError>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        self.read_v3(
            MULTIHOP_DIRECTORY_PATH_V3,
            FollowedAnchors::directory_trust,
            verify,
        )
        .await
    }

    /// Public `GET /v3/tokens/keys` (or the route of `class`): the issuer
    /// directory verified under the server anchor this client follows, or
    /// `None` to read the unsigned `/v1` route. A directory signed for
    /// another class is refused.
    ///
    /// Its signed expiry is not enforced here: the API signs these
    /// envelopes on hour buckets with a fifteen minute lifetime, so most of
    /// each hour it serves one already past it, and the unsigned route this
    /// replaces carried none.
    ///
    /// # Errors
    ///
    /// As [`Self::read_v3`].
    pub async fn issuer_directory_v3(
        &self,
        class: CredentialClass,
    ) -> Result<Option<VerifiedIssuerDirectory>, ClientError> {
        self.read_v3(
            issuer_directory_path_v3(class),
            |anchors| Some(anchors.server_trust()),
            |raw, trust| verify_issuer_directory_v3(raw, class.keys_path(), trust),
        )
        .await
    }
}

#[cfg(test)]
mod tests;
