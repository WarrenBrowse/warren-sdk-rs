//! The `/v3` signed documents: each read from its `/v3` route and verified
//! under the anchors this client follows, the legacy route read only when
//! the `/v3` route answers `404` and no document was ever verified from it
//! (`warren_contract::v3_read::read_v3_sticky`).

use std::convert::Infallible;

use futures_util::future::join_all;
use warren_contract::envelope::MAX_ENVELOPE_LEN;
use warren_contract::product::{ANCHOR_SUCCESSION_PATH_V3, Anchor, AnchorSuccessionChain};
use warren_contract::v3_read::{V3Read, V3Refusal, read_v3_sticky};
use warren_discovery_core::{
    BROWSER_PROXY_DIRECTORY_PATH_V3, DirectoryTrustV3, MULTIHOP_DIRECTORY_PATH_V3,
    PORT_ENTITLEMENT_DIRECTORY_PATH_V3, RELAY_LIST_PATH_V3, SESSION_TOKEN_DIRECTORY_PATH_V3,
    VerifiedIssuerDirectory, VerifiedRelayList, verify_issuer_directory_v3, verify_relay_list_v3,
};

use super::{ClientError, WarrenApiClient};
use crate::followed::FollowedAnchors;
use crate::tokens::CredentialClass;
use crate::transport::{HttpTransport, Method};

/// What a `/v3` read of [`WarrenApiClient::read_v3`] gave when it did not
/// fail.
#[derive(Debug)]
pub enum V3Document<D, P> {
    /// Verified under the followed anchors and taken by the caller's
    /// policy: its route is marked, and a later `404` there is refused.
    Accepted(D),
    /// Verified, and refused by the caller's policy (stale, below its
    /// generation floor): the route is not marked, and the legacy route is
    /// not read.
    NotAccepted(P),
    /// A `404` on a route no document was verified from, or no anchor to
    /// read it under: read the legacy route.
    Legacy,
}

/// Why the verify step of a read did not give a document.
enum Unread<E, P> {
    /// The verifier refused it, or no anchor gave a trust (`None`).
    Refused(Option<E>),
    /// Verified, refused by the caller's policy.
    NotAccepted(P),
}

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
    /// it is held. Runs by itself with the first `/v3` read and after a
    /// refused document; an app may call it at start.
    ///
    /// # Errors
    ///
    /// The transport error when no API host answers.
    pub async fn follow_anchors(&self) -> Result<bool, ClientError> {
        let Some(anchors) = self.followed.as_ref().filter(|a| a.follows()) else {
            return Ok(false);
        };
        // Asked for together, since every reader of a cold client waits for
        // all of them, and applied in the order of the anchors.
        let chains = join_all(
            anchors
                .anchors()
                .into_iter()
                .map(|anchor| async move { (anchor, self.anchor_succession(anchor).await) }),
        )
        .await;
        let mut advanced = false;
        for (anchor, chain) in chains {
            let chain = match chain {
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
    /// client follows, the contract's sticky rule
    /// (`warren_contract::v3_read::read_v3_sticky`):
    ///
    /// - [`V3Document::Accepted`]: a `200` that `verify` verified under the
    ///   trust `trust` picks from the anchors, and that `accept` (the
    ///   caller's freshness and floor policy) took. The route is marked:
    ///   its later `404` is refused.
    /// - [`V3Document::NotAccepted`]: a verified document `accept` refused.
    ///   The route is not marked, and the legacy route is not read.
    /// - [`V3Document::Legacy`]: a `404` on a route this client never
    ///   verified a document from (the API does not serve it), or a client
    ///   with no anchors or none `trust` can use on an unmarked route. Read
    ///   the legacy route.
    /// - `Err`: anything else, never a reason to read the legacy route. A
    ///   `404` on a route marked here or in the anchors' store is
    ///   [`ClientError::DocumentWithdrawn`]; a marked route `trust` finds no
    ///   anchor for is [`ClientError::DocumentRefused`]. A
    ///   document `verify` refuses makes the client follow its anchors'
    ///   succession and, when one advanced, verify the same document once
    ///   more ([`ClientError::DocumentRefused`] if still refused). Another
    ///   status is [`ClientError::ServerStatus`].
    ///
    /// `path` is the route path constant, the key of its mark. The first
    /// read of a client follows the anchors while it asks, and judges the
    /// answer under what they reached.
    ///
    /// # Errors
    ///
    /// As above, and the transport error when no API host answers.
    pub async fn read_v3<K, D, E, P>(
        &self,
        path: &str,
        trust: impl Fn(&FollowedAnchors) -> Option<K>,
        verify: impl Fn(&str, &K) -> Result<D, E>,
        accept: impl Fn(&D) -> Result<(), P>,
    ) -> Result<V3Document<D, P>, ClientError>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        let Some(anchors) = self.followed.as_ref() else {
            return Ok(V3Document::Legacy);
        };
        if trust(anchors).is_none() {
            // A route verified from once stays refused to the legacy read,
            // also for a client that no longer holds the anchor it needs.
            // The marks held here, restored from the store when the anchors
            // were built: this read asks nothing, so it reads no file
            // either. A mark another process sets meanwhile counts for this
            // client from its next start; it has nothing to verify `/v3`
            // under, so its legacy read is the one it makes alone.
            if anchors.holds_mark(path) {
                return Err(ClientError::DocumentRefused {
                    route: path.to_owned(),
                    reason: Box::new(NoAnchorToVerifyUnder),
                });
            }
            return Ok(V3Document::Legacy);
        }
        let request = self.unsigned_request(Method::Get, path, Vec::new());
        // Asked for together, judged in order: nothing of the document is
        // looked at before the anchors were followed.
        let ((), response) = tokio::try_join!(
            self.follow_at_start(anchors),
            self.send_through_fallback(request)
        )?;
        let status = response.status;
        let body = String::from_utf8_lossy(&response.body).into_owned();
        // The verifier and then the caller's policy: a document the policy
        // refuses must not mark its route.
        let check = |raw: &str| match trust(anchors) {
            Some(trust) => {
                let document = verify(raw, &trust).map_err(|e| Unread::Refused(Some(e)))?;
                accept(&document).map_err(Unread::NotAccepted)?;
                Ok(document)
            }
            None => Err(Unread::Refused(None)),
        };
        let refused = |reason: Option<E>| ClientError::DocumentRefused {
            route: path.to_owned(),
            reason: match reason {
                Some(reason) => Box::new(reason),
                None => Box::new(NoAnchorToVerifyUnder),
            },
        };
        let mut seen = anchors.v3_seen();
        let verified_under = anchors.generations();
        let first = read_v3_sticky(&mut seen, path, status, &body, check);
        let reason = match first.read {
            V3Read::Verified(document) => {
                if first.marked {
                    anchors.mark_seen(path);
                }
                return Ok(V3Document::Accepted(document));
            }
            // Another process on the same store may have marked the route
            // since these anchors were built: ask the store before the
            // legacy read.
            V3Read::FallBack if anchors.is_marked(path) => {
                return Err(ClientError::DocumentWithdrawn {
                    route: path.to_owned(),
                });
            }
            V3Read::FallBack => return Ok(V3Document::Legacy),
            V3Read::Refused(V3Refusal::Status(status)) => {
                return Err(ClientError::ServerStatus { status, body });
            }
            V3Read::Refused(V3Refusal::Withdrawn) => {
                return Err(ClientError::DocumentWithdrawn {
                    route: path.to_owned(),
                });
            }
            V3Read::Refused(V3Refusal::Document(Unread::NotAccepted(policy))) => {
                return Ok(V3Document::NotAccepted(policy));
            }
            V3Read::Refused(V3Refusal::Document(Unread::Refused(reason))) => reason,
            V3Read::Refused(_) => None,
        };
        // A document refused under the anchors held may be signed by a
        // generation they have not reached yet: follow, and when an anchor
        // advanced, by this read or by another reader meanwhile, verify the
        // same document once more. A succession route that cannot be
        // reached leaves the refusal as it is.
        let advanced = self.follow_anchors().await.unwrap_or(false);
        if advanced || anchors.generations() != verified_under {
            let again = read_v3_sticky(&mut seen, path, status, &body, check);
            return match again.read {
                V3Read::Verified(document) => {
                    if again.marked {
                        anchors.mark_seen(path);
                    }
                    Ok(V3Document::Accepted(document))
                }
                V3Read::Refused(V3Refusal::Document(Unread::NotAccepted(policy))) => {
                    Ok(V3Document::NotAccepted(policy))
                }
                V3Read::Refused(V3Refusal::Document(Unread::Refused(reason))) => {
                    Err(refused(reason))
                }
                // The same answer the first read refused as a document.
                _ => Err(refused(None)),
            };
        }
        Err(refused(reason))
    }

    /// Public `GET /v3/exits`: the relay list verified under the server
    /// anchor this client follows and taken by `accept` (the caller's
    /// expiry and generation floor, which `/v2/exits` shares), or
    /// [`V3Document::Legacy`] to read `/v2/exits`.
    ///
    /// # Errors
    ///
    /// As [`Self::read_v3`].
    pub async fn relay_list_v3<P>(
        &self,
        accept: impl Fn(&VerifiedRelayList) -> Result<(), P>,
    ) -> Result<V3Document<VerifiedRelayList, P>, ClientError> {
        self.read_v3(
            RELAY_LIST_PATH_V3,
            |anchors| Some(anchors.server_trust()),
            verify_relay_list_v3,
            accept,
        )
        .await
    }

    /// Public `GET /v3/multihop/directory`, verified by `verify` (the
    /// discovery crate's `verify_multihop_directory_v3`) under the server
    /// and root anchors this client follows and taken by `accept` (the
    /// caller's expiry and generation floor), or [`V3Document::Legacy`] to
    /// read the `/v2` directory (also for a client without a followed root
    /// anchor).
    ///
    /// # Errors
    ///
    /// As [`Self::read_v3`].
    pub async fn multihop_directory_v3<D, E, P>(
        &self,
        verify: impl Fn(&str, &DirectoryTrustV3) -> Result<D, E>,
        accept: impl Fn(&D) -> Result<(), P>,
    ) -> Result<V3Document<D, P>, ClientError>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        self.read_v3(
            MULTIHOP_DIRECTORY_PATH_V3,
            FollowedAnchors::directory_trust,
            verify,
            accept,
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
        let read = self
            .read_v3(
                issuer_directory_path_v3(class),
                |anchors| Some(anchors.server_trust()),
                |raw, trust| verify_issuer_directory_v3(raw, class.keys_path(), trust),
                |_| Ok::<(), Infallible>(()),
            )
            .await?;
        Ok(match read {
            V3Document::Accepted(directory) => Some(directory),
            V3Document::Legacy => None,
            V3Document::NotAccepted(never) => match never {},
        })
    }
}

#[cfg(test)]
mod tests;
