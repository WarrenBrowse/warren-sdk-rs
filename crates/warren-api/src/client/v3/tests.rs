//! The `/v3` reads of the API client against a fake API: each document is
//! verified under the followed server anchor, a forged one is refused and
//! never traded for the legacy route, a `404` alone reads the legacy route,
//! and the anchor follows its succession chain at start and on a refusal.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use warren_contract::product::{Anchor, AnchorSuccessionChain};
use warren_contract::v3_read::{FollowedAnchor, V3Seen};
use warren_discovery_core::{
    BROWSER_PROXY_DIRECTORY_PATH, DirectoryTrustV3, EnvelopeTrust, PORT_ENTITLEMENT_DIRECTORY_PATH,
    RelayListV3, SESSION_TOKEN_DIRECTORY_PATH, SignedEnvelope, VerifiedRelayList, schema,
    sign_document, sign_issuer_directory_v3, sign_relay_list_v3,
};
use warren_identity::WarrenIdentity;
use warrenguard_suite::signature::{
    AnchorKey, HolderSeed, KeyClass, KeyPurpose, SignedSuccession, SigningKey, SuccessionStatement,
    TrustAnchor,
};
use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};

use crate::followed::{AnchorStore, FollowedAnchors, InMemoryAnchorStore};
use crate::tokens::CredentialClass;
use crate::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use crate::{ClientError, V3Document, WarrenApiClient};

const BASE: &str = "https://api.example.test";
const SUBJECT: &str = "warren/test/server";
const SUCCESSION: &str = "/v3/anchors/server/succession";

/// The answers programmed for each path: a status and a body, in turn.
type Answers = HashMap<String, VecDeque<(u16, String)>>;

/// Runs once, when its path is asked for the given time.
type Hook = (String, usize, Box<dyn FnOnce() + Send>);

/// Answers each path in turn from what a test programmed (the last answer
/// of a path repeats), `404` for any other, and records every path asked.
/// Every answer yields to the runtime first, so two reads interleave.
#[derive(Clone, Default)]
struct Routes {
    answers: Arc<Mutex<Answers>>,
    asked: Arc<Mutex<Vec<String>>>,
    /// The transport failures left to answer each path with.
    failures: Arc<Mutex<HashMap<String, usize>>>,
    hooks: Arc<Mutex<Vec<Hook>>>,
}

impl Routes {
    /// The next `times` requests for `path` fail in the transport.
    fn fail(&self, path: &str, times: usize) -> &Self {
        self.failures.lock().unwrap().insert(path.to_owned(), times);
        self
    }

    /// Runs `hook` when `path` is asked for the `nth` time, before it is
    /// answered.
    fn when_asked(&self, path: &str, nth: usize, hook: impl FnOnce() + Send + 'static) {
        self.hooks
            .lock()
            .unwrap()
            .push((path.to_owned(), nth, Box::new(hook)));
    }

    fn serve(&self, path: &str, status: u16, body: impl Into<String>) -> &Self {
        self.answers
            .lock()
            .unwrap()
            .insert(path.to_owned(), VecDeque::from([(status, body.into())]));
        self
    }

    fn serve_in_turn(&self, path: &str, answers: Vec<(u16, String)>) -> &Self {
        self.answers
            .lock()
            .unwrap()
            .insert(path.to_owned(), answers.into());
        self
    }

    fn times_asked(&self, path: &str) -> usize {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|asked| *asked == path)
            .count()
    }

    fn asked_any_v3(&self) -> bool {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .any(|asked| asked.starts_with("/v3/"))
    }
}

impl HttpTransport for Routes {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        tokio::task::yield_now().await;
        let path = request
            .url
            .strip_prefix(BASE)
            .unwrap_or(&request.url)
            .to_owned();
        let nth = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(path.clone());
            asked.iter().filter(|asked| **asked == path).count()
        };
        let hook = {
            let mut hooks = self.hooks.lock().unwrap();
            hooks
                .iter()
                .position(|(p, n, _)| *p == path && *n == nth)
                .map(|at| hooks.remove(at).2)
        };
        if let Some(hook) = hook {
            hook();
        }
        if let Some(left) = self.failures.lock().unwrap().get_mut(&path)
            && *left > 0
        {
            *left -= 1;
            return Err(TransportError::Io("connection reset".to_owned()));
        }
        let mut answers = self.answers.lock().unwrap();
        let (status, body) = match answers.get_mut(&path) {
            Some(queue) if queue.len() > 1 => queue.pop_front().unwrap(),
            Some(queue) => queue.front().cloned().unwrap(),
            None => (404, "not found".to_owned()),
        };
        Ok(HttpResponse::new(status, body.into_bytes()))
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes([seed; 32]),
        KeyClass::new("server").unwrap(),
        SigAlg::ANCHOR,
        KeyPurpose::Objects,
    )
    .unwrap()
}

fn row() -> PolicyRow {
    PolicyRow::new(
        SigPolicy::Hybrid,
        vec![SigAlg::ANCHOR],
        vec![SigAlg::ANCHOR],
        Vec::new(),
    )
    .unwrap()
}

fn signs_objects(key: &SigningKey) -> AnchorKey {
    AnchorKey {
        key: key.public_key().clone(),
        purpose: KeyPurpose::Objects,
    }
}

/// A follower holding generation 1 under `key`. Its statements are held to
/// the composite alone: the shipped succession row adds a hash-based key,
/// far too slow to sign in a debug test, and the rule followed is the same.
fn follower(key: &SigningKey) -> FollowedAnchor {
    FollowedAnchor::new(
        TrustAnchor::new(SUBJECT.as_bytes().to_vec(), 1, vec![signs_objects(key)]),
        row(),
        row(),
    )
}

/// The statement that moves the anchor to `generation`, held by `next`,
/// signed by the generation it replaces.
fn statement(signer: &SigningKey, next: &SigningKey, generation: u64) -> String {
    let statement = SuccessionStatement {
        subject: SUBJECT.as_bytes().to_vec(),
        generation,
        keys: vec![signs_objects(next)],
    };
    hex::encode(
        SignedSuccession::sign(&statement, &[(signer, [7; 32])])
            .unwrap()
            .encode(),
    )
}

fn chain(statements: &[&str]) -> String {
    serde_json::to_string(&AnchorSuccessionChain {
        subject: SUBJECT.to_owned(),
        statements_hex: statements.iter().map(|s| (*s).to_owned()).collect(),
    })
    .unwrap()
}

fn anchors_with(key: &SigningKey, store: Arc<dyn AnchorStore>) -> FollowedAnchors {
    FollowedAnchors::new(follower(key), None, store)
}

fn anchors(key: &SigningKey) -> FollowedAnchors {
    anchors_with(key, Arc::new(InMemoryAnchorStore::default()))
}

fn client(routes: &Routes, anchors: Option<FollowedAnchors>) -> WarrenApiClient<Routes> {
    let client = WarrenApiClient::new(BASE, WarrenIdentity::from_seed(&[0x11; 32]), routes.clone());
    match anchors {
        Some(anchors) => client.with_followed_anchors(anchors),
        None => client,
    }
}

/// Reads the relay list as a client with no acceptance policy does.
async fn relay(client: &WarrenApiClient<Routes>) -> Result<Option<VerifiedRelayList>, ClientError> {
    Ok(
        match client.relay_list_v3(|_| Ok::<(), Infallible>(())).await? {
            V3Document::Accepted(list) => Some(list),
            V3Document::Legacy => None,
            V3Document::NotAccepted(never) => match never {},
        },
    )
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn envelope(envelope: &SignedEnvelope) -> String {
    serde_json::to_string(envelope).unwrap()
}

fn relay_list(generation: u64) -> RelayListV3 {
    RelayListV3 {
        nodes: Vec::new(),
        generation,
        signed_at: now() - 60,
        expires_at: now() + 3600,
        evicted: Vec::new(),
        seal_rotations: Vec::new(),
    }
}

/// The issuer directory each route serves, named after its source so a
/// read says where it came from.
fn directory(issuer_name: &str) -> String {
    format!(
        r#"{{"issuer_name":"{issuer_name}","token_type":2,"epoch_secs":3600,"context_label":"warren/test","quota_per_epoch":4,"prefetch_epochs":1,"keys":[]}}"#
    )
}

/// One signed document the client reads.
#[derive(Clone, Copy, Debug)]
enum Doc {
    RelayList,
    Issuer(CredentialClass),
}

const DOCS: [Doc; 4] = [
    Doc::RelayList,
    Doc::Issuer(CredentialClass::Session),
    Doc::Issuer(CredentialClass::PortEntitlement),
    Doc::Issuer(CredentialClass::BrowserProxy),
];

/// Where a read took its document from.
#[derive(Debug, PartialEq, Eq)]
enum Source {
    V3,
    Legacy,
}

impl Doc {
    fn v3_path(self) -> &'static str {
        match self {
            Doc::RelayList => "/v3/exits",
            Doc::Issuer(CredentialClass::Session) => "/v3/tokens/keys",
            Doc::Issuer(CredentialClass::PortEntitlement) => "/v3/port-entitlements/keys",
            Doc::Issuer(CredentialClass::BrowserProxy) => "/v3/browser-proxy/keys",
        }
    }

    fn legacy_path(self) -> &'static str {
        match self {
            Doc::RelayList => "/v2/exits",
            Doc::Issuer(class) => class.keys_path(),
        }
    }

    fn plain_path(class: CredentialClass) -> &'static str {
        match class {
            CredentialClass::Session => SESSION_TOKEN_DIRECTORY_PATH,
            CredentialClass::PortEntitlement => PORT_ENTITLEMENT_DIRECTORY_PATH,
            CredentialClass::BrowserProxy => BROWSER_PROXY_DIRECTORY_PATH,
        }
    }

    /// The `/v3` copy, signed by `signer`.
    fn signed(self, signer: &SigningKey) -> String {
        match self {
            Doc::RelayList => envelope(&sign_relay_list_v3(&relay_list(5), &[signer]).unwrap()),
            Doc::Issuer(class) => envelope(
                &sign_issuer_directory_v3(
                    Self::plain_path(class),
                    directory("signed"),
                    now() - 60,
                    &[signer],
                )
                .unwrap(),
            ),
        }
    }

    /// The `/v3` copy with its body changed after signing.
    fn changed(self, signer: &SigningKey) -> String {
        let mut changed: SignedEnvelope = serde_json::from_str(&self.signed(signer)).unwrap();
        changed.body = match self {
            Doc::RelayList => changed.body.replace("\"generation\":5", "\"generation\":6"),
            Doc::Issuer(_) => changed.body.replace("signed", "forged"),
        };
        envelope(&changed)
    }

    /// A body the anchor signed as another kind of document.
    fn wrong_schema(self, signer: &SigningKey) -> String {
        match self {
            Doc::RelayList => {
                envelope(&sign_document(schema::NOTICES_V3, &relay_list(5), &[signer]).unwrap())
            }
            Doc::Issuer(class) => {
                let other = match class {
                    CredentialClass::Session => CredentialClass::PortEntitlement,
                    _ => CredentialClass::Session,
                };
                // A directory of another class replayed on this route.
                Doc::Issuer(other).signed(signer)
            }
        }
    }

    /// Serves the legacy copy beside whatever `/v3` answers.
    fn serve_legacy(self, routes: &Routes) {
        let body = match self {
            Doc::RelayList => "legacy relay list".to_owned(),
            Doc::Issuer(_) => directory("legacy"),
        };
        routes.serve(self.legacy_path(), 200, body);
    }

    /// Reads the document as the client does.
    async fn read(self, client: &WarrenApiClient<Routes>) -> Result<Source, ClientError> {
        match self {
            Doc::RelayList => Ok(match relay(client).await? {
                Some(list) => {
                    assert_eq!(list.generation, 5);
                    Source::V3
                }
                None => Source::Legacy,
            }),
            Doc::Issuer(class) => {
                let directory = client.token_keys_for(class).await?;
                Ok(match directory.issuer_name.as_str() {
                    "signed" => Source::V3,
                    "legacy" => Source::Legacy,
                    other => panic!("{self:?}: a directory named {other}"),
                })
            }
        }
    }
}

#[tokio::test]
async fn every_document_is_read_from_v3_under_the_followed_server_anchor() {
    let a = key(1);
    for doc in DOCS {
        let routes = Routes::default();
        routes.serve(doc.v3_path(), 200, doc.signed(&a));
        doc.serve_legacy(&routes);
        let client = client(&routes, Some(anchors(&a)));

        assert_eq!(
            doc.read(&client).await.expect("verified"),
            Source::V3,
            "{doc:?}"
        );
        assert_eq!(routes.times_asked(doc.legacy_path()), 0, "{doc:?}");
    }
}

#[tokio::test]
async fn a_forged_v3_document_is_refused_and_never_traded_for_the_legacy_route() {
    let (a, stranger) = (key(1), key(9));
    for doc in DOCS {
        for (forgery, body) in [
            ("changed body", doc.changed(&a)),
            ("foreign signer", doc.signed(&stranger)),
            ("wrong schema", doc.wrong_schema(&a)),
            ("not an envelope", "{\"nodes\":[]}".to_owned()),
        ] {
            let routes = Routes::default();
            routes.serve(doc.v3_path(), 200, body);
            doc.serve_legacy(&routes);
            let client = client(&routes, Some(anchors(&a)));

            let refused = doc.read(&client).await;

            assert!(
                matches!(
                    &refused,
                    Err(ClientError::DocumentRefused { route, .. }) if route == doc.v3_path()
                ),
                "{doc:?} {forgery}: {refused:?}"
            );
            assert_eq!(
                routes.times_asked(doc.legacy_path()),
                0,
                "{doc:?} {forgery}"
            );
        }
    }
}

#[tokio::test]
async fn a_404_on_v3_reads_the_legacy_route() {
    let a = key(1);
    for doc in DOCS {
        let routes = Routes::default();
        doc.serve_legacy(&routes);
        let client = client(&routes, Some(anchors(&a)));

        assert_eq!(
            doc.read(&client).await.expect("legacy"),
            Source::Legacy,
            "{doc:?}"
        );
        assert_eq!(routes.times_asked(doc.v3_path()), 1, "{doc:?}");
    }
}

#[tokio::test]
async fn another_status_on_v3_is_an_error_and_never_the_legacy_route() {
    let a = key(1);
    for doc in DOCS {
        for status in [500, 503, 403, 204] {
            let routes = Routes::default();
            routes.serve(doc.v3_path(), status, "");
            doc.serve_legacy(&routes);
            let client = client(&routes, Some(anchors(&a)));

            let refused = doc.read(&client).await;

            assert!(
                matches!(&refused, Err(ClientError::ServerStatus { status: s, .. }) if *s == status),
                "{doc:?} {status}: {refused:?}"
            );
            assert_eq!(routes.times_asked(doc.legacy_path()), 0, "{doc:?}");
        }
    }
}

#[tokio::test]
async fn a_client_without_followed_anchors_never_asks_v3() {
    for doc in DOCS {
        let routes = Routes::default();
        routes.serve(doc.v3_path(), 200, doc.signed(&key(1)));
        doc.serve_legacy(&routes);
        let client = client(&routes, None);

        assert_eq!(
            doc.read(&client).await.expect("legacy"),
            Source::Legacy,
            "{doc:?}"
        );
        assert!(!routes.asked_any_v3(), "{doc:?}");
    }
}

#[tokio::test]
async fn the_chain_is_followed_at_the_first_read_and_kept_in_the_store() {
    let (a, b) = (key(1), key(2));
    let routes = Routes::default();
    routes
        .serve(SUCCESSION, 200, chain(&[&statement(&a, &b, 2)]))
        .serve("/v3/exits", 200, Doc::RelayList.signed(&b));
    let store = Arc::new(InMemoryAnchorStore::default());
    let anchors = anchors_with(&a, store.clone());
    let client = client(&routes, Some(anchors.clone()));

    for _ in 0..2 {
        assert!(relay(&client).await.expect("read").is_some());
    }

    assert_eq!(anchors.generation(Anchor::ServerKey), Some(2));
    assert_eq!(
        routes.times_asked("/v3/exits"),
        2,
        "each document is good at its first copy, though only the generation \
         the chain names signs it"
    );
    assert_eq!(
        routes.times_asked(SUCCESSION),
        1,
        "the chain is asked for once at start, not at every read"
    );
    assert_eq!(
        store.load(SUBJECT).map(|kept| kept.statements_hex.len()),
        Some(1)
    );
}

#[tokio::test]
async fn a_refused_document_follows_the_chain_and_is_verified_once_more() {
    let (a, b) = (key(1), key(2));
    let routes = Routes::default();
    // The anchor rotated after this client started.
    routes
        .serve_in_turn(
            SUCCESSION,
            vec![(404, String::new()), (200, chain(&[&statement(&a, &b, 2)]))],
        )
        .serve("/v3/exits", 200, Doc::RelayList.signed(&b));
    let store = Arc::new(InMemoryAnchorStore::default());
    let anchors = anchors_with(&a, store.clone());
    let client = client(&routes, Some(anchors.clone()));

    assert!(relay(&client).await.expect("verified").is_some());

    assert_eq!(anchors.generation(Anchor::ServerKey), Some(2));
    assert_eq!(routes.times_asked(SUCCESSION), 2);
    assert_eq!(
        routes.times_asked("/v3/exits"),
        1,
        "verified once more, not fetched"
    );
    assert!(store.load(SUBJECT).is_some(), "the reached anchor is kept");
    assert_eq!(
        store.load_seen(SUBJECT).persisted(),
        vec!["/v3/exits".to_owned()],
        "a document verified once followed marks its route"
    );
}

#[tokio::test]
async fn a_document_still_refused_once_the_chain_is_followed_is_an_error() {
    let (a, b, stranger) = (key(1), key(2), key(9));
    let routes = Routes::default();
    routes
        .serve(SUCCESSION, 200, chain(&[&statement(&a, &b, 2)]))
        .serve("/v3/exits", 200, Doc::RelayList.signed(&stranger));
    let anchors = anchors(&a);
    let client = client(&routes, Some(anchors.clone()));

    let refused = relay(&client).await;

    assert!(
        matches!(refused, Err(ClientError::DocumentRefused { .. })),
        "{refused:?}"
    );
    assert_eq!(anchors.generation(Anchor::ServerKey), Some(2));
}

#[tokio::test]
async fn a_later_shorter_chain_is_refused_and_the_generation_reached_is_kept() {
    let (a, b, c) = (key(1), key(2), key(3));
    let (st2, st3) = (statement(&a, &b, 2), statement(&b, &c, 3));
    let routes = Routes::default();
    routes.serve(SUCCESSION, 200, chain(&[&st2, &st3]));
    let store = Arc::new(InMemoryAnchorStore::default());
    let anchors = anchors_with(&a, store.clone());
    let client = client(&routes, Some(anchors.clone()));
    assert!(client.follow_anchors().await.expect("followed"));
    assert_eq!(anchors.generation(Anchor::ServerKey), Some(3));

    for shorter in [chain(&[&st2]), chain(&[])] {
        routes.serve(SUCCESSION, 200, shorter);
        assert!(!client.follow_anchors().await.expect("asked"));
        assert_eq!(anchors.generation(Anchor::ServerKey), Some(3));
        assert_eq!(
            store.load(SUBJECT).map(|kept| kept.statements_hex),
            Some(vec![st2.clone(), st3.clone()])
        );
    }

    routes.serve("/v3/exits", 200, Doc::RelayList.signed(&c));
    assert!(relay(&client).await.expect("verified").is_some());
}

#[tokio::test]
async fn a_restarted_client_verifies_under_the_generation_it_kept_without_asking_first() {
    let (a, b) = (key(1), key(2));
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    let first = anchors_with(&a, store.clone());
    assert!(
        first
            .apply_chain(
                Anchor::ServerKey,
                &serde_json::from_str(&chain(&[&statement(&a, &b, 2)])).unwrap()
            )
            .advanced
    );

    let restarted = anchors_with(&a, store);
    assert_eq!(restarted.generation(Anchor::ServerKey), Some(2));

    // The succession route no longer answers: the kept generation is enough.
    let routes = Routes::default();
    routes.serve("/v3/exits", 200, Doc::RelayList.signed(&b));
    let client = client(&routes, Some(restarted));
    assert!(relay(&client).await.expect("verified").is_some());
}

#[tokio::test]
async fn the_root_anchor_follows_its_own_chain_and_the_directory_trust_moves_with_it() {
    const ROOT: &str = "warren/test/root";
    let (server, root, next_root) = (key(1), key(4), key(5));
    let root_follower = FollowedAnchor::new(
        TrustAnchor::new(ROOT.as_bytes().to_vec(), 1, vec![signs_objects(&root)]),
        row(),
        row(),
    );
    let root_statement = SuccessionStatement {
        subject: ROOT.as_bytes().to_vec(),
        generation: 2,
        keys: vec![signs_objects(&next_root)],
    };
    let root_chain = serde_json::to_string(&AnchorSuccessionChain {
        subject: ROOT.to_owned(),
        statements_hex: vec![hex::encode(
            SignedSuccession::sign(&root_statement, &[(&root, [7; 32])])
                .unwrap()
                .encode(),
        )],
    })
    .unwrap();
    let routes = Routes::default();
    routes.serve("/v3/anchors/multihop_root/succession", 200, root_chain);
    let store = Arc::new(InMemoryAnchorStore::default());
    let anchors = FollowedAnchors::new(follower(&server), Some(root_follower), store.clone());
    let client = client(&routes, Some(anchors.clone()));

    assert!(client.follow_anchors().await.expect("followed"));

    assert_eq!(anchors.generation(Anchor::ServerKey), Some(1));
    assert_eq!(anchors.generation(Anchor::MultihopRoot), Some(2));
    let trust = anchors.directory_trust().expect("a root is held");
    assert_eq!(trust.root.anchor.generation(), 2);
    assert_eq!(
        trust.root.anchor.keys()[0].key,
        next_root.public_key().clone()
    );
    assert_eq!(
        anchors.root_trust().map(|root| root.anchor.generation()),
        Some(2)
    );
    assert_eq!(anchors.server_trust().anchor.generation(), 1);
    assert!(store.load(ROOT).is_some());
    assert!(
        store.load(SUBJECT).is_none(),
        "the server anchor did not move"
    );
}

#[tokio::test]
async fn the_first_document_is_asked_for_with_the_chain_and_verified_under_it() {
    let (a, b) = (key(1), key(2));
    let routes = Routes::default();
    routes
        .serve(SUCCESSION, 200, chain(&[&statement(&a, &b, 2)]))
        .serve("/v3/exits", 200, Doc::RelayList.signed(&b));
    let anchors = anchors(&a);
    // What the server anchor had reached when the document was asked for.
    let reached = Arc::new(Mutex::new(None));
    routes.when_asked("/v3/exits", 1, {
        let (anchors, reached) = (anchors.clone(), reached.clone());
        move || *reached.lock().unwrap() = anchors.generation(Anchor::ServerKey)
    });
    let client = client(&routes, Some(anchors));

    let read = relay(&client).await;

    assert!(matches!(read, Ok(Some(_))), "{read:?}");
    assert_eq!(
        *reached.lock().unwrap(),
        Some(1),
        "the document does not wait for the chain to be asked for"
    );
    assert_eq!(
        routes.times_asked("/v3/exits"),
        1,
        "the one copy read is verified under the generation the chain reached"
    );
}

#[tokio::test]
async fn the_chains_of_all_the_anchors_are_asked_for_at_once() {
    const ROOT_SUCCESSION: &str = "/v3/anchors/multihop_root/succession";
    let (a, b) = (key(1), key(2));
    let root_follower = FollowedAnchor::new(
        TrustAnchor::new(
            b"warren/test/root".to_vec(),
            1,
            vec![signs_objects(&key(4))],
        ),
        row(),
        row(),
    );
    let routes = Routes::default();
    routes.serve(SUCCESSION, 200, chain(&[&statement(&a, &b, 2)]));
    let anchors = FollowedAnchors::new(
        follower(&a),
        Some(root_follower),
        Arc::new(InMemoryAnchorStore::default()),
    );
    // What the server anchor had reached when the root's chain was asked for.
    let reached = Arc::new(Mutex::new(None));
    routes.when_asked(ROOT_SUCCESSION, 1, {
        let (anchors, reached) = (anchors.clone(), reached.clone());
        move || *reached.lock().unwrap() = anchors.generation(Anchor::ServerKey)
    });
    let client = client(&routes, Some(anchors.clone()));

    assert!(client.follow_anchors().await.expect("followed"));

    assert_eq!(
        *reached.lock().unwrap(),
        Some(1),
        "the root's chain does not wait for the server's answer"
    );
    assert_eq!(anchors.generation(Anchor::ServerKey), Some(2));
}

#[tokio::test]
async fn a_held_trust_is_never_followed() {
    let a = key(1);
    let trust = |key: &SigningKey| EnvelopeTrust {
        anchor: TrustAnchor::new(SUBJECT.as_bytes().to_vec(), 1, vec![signs_objects(key)]),
        row: row(),
    };
    let anchors = FollowedAnchors::held(DirectoryTrustV3 {
        server: trust(&a),
        root: trust(&key(4)),
    });
    let routes = Routes::default();
    routes
        .serve(SUCCESSION, 200, chain(&[&statement(&a, &key(2), 2)]))
        .serve("/v3/exits", 200, Doc::RelayList.signed(&a));
    let client = client(&routes, Some(anchors.clone()));

    assert!(relay(&client).await.expect("verified").is_some());
    assert!(!client.follow_anchors().await.expect("nothing to follow"));
    assert_eq!(routes.times_asked(SUCCESSION), 0);
    assert_eq!(anchors.generation(Anchor::ServerKey), Some(1));
}

#[tokio::test]
async fn a_document_signed_under_a_generation_another_reader_reached_is_verified() {
    let (a, b) = (key(1), key(2));
    let rotated = chain(&[&statement(&a, &b, 2)]);
    let routes = Routes::default();
    routes
        .serve_in_turn(
            SUCCESSION,
            vec![(404, String::new()), (200, rotated.clone())],
        )
        .serve("/v3/exits", 200, Doc::RelayList.signed(&b));
    let anchors = anchors(&a);
    // Another reader of the same anchors follows the chain while this read
    // asks for it, so this read finds nothing left to advance.
    let other = anchors.clone();
    let parsed: AnchorSuccessionChain = serde_json::from_str(&rotated).unwrap();
    routes.when_asked(SUCCESSION, 2, move || {
        assert!(other.apply_chain(Anchor::ServerKey, &parsed).advanced);
    });
    let client = client(&routes, Some(anchors.clone()));

    let read = relay(&client).await;

    assert!(matches!(read, Ok(Some(_))), "{read:?}");
    assert_eq!(anchors.generation(Anchor::ServerKey), Some(2));
}

#[tokio::test]
async fn concurrent_first_reads_ask_for_the_chain_once() {
    let (a, b) = (key(1), key(2));
    let routes = Routes::default();
    routes
        .serve(SUCCESSION, 200, chain(&[&statement(&a, &b, 2)]))
        .serve("/v3/exits", 200, Doc::RelayList.signed(&b));
    let client = client(&routes, Some(anchors(&a)));

    let (first, second) = tokio::join!(relay(&client), relay(&client));

    assert!(matches!(first, Ok(Some(_))), "{first:?}");
    assert!(matches!(second, Ok(Some(_))), "{second:?}");
    assert_eq!(routes.times_asked(SUCCESSION), 1);
}

#[tokio::test]
async fn a_start_follow_that_cannot_reach_the_api_is_tried_again_at_the_next_read() {
    let (a, b) = (key(1), key(2));
    let routes = Routes::default();
    routes
        .serve(SUCCESSION, 200, chain(&[&statement(&a, &b, 2)]))
        .serve("/v3/exits", 200, Doc::RelayList.signed(&b))
        .fail(SUCCESSION, 1);
    let client = client(&routes, Some(anchors(&a)));

    let failed = relay(&client).await;
    assert!(
        matches!(failed, Err(ClientError::Transport(_))),
        "a document that came is worth nothing while the chain did not: {failed:?}"
    );

    let read = relay(&client).await;
    assert!(matches!(read, Ok(Some(_))), "{read:?}");
    assert_eq!(routes.times_asked(SUCCESSION), 2);
}

#[tokio::test]
async fn a_succession_route_answering_nothing_usable_keeps_the_anchor_held() {
    let (a, b) = (key(1), key(2));
    // A chain the follower would apply, carried in a body past the largest
    // document a client reads.
    let oversize = format!(
        "{}{}",
        chain(&[&statement(&a, &b, 2)]),
        " ".repeat(warren_contract::envelope::MAX_ENVELOPE_LEN)
    );
    for (case, status, body) in [
        ("server error", 500, String::new()),
        ("not a chain", 200, "not json".to_owned()),
        (
            "account closed",
            401,
            r#"{"error":"account_closed"}"#.to_owned(),
        ),
        (
            "update required",
            401,
            r#"{"error":"update_required"}"#.to_owned(),
        ),
        ("oversize", 200, oversize),
    ] {
        let routes = Routes::default();
        routes
            .serve(SUCCESSION, status, body)
            .serve("/v3/exits", 200, Doc::RelayList.signed(&a));
        let anchors = anchors(&a);
        let client = client(&routes, Some(anchors.clone()));

        let read = relay(&client).await;

        assert!(matches!(read, Ok(Some(_))), "{case}: {read:?}");
        assert_eq!(anchors.generation(Anchor::ServerKey), Some(1), "{case}");
    }
}

#[tokio::test]
async fn a_succession_body_longer_than_an_envelope_is_too_large() {
    use warren_contract::envelope::MAX_ENVELOPE_LEN;

    let routes = Routes::default();
    routes.serve(SUCCESSION, 200, " ".repeat(MAX_ENVELOPE_LEN + 1));
    let client = client(&routes, Some(anchors(&key(1))));

    let read = client.anchor_succession(Anchor::ServerKey).await;

    assert!(
        matches!(read, Err(ClientError::ResponseTooLarge { limit }) if limit == MAX_ENVELOPE_LEN),
        "{read:?}"
    );
}

/// The chain of [`SUBJECT`] kept as `statements`.
fn kept(statements: &[&String]) -> AnchorSuccessionChain {
    AnchorSuccessionChain {
        subject: SUBJECT.to_owned(),
        statements_hex: statements.iter().map(|s| (*s).clone()).collect(),
    }
}

/// The statements that take the anchor shipped at generation 1 under
/// `key(1)` to generations 2 to 5, under `key(2)` to `key(5)`.
fn served_chain() -> [String; 4] {
    [
        statement(&key(1), &key(2), 2),
        statement(&key(2), &key(3), 3),
        statement(&key(3), &key(4), 4),
        statement(&key(4), &key(5), 5),
    ]
}

#[test]
fn the_store_never_trades_a_chain_for_one_behind_it() {
    let store = InMemoryAnchorStore::default();
    let [s2, s3, s4, _] = served_chain();

    store.store(&kept(&[&s2, &s3]));
    store.store(&kept(&[&s2]));
    store.store(&kept(&[&s3]));
    store.store(&kept(&[]));
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3])));
    let mut chains = vec![kept(&[&s2, &s3])];
    assert!(
        !crate::followed::keep_reached(&mut chains, &kept(&[&s2, &s3])),
        "the same chain changes nothing"
    );

    store.store(&kept(&[&s2, &s3, &s4]));
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4])));
}

#[test]
fn a_fork_never_replaces_the_kept_chain() {
    let store = InMemoryAnchorStore::default();
    let [s2, s3, s4, s5] = served_chain();
    let (f3, f4, f5) = (
        statement(&key(2), &key(9), 3),
        statement(&key(9), &key(10), 4),
        statement(&key(10), &key(11), 5),
    );
    store.store(&kept(&[&s2, &s3, &s4]));

    // A follower that started from the shipped generation (its kept copy
    // could not be read) and was served a fork, shorter or further, from
    // the shipped generation or from a later one.
    store.store(&kept(&[&s2, &f3]));
    store.store(&kept(&[&s2, &f3, &f4, &f5]));
    store.store(&kept(&[&f3, &f4, &f5]));
    // Another anchor's statements claim nothing about this one.
    let other = SuccessionStatement {
        subject: b"warren/test/other".to_vec(),
        generation: 9,
        keys: vec![signs_objects(&key(12))],
    };
    let other = hex::encode(
        SignedSuccession::sign(&other, &[(&key(4), [7; 32])])
            .unwrap()
            .encode(),
    );
    store.store(&kept(&[&other]));

    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4])));
    let mut chains = vec![kept(&[&s2, &s3, &s4])];
    assert!(!crate::followed::keep_reached(
        &mut chains,
        &kept(&[&s2, &f3, &f4, &f5])
    ));
    assert!(crate::followed::keep_reached(
        &mut chains,
        &kept(&[&s2, &s3, &s4, &s5])
    ));
    assert_eq!(chains, vec![kept(&[&s2, &s3, &s4, &s5])]);
}

#[test]
fn a_chain_that_starts_at_a_later_shipped_generation_moves_the_kept_one_forward() {
    let store = InMemoryAnchorStore::default();
    let [s2, s3, s4, s5] = served_chain();
    // Kept by a build that ships generation 1.
    store.store(&kept(&[&s2, &s3]));

    // A build that ships generation 2 keeps only what lies above it; the
    // store keeps what the older build needs below it.
    store.store(&kept(&[&s3, &s4]));
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4])));

    // And the older build, sharing the store, moves it on again.
    store.store(&kept(&[&s2, &s3]));
    store.store(&kept(&[&s2, &s3, &s4, &s5]));
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4, &s5])));

    // A build that ships generation 3 next to a store left at generation
    // 2 by a build that ships generation 1: the store keeps both chains,
    // across the gap between them.
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    store.store(&kept(&[&s2]));
    store.store(&kept(&[&s4, &s5]));
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s4, &s5])));
    // The older build replays up to the gap, and its next chain fills it.
    let older = anchors_with(&key(1), store.clone());
    assert_eq!(older.generation(Anchor::ServerKey), Some(2));
    assert!(
        older
            .apply_chain(Anchor::ServerKey, &kept(&[&s2, &s3, &s4, &s5]))
            .advanced
    );
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4, &s5])));
}

#[test]
fn a_chain_that_starts_lower_joins_the_kept_one_and_drops_none_of_it() {
    let store = InMemoryAnchorStore::default();
    let [s2, s3, s4, s5] = served_chain();
    // Kept by a build that ships generation 2, at generation 5.
    store.store(&kept(&[&s3, &s4, &s5]));

    // An older build, sharing the store, that reached generation 3 only.
    store.store(&kept(&[&s2, &s3]));

    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4, &s5])));
}

#[test]
fn a_kept_entry_whose_signatures_were_damaged_holds_one_restart_back_only() {
    let [s2, s3, _, _] = served_chain();
    // The statement of `s3` under signatures no follower verifies.
    let damaged = statement(&key(8), &key(3), 3);
    assert_ne!(damaged, s3);
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    store.store(&kept(&[&s2, &damaged]));

    // A restart replays up to the damaged entry, then verifies the served
    // chain from there.
    let restarted = anchors_with(&key(1), store.clone());
    assert_eq!(restarted.generation(Anchor::ServerKey), Some(2));
    assert!(
        restarted
            .apply_chain(Anchor::ServerKey, &kept(&[&s2, &s3]))
            .advanced
    );

    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3])));
    assert_eq!(
        anchors_with(&key(1), store).generation(Anchor::ServerKey),
        Some(3),
        "the next restart holds the generation reached"
    );
}

#[test]
fn a_copy_read_back_joins_the_kept_chain_and_never_replaces_its_signatures() {
    use crate::followed::keep_read_back;

    let [s2, s3, s4, _] = served_chain();
    let damaged = statement(&key(8), &key(3), 3);
    let mut chains = vec![kept(&[&s2, &s3])];

    assert!(!keep_read_back(&mut chains, &kept(&[&s2, &damaged])));
    assert!(keep_read_back(&mut chains, &kept(&[&damaged, &s4])));
    assert_eq!(chains, vec![kept(&[&s2, &s3, &s4])]);
    // A fork read back is refused as a fork reached is.
    let forked = statement(&key(2), &key(9), 3);
    assert!(!keep_read_back(&mut chains, &kept(&[&s2, &forked])));
    assert_eq!(chains, vec![kept(&[&s2, &s3, &s4])]);
}

/// `statement` and `signatures` as one entry of a kept chain, in hex.
fn entry_of(statement: &[u8], signatures: &[u8]) -> String {
    // The statement as a length-prefixed byte string (a LEB128 length),
    // then the signature set.
    let mut bytes = Vec::new();
    let mut length = statement.len();
    while length >= 0x80 {
        bytes.push(u8::try_from(length & 0x7f).unwrap() | 0x80);
        length >>= 7;
    }
    bytes.push(u8::try_from(length).unwrap());
    bytes.extend_from_slice(statement);
    bytes.extend_from_slice(signatures);
    hex::encode(bytes)
}

/// `signed` damaged into another statement of `generation`, held by
/// `next`: it still decodes, under signatures that cover the statement it
/// was.
fn damaged_into(signed: &str, next: &SigningKey, generation: u64) -> String {
    let signatures = SignedSuccession::decode(&hex::decode(signed).unwrap())
        .unwrap()
        .signatures()
        .encode()
        .unwrap();
    let statement = SuccessionStatement {
        subject: SUBJECT.as_bytes().to_vec(),
        generation,
        keys: vec![signs_objects(next)],
    };
    entry_of(&statement.encode(), &signatures)
}

#[test]
fn a_kept_statement_damaged_into_another_one_yields_to_the_chain_a_follower_verified() {
    let [s2, s3, s4, _] = served_chain();
    let damaged = damaged_into(&s3, &key(9), 3);
    assert!(SignedSuccession::decode(&hex::decode(&damaged).unwrap()).is_ok());
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    store.store(&kept(&[&s2, &damaged]));
    assert_eq!(
        store.load(SUBJECT),
        Some(kept(&[&s2, &damaged])),
        "a subject with nothing kept takes the chain as it is"
    );

    // A restart replays up to the damaged entry, then verifies the served
    // chain from there.
    let restarted = anchors_with(&key(1), store.clone());
    assert_eq!(restarted.generation(Anchor::ServerKey), Some(2));
    assert!(
        restarted
            .apply_chain(Anchor::ServerKey, &kept(&[&s2, &s3, &s4]))
            .advanced
    );

    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4])));
    assert_eq!(
        anchors_with(&key(1), store).generation(Anchor::ServerKey),
        Some(4)
    );
}

#[test]
fn a_fork_a_follower_verified_never_replaces_a_kept_chain_that_verifies() {
    let [s2, s3, _, _] = served_chain();
    let (f3, f4) = (
        statement(&key(2), &key(9), 3),
        statement(&key(9), &key(10), 4),
    );
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    // A follower that started before anything was kept.
    let early = anchors_with(&key(1), store.clone());
    // Another one keeps the chain the API serves.
    assert!(
        anchors_with(&key(1), store.clone())
            .apply_chain(Anchor::ServerKey, &kept(&[&s2, &s3]))
            .advanced
    );

    // The first one is served a fork, further than the kept chain.
    assert!(
        early
            .apply_chain(Anchor::ServerKey, &kept(&[&s2, &f3, &f4]))
            .advanced
    );

    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3])));
}

/// The anchor a build ships at `generation` under `key`, restored from
/// `store` and kept there.
fn shipped_at(generation: u64, key: &SigningKey, store: Arc<dyn AnchorStore>) -> FollowedAnchors {
    FollowedAnchors::new(
        FollowedAnchor::new(
            TrustAnchor::new(
                SUBJECT.as_bytes().to_vec(),
                generation,
                vec![signs_objects(key)],
            ),
            row(),
            row(),
        ),
        None,
        store,
    )
}

#[test]
fn a_kept_entry_the_follower_cannot_judge_counts_as_verified() {
    let [s2, _, _, s5] = served_chain();
    let (f3, f4, f5) = (
        statement(&key(2), &key(9), 3),
        statement(&key(9), &key(10), 4),
        statement(&key(10), &key(11), 5),
    );
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    // Kept by a build that ships generation 4: nothing below it.
    store.store(&kept(&[&s5]));

    // A build that ships generation 1 follows a fork from generation 3.
    // Its own history says nothing about the key that signed the kept
    // entry.
    assert!(
        shipped_at(1, &key(1), store.clone())
            .apply_chain(Anchor::ServerKey, &kept(&[&s2, &f3, &f4, &f5]))
            .advanced
    );

    assert_eq!(store.load(SUBJECT), Some(kept(&[&s5])));
}

#[test]
fn a_statement_damaged_into_a_later_generation_yields_to_the_build_that_ships_the_one_before() {
    let [s2, s3, s4, _] = served_chain();
    // A statement signed by the key of generation 2 that claims
    // generation 4: no follower replays it.
    let ahead = statement(&key(2), &key(3), 4);
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    store.store(&kept(&[&s2, &ahead]));

    // A build that ships generation 1 cannot judge it: the kept chain
    // lacks generation 3, which is not the one it ships.
    let older = shipped_at(1, &key(1), store.clone());
    assert_eq!(older.generation(Anchor::ServerKey), Some(2));
    assert!(
        older
            .apply_chain(Anchor::ServerKey, &kept(&[&s2, &s3, &s4]))
            .advanced
    );
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &ahead])));

    // A build that ships generation 3 replays it from its own anchor.
    let newer = shipped_at(3, &key(3), store.clone());
    assert_eq!(newer.generation(Anchor::ServerKey), Some(3));
    assert!(
        newer
            .apply_chain(Anchor::ServerKey, &kept(&[&s2, &s3, &s4]))
            .advanced
    );
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s4])));

    // The older build then fills the gap.
    let older = shipped_at(1, &key(1), store.clone());
    assert!(
        older
            .apply_chain(Anchor::ServerKey, &kept(&[&s2, &s3, &s4]))
            .advanced
    );
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4])));
}

#[test]
fn a_forged_chain_claims_no_more_than_one_succession_route_serves() {
    use warren_contract::envelope::MAX_ENVELOPE_LEN;

    // Entries that decode, with no key and no signature, at generations
    // whose encoding has one length.
    let unsigned = |generation: u64| {
        let statement = SuccessionStatement {
            subject: SUBJECT.as_bytes().to_vec(),
            generation,
            keys: Vec::new(),
        };
        entry_of(
            &statement.encode(),
            &warrenguard_suite::signature::SignatureSet::default()
                .encode()
                .unwrap(),
        )
    };
    let first: u64 = 1 << 21;
    let fits = MAX_ENVELOPE_LEN / unsigned(first).len();
    let count = u64::try_from(fits).unwrap() + 64;
    let forged: Vec<String> = (first..first + count).map(unsigned).collect();
    let next = unsigned(first + count + 1);
    let store = InMemoryAnchorStore::default();
    store.store(&AnchorSuccessionChain {
        subject: SUBJECT.to_owned(),
        statements_hex: forged.clone(),
    });

    store.store(&kept(&[&next]));

    let mut claimed = forged[..fits].to_vec();
    claimed.push(next);
    assert_eq!(
        store.load(SUBJECT).map(|kept| kept.statements_hex),
        Some(claimed)
    );
}

#[test]
fn an_older_build_reaching_the_kept_generation_from_lower_takes_the_store() {
    let store = InMemoryAnchorStore::default();
    let [s2, s3, s4, s5] = served_chain();
    // Kept by a build that ships generation 3. An older build cannot
    // replay it from generation 1, and follows the served chain instead.
    store.store(&kept(&[&s4, &s5]));

    store.store(&kept(&[&s2, &s3, &s4, &s5]));
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4, &s5])));

    // The later build, at the same generation, takes nothing back.
    store.store(&kept(&[&s4, &s5]));
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3, &s4, &s5])));
}

#[test]
fn the_same_statement_under_other_signatures_is_the_same_chain() {
    let store = InMemoryAnchorStore::default();
    let [s2, s3, _, _] = served_chain();
    let cosigned = hex::encode(
        SignedSuccession::sign(
            &SuccessionStatement {
                subject: SUBJECT.as_bytes().to_vec(),
                generation: 2,
                keys: vec![signs_objects(&key(2))],
            },
            &[(&key(1), [7; 32]), (&key(8), [7; 32])],
        )
        .unwrap()
        .encode(),
    );
    assert_ne!(cosigned, s2);
    store.store(&kept(&[&s2]));
    store.store(&kept(&[&cosigned]));
    assert_eq!(
        store.load(SUBJECT),
        Some(kept(&[&cosigned])),
        "the same statement, under the signatures a follower verified last"
    );

    store.store(&kept(&[&s2, &s3]));

    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2, &s3])));
}

#[test]
fn an_entry_damaged_past_decoding_is_replaced_by_the_next_chain_verified() {
    let [s2, s3, s4, _] = served_chain();
    let torn = s3[..s3.len() / 4 * 2].to_owned();
    let not_hex = "zz".to_owned();
    for damaged in [torn, not_hex] {
        let store = InMemoryAnchorStore::default();
        store.store(&kept(&[&s2, &damaged, &s4]));

        // A restarted follower holds generation 2, the entries before the
        // damage, and verifies the served chain from there, up to the
        // generation the damaged copy already names.
        store.store(&kept(&[&s2, &s3, &s4]));

        assert_eq!(
            store.load(SUBJECT),
            Some(kept(&[&s2, &s3, &s4])),
            "{damaged}"
        );
    }

    // A copy whose entries all claim nothing claims no generation.
    let store = InMemoryAnchorStore::default();
    store.store(&kept(&[&"zz".to_owned()]));
    store.store(&kept(&[&s2]));
    assert_eq!(store.load(SUBJECT), Some(kept(&[&s2])));
}

#[test]
fn an_entry_that_does_not_rise_claims_nothing() {
    let [s2, s3, s4, _] = served_chain();
    // An entry at or below the generation before it: no follower replays
    // past it, and the copy is damaged from there.
    let store = InMemoryAnchorStore::default();
    store.store(&kept(&[&s3, &s2, &s4]));

    store.store(&kept(&[&s3]));

    assert_eq!(store.load(SUBJECT), Some(kept(&[&s3])));
}

#[test]
fn every_shipped_environment_follows_its_own_anchors() {
    use warren_contract::product::Environment;

    let store = || -> Arc<dyn AnchorStore> { Arc::new(InMemoryAnchorStore::default()) };
    for environment in [Environment::Prod, Environment::Beta, Environment::Staging] {
        assert!(
            FollowedAnchors::shipped(environment, store()).is_some(),
            "{environment:?}"
        );
    }
}

#[test]
fn a_followed_composite_server_is_required_at_the_generation_reached() {
    let (a, b) = (key(1), key(2));
    let anchors = anchors(&a);
    let composite = crate::CompositeServer::default();
    assert!(composite.required().is_none());

    composite.learned_followed(anchors.clone());
    assert_eq!(
        composite.required().map(|trust| trust.anchor.generation()),
        Some(1)
    );

    assert!(
        anchors
            .apply_chain(
                Anchor::ServerKey,
                &serde_json::from_str(&chain(&[&statement(&a, &b, 2)])).unwrap()
            )
            .advanced
    );
    let required = composite.required().expect("still required");
    assert_eq!(required.anchor.generation(), 2);
    assert_eq!(required.anchor.keys()[0].key, b.public_key().clone());
}

#[tokio::test]
async fn a_404_on_a_route_that_served_a_verified_document_is_refused() {
    let a = key(1);
    for doc in DOCS {
        let routes = Routes::default();
        routes.serve(doc.v3_path(), 200, doc.signed(&a));
        doc.serve_legacy(&routes);
        let client = client(&routes, Some(anchors(&a)));
        assert_eq!(doc.read(&client).await.expect("verified"), Source::V3);
        let followed = routes.times_asked(SUCCESSION);

        routes.serve(doc.v3_path(), 404, "not found");
        let withdrawn = doc.read(&client).await;

        assert!(
            matches!(
                &withdrawn,
                Err(ClientError::DocumentWithdrawn { route }) if route == doc.v3_path()
            ),
            "{doc:?}: {withdrawn:?}"
        );
        assert_eq!(routes.times_asked(doc.legacy_path()), 0, "{doc:?}");
        assert_eq!(
            routes.times_asked(SUCCESSION),
            followed,
            "{doc:?}: a withdrawn route starts no succession fetch"
        );
    }
}

#[tokio::test]
async fn a_404_before_any_verified_document_keeps_falling_back() {
    let a = key(1);
    for doc in DOCS {
        let routes = Routes::default();
        doc.serve_legacy(&routes);
        let client = client(&routes, Some(anchors(&a)));

        for _ in 0..2 {
            assert_eq!(
                doc.read(&client).await.expect("legacy"),
                Source::Legacy,
                "{doc:?}"
            );
        }
        assert!(
            client
                .followed_anchors()
                .unwrap()
                .v3_seen()
                .persisted()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn a_refused_or_not_accepted_document_marks_nothing() {
    let (a, stranger) = (key(1), key(9));
    let forged = Routes::default();
    forged.serve("/v3/exits", 200, Doc::RelayList.signed(&stranger));
    Doc::RelayList.serve_legacy(&forged);
    let not_accepted = Routes::default();
    not_accepted.serve("/v3/exits", 200, Doc::RelayList.signed(&a));
    Doc::RelayList.serve_legacy(&not_accepted);

    let first = client(&forged, Some(anchors(&a)));
    assert!(relay(&first).await.is_err());
    let second = client(&not_accepted, Some(anchors(&a)));
    let policy = second.relay_list_v3(|_| Err("stale")).await;
    assert!(
        matches!(policy, Ok(V3Document::NotAccepted("stale"))),
        "{policy:?}"
    );

    for (routes, client) in [(&forged, &first), (&not_accepted, &second)] {
        routes.serve("/v3/exits", 404, "not found");
        assert!(
            matches!(relay(client).await, Ok(None)),
            "nothing marked: the 404 reads the legacy route"
        );
        assert!(
            client
                .followed_anchors()
                .unwrap()
                .v3_seen()
                .persisted()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn the_mark_of_one_route_leaves_the_others_alone() {
    let a = key(1);
    let routes = Routes::default();
    routes.serve("/v3/exits", 200, Doc::RelayList.signed(&a));
    let session = Doc::Issuer(CredentialClass::Session);
    session.serve_legacy(&routes);
    let client = client(&routes, Some(anchors(&a)));

    assert_eq!(Doc::RelayList.read(&client).await.unwrap(), Source::V3);
    assert_eq!(session.read(&client).await.unwrap(), Source::Legacy);
    assert_eq!(
        client.followed_anchors().unwrap().v3_seen().persisted(),
        vec!["/v3/exits".to_owned()]
    );
}

#[tokio::test]
async fn the_mark_survives_a_restart_through_the_store() {
    let a = key(1);
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    let routes = Routes::default();
    routes.serve("/v3/exits", 200, Doc::RelayList.signed(&a));
    Doc::RelayList.serve_legacy(&routes);
    let first = client(&routes, Some(anchors_with(&a, store.clone())));
    assert!(relay(&first).await.expect("verified").is_some());
    assert_eq!(
        store.load_seen(SUBJECT).persisted(),
        vec!["/v3/exits".to_owned()]
    );

    routes.serve("/v3/exits", 404, "not found");
    let restarted = client(&routes, Some(anchors_with(&a, store)));
    let withdrawn = relay(&restarted).await;

    assert!(
        matches!(withdrawn, Err(ClientError::DocumentWithdrawn { .. })),
        "{withdrawn:?}"
    );
    assert_eq!(routes.times_asked("/v2/exits"), 0);
}

#[tokio::test]
async fn each_environment_keeps_its_own_marks() {
    let a = key(1);
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    let routes = Routes::default();
    routes.serve("/v3/exits", 200, Doc::RelayList.signed(&a));
    let beta = client(&routes, Some(anchors_with(&a, store.clone())));
    assert!(relay(&beta).await.expect("verified").is_some());

    // Another API, whose server anchor names another environment, over the
    // same store.
    let other = FollowedAnchors::new(
        FollowedAnchor::new(
            TrustAnchor::new(b"warren/other/server".to_vec(), 1, vec![signs_objects(&a)]),
            row(),
            row(),
        ),
        None,
        store.clone(),
    );
    routes.serve("/v3/exits", 404, "not found");
    Doc::RelayList.serve_legacy(&routes);
    let prod = client(&routes, Some(other));

    assert!(matches!(relay(&prod).await, Ok(None)));
    assert_eq!(store.load_seen("warren/other/server"), V3Seen::new());
    assert_eq!(
        store.load_seen(SUBJECT).persisted(),
        vec!["/v3/exits".to_owned()]
    );
}

#[tokio::test]
async fn a_mark_another_client_set_over_the_same_store_is_honoured() {
    let a = key(1);
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    let routes = Routes::default();
    routes.serve("/v3/exits", 200, Doc::RelayList.signed(&a));
    Doc::RelayList.serve_legacy(&routes);
    // Two clients over one store, both started before either read: two
    // processes sharing a state directory.
    let first = client(&routes, Some(anchors_with(&a, store.clone())));
    let second = client(&routes, Some(anchors_with(&a, store)));
    assert!(relay(&first).await.expect("verified").is_some());

    routes.serve("/v3/exits", 404, "not found");
    let withdrawn = relay(&second).await;

    assert!(
        matches!(withdrawn, Err(ClientError::DocumentWithdrawn { .. })),
        "{withdrawn:?}"
    );
    assert_eq!(routes.times_asked("/v2/exits"), 0);
}

#[tokio::test]
async fn a_marked_route_with_no_anchor_to_verify_under_is_refused() {
    let a = key(1);
    let store: Arc<dyn AnchorStore> = Arc::new(InMemoryAnchorStore::default());
    let mut directory = V3Seen::new();
    directory.restore(&["/v3/multihop/directory"]);
    store.store_seen(SUBJECT, &directory);
    let routes = Routes::default();
    // A client that held the root anchor once, and holds none now.
    let client = client(&routes, Some(anchors_with(&a, store)));

    let read = client
        .multihop_directory_v3(
            |_, _| Err::<(), _>(std::io::Error::other("never verified")),
            |_: &()| Ok::<(), Infallible>(()),
        )
        .await;

    assert!(
        matches!(
            &read,
            Err(ClientError::DocumentRefused { route, .. }) if route == "/v3/multihop/directory"
        ),
        "{read:?}"
    );
    assert_eq!(routes.times_asked("/v2/multihop/directory"), 0);
}

/// Counts what reaches the store.
#[derive(Default)]
struct Counting {
    inner: InMemoryAnchorStore,
    loaded_seen: Mutex<usize>,
    stored_seen: Mutex<usize>,
}

impl AnchorStore for Counting {
    fn load(&self, subject: &str) -> Option<AnchorSuccessionChain> {
        self.inner.load(subject)
    }

    fn store(&self, reached: &AnchorSuccessionChain) {
        self.inner.store(reached);
    }

    fn load_seen(&self, scope: &str) -> V3Seen {
        *self.loaded_seen.lock().unwrap() += 1;
        self.inner.load_seen(scope)
    }

    fn store_seen(&self, scope: &str, seen: &V3Seen) {
        *self.stored_seen.lock().unwrap() += 1;
        self.inner.store_seen(scope, seen);
    }
}

#[test]
fn a_mark_reaches_the_store_once() {
    let store = Arc::new(Counting::default());
    let anchors = anchors_with(&key(1), store.clone());

    // Two readers that both saw the route unmarked when they read it.
    anchors.mark_seen("/v3/exits");
    anchors.mark_seen("/v3/exits");

    assert_eq!(*store.stored_seen.lock().unwrap(), 1);
}

/// Asks the anchors for a generation from another thread while it stores,
/// as a reader of another task would.
#[derive(Default)]
struct Probing {
    inner: InMemoryAnchorStore,
    anchors: std::sync::OnceLock<FollowedAnchors>,
    read_while_storing: Mutex<Option<bool>>,
    read_while_loading_seen: Mutex<Option<bool>>,
}

impl AnchorStore for Probing {
    fn load(&self, subject: &str) -> Option<AnchorSuccessionChain> {
        self.inner.load(subject)
    }

    fn store(&self, reached: &AnchorSuccessionChain) {
        if let Some(anchors) = self.anchors.get().cloned() {
            let (read, done) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = read.send(anchors.generation(Anchor::ServerKey));
            });
            *self.read_while_storing.lock().unwrap() =
                Some(done.recv_timeout(std::time::Duration::from_secs(2)).is_ok());
        }
        self.inner.store(reached);
    }

    fn load_seen(&self, scope: &str) -> V3Seen {
        if let Some(anchors) = self.anchors.get().cloned() {
            let (read, done) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = read.send(anchors.holds_mark("/v3/exits"));
            });
            *self.read_while_loading_seen.lock().unwrap() =
                Some(done.recv_timeout(std::time::Duration::from_secs(2)).is_ok());
        }
        self.inner.load_seen(scope)
    }

    fn store_seen(&self, scope: &str, seen: &V3Seen) {
        self.inner.store_seen(scope, seen);
    }
}

#[test]
fn a_store_asked_for_its_marks_holds_up_no_reader_of_the_marks() {
    let store = Arc::new(Probing::default());
    let anchors = anchors_with(&key(1), store.clone());
    assert!(store.anchors.set(anchors.clone()).is_ok());

    assert!(!anchors.is_marked("/v3/exits"));

    assert_eq!(*store.read_while_loading_seen.lock().unwrap(), Some(true));
}

#[test]
fn a_store_that_waits_holds_up_no_reader_of_the_anchors() {
    let (a, b) = (key(1), key(2));
    let store = Arc::new(Probing::default());
    let anchors = anchors_with(&a, store.clone());
    assert!(store.anchors.set(anchors.clone()).is_ok());

    assert!(
        anchors
            .apply_chain(
                Anchor::ServerKey,
                &serde_json::from_str(&chain(&[&statement(&a, &b, 2)])).unwrap()
            )
            .advanced
    );

    assert_eq!(*store.read_while_storing.lock().unwrap(), Some(true));
    assert!(store.load(SUBJECT).is_some(), "the reached chain is kept");
}

#[tokio::test]
async fn a_client_without_a_root_anchor_reads_the_stored_marks_once() {
    let store = Arc::new(Counting::default());
    let routes = Routes::default();
    let client = client(&routes, Some(anchors_with(&key(1), store.clone())));
    assert_eq!(*store.loaded_seen.lock().unwrap(), 1, "at construction");

    for _ in 0..3 {
        let read = client
            .multihop_directory_v3(
                |_, _| Err::<(), _>(std::io::Error::other("never verified")),
                |_: &()| Ok::<(), Infallible>(()),
            )
            .await;
        assert!(matches!(read, Ok(V3Document::Legacy)), "{read:?}");
    }

    assert_eq!(
        *store.loaded_seen.lock().unwrap(),
        1,
        "no multi-hop read goes back to the store"
    );
}
