//! Bundled reqwest-backed [`HttpTransport`] (feature `reqwest-transport`).
//!
//! A batteries-included transport for native Rust apps. The connect and total
//! timeouts mirror warren-core (5s connect, 15s total).

use std::time::Duration;

use crate::transport::{
    HttpRequest, HttpResponse, HttpTransport, MAX_RESPONSE_LEN, Method, TransportError,
};

/// Reads the body of `response`, at most [`MAX_RESPONSE_LEN`] bytes of it. A
/// client of this reqwest is answered in gzip, so the announced length bounds
/// nothing: a caller with its own `reqwest::Client` reads through here too.
///
/// # Errors
///
/// [`TransportError::Io`] when the body is longer, or stops short.
pub async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, TransportError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| to_transport_error(&e))? {
        if chunk.len() > MAX_RESPONSE_LEN - body.len() {
            return Err(TransportError::Io("response too large".to_owned()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A reqwest-backed transport.
///
/// Holds two clients: one that sends the TLS SNI extension and one that omits it. The fallback sequence in [`WarrenApiClient`] uses the
/// SNI-less client for its final attempt to defeat SNI-based blocking. The
/// no-SNI client still verifies the server certificate against the requested
/// host name (standard verification), so it is no weaker than the default path.
///
/// [`WarrenApiClient`]: crate::WarrenApiClient
pub struct ReqwestTransport {
    client: reqwest::Client,
    client_no_sni: reqwest::Client,
    book: Option<std::sync::Arc<dyn AddressBook>>,
}

/// A resolver that also hears how its addresses fared: which one answered a
/// request for a host, and when none of them took a connection. For a caller
/// that keeps the addresses a TLS handshake proved, and dials an address it
/// has no proof for only once the proven ones fail.
pub trait AddressBook: reqwest::dns::Resolve {
    /// A response for `host` came from `addr`: a TLS handshake there verified
    /// a certificate for the URL's host, and the response headers followed.
    /// That holds for every response because a transport with a book is built
    /// HTTPS-only.
    fn reached(&self, host: &str, addr: std::net::SocketAddr);
    /// The request for `host` failed with a connect-class error: no address
    /// took the TCP connection, a TLS handshake failed (its certificate
    /// verification included), the connect timeout ran out, or the book
    /// itself answered the lookup with an error.
    fn unreachable(&self, host: &str);
}

impl ReqwestTransport {
    /// Builds a transport with the default Warren timeouts, returning an error
    /// instead of panicking if the underlying TLS/HTTP stack fails to initialize.
    ///
    /// Prefer this over [`new`](Self::new) on the FFI path: a panic would unwind
    /// across the boundary, while this surfaces a recoverable error.
    ///
    /// # Errors
    ///
    /// [`TransportError::Io`] if the HTTP client cannot be built (a broken TLS
    /// backend; never happens with a working ring/rustls build). The reqwest
    /// cause is not propagated (no-log discipline).
    pub fn try_new() -> Result<Self, TransportError> {
        Self::with_roots(&rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    }

    /// Builds a transport whose clients ask `resolver` for every host's
    /// addresses instead of the system resolver. TLS is unchanged: SNI and
    /// certificate verification still bind to the URL's host. For a caller
    /// that must choose where its sockets connect, such as a VPN whose own
    /// requests leave outside its tunnel and must not use an address the
    /// tunnel's resolver could have answered.
    ///
    /// # Errors
    ///
    /// As [`try_new`](Self::try_new).
    ///
    /// Such a transport also follows no redirect, sends nothing but HTTPS, and
    /// ignores any proxy the environment names: each would send the request
    /// to an address the resolver did not choose.
    pub fn try_with_resolver<R: reqwest::dns::Resolve + 'static>(
        resolver: std::sync::Arc<R>,
    ) -> Result<Self, TransportError> {
        let shared: std::sync::Arc<dyn reqwest::dns::Resolve> = resolver;
        Self::with_roots_and_resolver(
            &rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            Some(&shared),
        )
    }

    /// As [`try_with_resolver`](Self::try_with_resolver), with `book` as the
    /// resolver, told after each request which address answered or that none
    /// took the connection.
    ///
    /// # Errors
    ///
    /// As [`try_new`](Self::try_new).
    pub fn try_with_address_book<B: AddressBook + 'static>(
        book: std::sync::Arc<B>,
    ) -> Result<Self, TransportError> {
        let shared: std::sync::Arc<dyn reqwest::dns::Resolve> = book.clone();
        let mut transport = Self::with_roots_and_resolver(
            &rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            Some(&shared),
        )?;
        transport.book = Some(book);
        Ok(transport)
    }

    fn with_roots(roots: &rustls::RootCertStore) -> Result<Self, TransportError> {
        Self::with_roots_and_resolver(roots, None)
    }

    fn with_roots_and_resolver(
        roots: &rustls::RootCertStore,
        resolver: Option<&std::sync::Arc<dyn reqwest::dns::Resolve>>,
    ) -> Result<Self, TransportError> {
        let build = |sni: bool| -> Result<reqwest::Client, TransportError> {
            let mut builder = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(15))
                .use_preconfigured_tls(client_config(roots.clone(), sni)?);
            if let Some(resolver) = resolver {
                builder = builder
                    .dns_resolver(std::sync::Arc::new(SharedResolver(resolver.clone())))
                    .redirect(reqwest::redirect::Policy::none())
                    .https_only(true)
                    .no_proxy();
            }
            builder
                .build()
                .map_err(|_| TransportError::Io("tls/http client initialization failed".to_owned()))
        };
        Ok(Self {
            client: build(true)?,
            client_no_sni: build(false)?,
            book: None,
        })
    }

    /// Builds a transport with the default Warren timeouts.
    ///
    /// # Panics
    ///
    /// Panics if the underlying TLS stack fails to initialize, which indicates
    /// a broken build environment rather than a runtime condition. Use
    /// [`try_new`](Self::try_new) to handle that case without unwinding.
    #[must_use]
    pub fn new() -> Self {
        Self::try_new().expect("reqwest client builds with a working TLS backend")
    }
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        Self::new()
    }
}

/// One resolver shared by both clients.
struct SharedResolver(std::sync::Arc<dyn reqwest::dns::Resolve>);

impl reqwest::dns::Resolve for SharedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        self.0.resolve(name)
    }
}

/// The rustls config of both clients. reqwest's own keeps session tickets and
/// resumes with them, which lets a server link a client's connections across
/// time and across the addresses it came from; the marked transport and the
/// engine already refuse resumption. A preconfigured config replaces every TLS
/// option of the builder, so SNI is set here, and the ALPN list is the one
/// reqwest offers with its HTTP/2 feature on. The rest is the engine's builder
/// for a client of a server Warren runs: TLS 1.3, the post-quantum hybrid then
/// X25519, no resumption.
fn client_config(
    roots: rustls::RootCertStore,
    sni: bool,
) -> Result<rustls::ClientConfig, TransportError> {
    let mut config = warrenguard_tls::https_client_config(roots, &[b"h2", b"http/1.1"])
        .map_err(|_| TransportError::Io("tls client config initialization failed".to_owned()))?;
    config.enable_sni = sni;
    Ok(config)
}

fn to_reqwest_method(method: Method) -> reqwest::Method {
    match method {
        Method::Get => reqwest::Method::GET,
        Method::Post => reqwest::Method::POST,
        Method::Delete => reqwest::Method::DELETE,
        Method::Patch => reqwest::Method::PATCH,
    }
}

/// Classifies a reqwest error: connect-establishment failures drive the host
/// fallback; everything else is a non-retryable transport error.
///
/// The reqwest `Display` carries the URL/host/IP, so it is deliberately NOT
/// propagated: the error is mapped to a generic, address-free reason (no-log
/// discipline).
fn to_transport_error(e: &reqwest::Error) -> TransportError {
    if e.is_connect() {
        TransportError::Connect("connection failed".to_owned())
    } else if e.is_timeout() {
        TransportError::Io("request timed out".to_owned())
    } else {
        TransportError::Io("request failed".to_owned())
    }
}

impl HttpTransport for ReqwestTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let client = if request.use_sni {
            &self.client
        } else {
            &self.client_no_sni
        };
        let mut builder = client.request(to_reqwest_method(request.method), &request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        if !request.body.is_empty() {
            builder = builder.body(request.body);
        }
        let book = self.book.as_ref().and_then(|book| {
            let url = reqwest::Url::parse(&request.url).ok()?;
            Some((book, url.host_str()?.to_owned()))
        });
        let resp = match builder.send().await {
            Ok(resp) => resp,
            Err(e) => {
                if e.is_connect()
                    && let Some((book, host)) = &book
                {
                    book.unreachable(host);
                }
                return Err(to_transport_error(&e));
            }
        };
        if let (Some((book, host)), Some(addr)) = (&book, resp.remote_addr()) {
            book.reached(host, addr);
        }
        let status = resp.status().as_u16();
        let date = resp
            .headers()
            .get(reqwest::header::DATE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let response = HttpResponse::new(status, read_body(resp).await?);
        Ok(match date {
            Some(date) => response.with_date(date),
            None => response,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use rustls::{HandshakeKind, ServerConfig};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CA: &[u8] = include_bytes!("testdata/tls-test-ca.cert.pem");
    const CERT: &[u8] = include_bytes!("testdata/tls-localhost.cert.pem");
    const KEY: &[u8] = include_bytes!("testdata/tls-localhost.key.pem");

    /// What the server saw of one TLS handshake.
    struct Seen {
        sni: Option<String>,
        kind: Option<HandshakeKind>,
        kx: Option<rustls::NamedGroup>,
    }

    /// A TLS server that issues session tickets and would resume on them, so a
    /// client that resumes shows up as a resumed handshake.
    async fn server() -> (u16, tokio::sync::mpsc::UnboundedReceiver<Seen>) {
        server_answering(
            b"HTTP/1.1 200 OK\r\nDate: Tue, 14 Nov 2023 22:13:20 GMT\r\n\
              Content-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
    }

    /// The TLS server, answering every request with `answer`.
    async fn server_answering(
        answer: &'static [u8],
    ) -> (u16, tokio::sync::mpsc::UnboundedReceiver<Seen>) {
        server_with(move |_| answer.to_vec()).await
    }

    /// The TLS server, answering a request (its first kilobyte) with what
    /// `answer` makes of it.
    async fn server_with(
        answer: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> (u16, tokio::sync::mpsc::UnboundedReceiver<Seen>) {
        // A server that accepts the hybrid beside the classical groups, as the
        // API's front does.
        let provider = warrenguard_tls::exit_server_crypto_provider();
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(CERT).unwrap()],
                PrivateKeyDer::from_pem_slice(KEY).unwrap(),
            )
            .unwrap();
        config.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let (_, connection) = tls.get_ref();
                let _ = tx.send(Seen {
                    sni: connection.server_name().map(str::to_owned),
                    kind: connection.handshake_kind(),
                    kx: connection.negotiated_key_exchange_group().map(|g| g.name()),
                });
                let mut request = [0u8; 1024];
                let read = tls.read(&mut request).await.unwrap_or(0);
                let _ = tls.write_all(&answer(&request[..read])).await;
                let _ = tls.shutdown().await;
            }
        });
        (port, rx)
    }

    async fn two_requests(use_sni: bool) -> Vec<Seen> {
        let (port, mut seen) = server().await;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(CA).unwrap())
            .unwrap();
        let transport = ReqwestTransport::with_roots(&roots).unwrap();

        let mut handshakes = Vec::new();
        for _ in 0..2 {
            let request = HttpRequest {
                method: Method::Get,
                url: format!("https://localhost:{port}/"),
                headers: Vec::new(),
                body: Vec::new(),
                use_sni,
            };
            let response = transport.execute(request).await.unwrap();
            assert_eq!(response.status, 200);
            handshakes.push(seen.recv().await.unwrap());
        }
        handshakes
    }

    /// The client reads the server's clock off this header; a transport that
    /// dropped it would leave a drifted device refused on every signed call.
    #[tokio::test]
    async fn the_answers_date_header_reaches_the_client() {
        let (port, _seen) = server().await;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(CA).unwrap())
            .unwrap();
        let transport = ReqwestTransport::with_roots(&roots).unwrap();

        let response = transport
            .execute(HttpRequest {
                method: Method::Get,
                url: format!("https://localhost:{port}/"),
                headers: Vec::new(),
                body: Vec::new(),
                use_sni: true,
            })
            .await
            .unwrap();

        assert_eq!(
            response.date.as_deref(),
            Some("Tue, 14 Nov 2023 22:13:20 GMT")
        );
    }

    #[tokio::test]
    async fn a_second_connection_does_not_resume_the_first_session() {
        let handshakes = two_requests(true).await;

        assert_eq!(handshakes[1].kind, Some(HandshakeKind::Full));
    }

    #[tokio::test]
    async fn the_no_sni_client_sends_no_sni() {
        let handshakes = two_requests(false).await;

        assert!(handshakes.iter().all(|seen| seen.sni.is_none()));
    }

    /// The API is a server Warren runs: both clients list the post-quantum
    /// hybrid first, so a server that accepts it settles on it.
    #[tokio::test]
    async fn both_clients_settle_on_the_post_quantum_hybrid() {
        for use_sni in [true, false] {
            let handshakes = two_requests(use_sni).await;

            assert!(
                handshakes
                    .iter()
                    .all(|seen| seen.kx == Some(rustls::NamedGroup::X25519MLKEM768)),
                "sni {use_sni}: {:?}",
                handshakes.iter().map(|seen| seen.kx).collect::<Vec<_>>()
            );
        }
    }

    /// Answers every name with loopback on the test server's port, and counts.
    struct LoopbackResolver {
        lookups: std::sync::atomic::AtomicUsize,
    }

    impl reqwest::dns::Resolve for LoopbackResolver {
        fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            self.lookups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(std::net::SocketAddr::from(
                ([127, 0, 0, 1], 0),
            )));
            Box::pin(std::future::ready(Ok(addrs)))
        }
    }

    /// A caller that must not use the system resolver (a VPN's own requests,
    /// which leave outside its tunnel) hands the transport its own: every
    /// address dialled comes from it, and TLS still binds to the URL's host.
    #[tokio::test]
    async fn a_resolver_handed_in_answers_every_lookup_and_tls_still_names_the_host() {
        let (port, mut seen) = server().await;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(CA).unwrap())
            .unwrap();
        let resolver = Arc::new(LoopbackResolver {
            lookups: std::sync::atomic::AtomicUsize::new(0),
        });
        let shared: Arc<dyn reqwest::dns::Resolve> = resolver.clone();
        let transport = ReqwestTransport::with_roots_and_resolver(&roots, Some(&shared)).unwrap();

        let response = transport
            .execute(HttpRequest {
                method: Method::Get,
                url: format!("https://localhost:{port}/"),
                headers: Vec::new(),
                body: Vec::new(),
                use_sni: true,
            })
            .await
            .unwrap();

        assert_eq!(response.status, 200);
        assert_eq!(
            resolver.lookups.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(seen.recv().await.unwrap().sni.as_deref(), Some("localhost"));
    }

    /// Answers every name with `addr` (port 0: the URL's port), and records
    /// what it hears of each request.
    struct Book {
        addr: std::net::SocketAddr,
        reached: std::sync::Mutex<Vec<(String, std::net::SocketAddr)>>,
        unreachable: std::sync::Mutex<Vec<String>>,
    }

    impl Book {
        fn at(addr: std::net::SocketAddr) -> Arc<Self> {
            Arc::new(Self {
                addr,
                reached: std::sync::Mutex::new(Vec::new()),
                unreachable: std::sync::Mutex::new(Vec::new()),
            })
        }
    }

    impl reqwest::dns::Resolve for Book {
        fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(self.addr));
            Box::pin(std::future::ready(Ok(addrs)))
        }
    }

    impl AddressBook for Book {
        fn reached(&self, host: &str, addr: std::net::SocketAddr) {
            self.reached.lock().unwrap().push((host.to_owned(), addr));
        }

        fn unreachable(&self, host: &str) {
            self.unreachable.lock().unwrap().push(host.to_owned());
        }
    }

    fn test_roots() -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(CA).unwrap())
            .unwrap();
        roots
    }

    fn booked(book: &Arc<Book>) -> ReqwestTransport {
        let shared: Arc<dyn reqwest::dns::Resolve> = book.clone();
        let mut transport =
            ReqwestTransport::with_roots_and_resolver(&test_roots(), Some(&shared)).unwrap();
        transport.book = Some(book.clone());
        transport
    }

    fn get(url: String) -> HttpRequest {
        HttpRequest {
            method: Method::Get,
            url,
            headers: Vec::new(),
            body: Vec::new(),
            use_sni: true,
        }
    }

    /// `body` gzipped behind its headers, for a request that accepts gzip;
    /// as it is otherwise.
    fn served(request: &[u8], body: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let request = String::from_utf8_lossy(request).to_ascii_lowercase();
        let gzip = request
            .lines()
            .any(|line| line.starts_with("accept-encoding:") && line.contains("gzip"));
        let (encoding, body) = if gzip {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(body).unwrap();
            ("Content-Encoding: gzip\r\n", encoder.finish().unwrap())
        } else {
            ("", body.to_vec())
        };
        let mut answer = format!(
            "HTTP/1.1 200 OK\r\n{encoding}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        answer.extend_from_slice(&body);
        answer
    }

    /// The signed documents are mostly hex and base64 text, and a cold connect
    /// reads them in the first round trips of a new connection.
    #[tokio::test]
    async fn an_answer_is_asked_for_compressed_and_handed_back_as_it_was() {
        let document = "0123456789abcdef".repeat(4096);
        let (body, sent) = (document.clone(), Arc::new(AtomicUsize::new(0)));
        let wire = sent.clone();
        let (port, _seen) = server_with(move |request| {
            let answer = served(request, body.as_bytes());
            wire.store(answer.len(), Ordering::SeqCst);
            answer
        })
        .await;
        let transport = ReqwestTransport::with_roots(&test_roots()).unwrap();

        let response = transport
            .execute(get(format!("https://localhost:{port}/")))
            .await
            .unwrap();

        assert_eq!(response.body, document.as_bytes());
        assert!(
            sent.load(Ordering::SeqCst) < document.len() / 2,
            "the answer crossed the wire uncompressed"
        );
    }

    /// A few kilobytes of gzip open into gigabytes: the reading stops at the
    /// bound, whatever the server announced.
    #[tokio::test]
    async fn an_answer_past_the_bound_is_refused_compressed_or_not() {
        for gzip in [true, false] {
            let (port, _seen) = server_with(move |request| {
                let request = if gzip { request } else { b"" };
                served(request, &vec![b' '; MAX_RESPONSE_LEN + 1])
            })
            .await;
            let transport = ReqwestTransport::with_roots(&test_roots()).unwrap();

            let refused = transport
                .execute(get(format!("https://localhost:{port}/")))
                .await;

            assert!(
                matches!(&refused, Err(TransportError::Io(why)) if why == "response too large"),
                "gzip {gzip}: {:?}",
                refused.map(|response| response.body.len())
            );
        }
    }

    #[tokio::test]
    async fn an_answer_of_the_largest_size_is_read_whole() {
        let (port, _seen) =
            server_with(|request| served(request, &vec![b' '; MAX_RESPONSE_LEN])).await;
        let transport = ReqwestTransport::with_roots(&test_roots()).unwrap();

        let response = transport
            .execute(get(format!("https://localhost:{port}/")))
            .await
            .unwrap();

        assert_eq!(response.body.len(), MAX_RESPONSE_LEN);
    }

    /// The book learns which address answered for which host, so a caller can
    /// keep the addresses a handshake proved.
    #[tokio::test]
    async fn the_book_hears_the_address_that_answered_and_for_which_host() {
        let (port, _seen) = server().await;
        let book = Book::at(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));

        let response = booked(&book)
            .execute(get(format!("https://localhost:{port}/")))
            .await
            .unwrap();

        assert_eq!(response.status, 200);
        assert_eq!(
            *book.reached.lock().unwrap(),
            vec![(
                "localhost".to_owned(),
                std::net::SocketAddr::from(([127, 0, 0, 1], port))
            )]
        );
        assert!(book.unreachable.lock().unwrap().is_empty());
    }

    /// When no address takes the connection the book is told, so a caller can
    /// widen the addresses it hands out.
    #[tokio::test]
    async fn the_book_hears_that_no_address_took_the_connection() {
        let book = Book::at(std::net::SocketAddr::from(([127, 0, 0, 1], 1)));

        let err = booked(&book)
            .execute(get("https://localhost:1/".to_owned()))
            .await
            .unwrap_err();

        assert!(matches!(err, TransportError::Connect(_)), "got {err:?}");
        assert_eq!(
            *book.unreachable.lock().unwrap(),
            vec!["localhost".to_owned()]
        );
        assert!(book.reached.lock().unwrap().is_empty());
    }

    /// A redirect would send the request to an address the resolver did not
    /// choose: it is handed back as it came.
    #[tokio::test]
    async fn a_redirect_is_handed_back_not_followed() {
        let (port, _seen) = server_answering(
            b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.test:1/next\r\n\
              Content-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let book = Book::at(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));

        let response = booked(&book)
            .execute(get(format!("https://localhost:{port}/")))
            .await
            .unwrap();

        assert_eq!(response.status, 302);
    }

    /// A plain HTTP URL is refused before any connection.
    #[tokio::test]
    async fn a_url_that_is_not_https_is_refused_unsent() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = accepted.clone();
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let book = Book::at(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));

        let result = booked(&book)
            .execute(get(format!("http://localhost:{port}/")))
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert!(result.is_err());
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Run by [`a_proxy_the_environment_names_is_not_used`] in a child process
    /// whose environment names a proxy; does nothing elsewhere.
    #[tokio::test]
    #[ignore = "run by a_proxy_the_environment_names_is_not_used"]
    async fn request_under_an_environment_proxy() {
        if std::env::var_os("WARREN_TEST_PROXY_CHILD").is_none() {
            return;
        }
        let book = Book::at(std::net::SocketAddr::from(([127, 0, 0, 1], 1)));
        let _ = ReqwestTransport::try_with_address_book(book)
            .unwrap()
            .execute(get("https://api.example.test/".to_owned()))
            .await;
    }

    /// A proxy named by the environment would carry the request to an address
    /// the resolver did not choose: the transport never connects to it.
    #[test]
    fn a_proxy_the_environment_names_is_not_used() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        proxy.set_nonblocking(true).unwrap();

        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "reqwest_transport::tests::request_under_an_environment_proxy",
            ])
            .env("WARREN_TEST_PROXY_CHILD", "1")
            .env("HTTPS_PROXY", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .output()
            .unwrap();

        assert!(child.status.success(), "the child test failed");
        let ran = String::from_utf8_lossy(&child.stdout);
        assert!(ran.contains("1 passed"), "the child test did not run");
        assert!(proxy.accept().is_err(), "the proxy took a connection");
    }

    #[test]
    fn try_new_builds_a_transport_in_a_working_environment() {
        // The fallible constructor must succeed with a normal ring/rustls build;
        // `new()` is just this with an expect, so this also covers the happy path
        // of the panic-free FFI construction route.
        assert!(ReqwestTransport::try_new().is_ok());
    }

    #[test]
    fn methods_map_to_their_reqwest_equivalents() {
        assert_eq!(to_reqwest_method(Method::Get), reqwest::Method::GET);
        assert_eq!(to_reqwest_method(Method::Post), reqwest::Method::POST);
        assert_eq!(to_reqwest_method(Method::Delete), reqwest::Method::DELETE);
        assert_eq!(to_reqwest_method(Method::Patch), reqwest::Method::PATCH);
    }

    #[tokio::test]
    async fn execute_classifies_a_refused_connection_as_a_connect_error() {
        // Port 1 on loopback refuses immediately, so this drives the real send
        // path and the `is_connect` classification that triggers host fallback.
        // The error must NOT leak the address (no-log discipline).
        let transport = ReqwestTransport::new();
        let request = HttpRequest {
            method: Method::Get,
            url: "http://127.0.0.1:1/".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            use_sni: true,
        };
        let err = transport.execute(request).await.unwrap_err();
        match err {
            TransportError::Connect(msg) => {
                assert!(!msg.contains("127.0.0.1"), "must not leak the address");
            }
            other => panic!("expected a Connect error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn execute_uses_the_no_sni_client_when_sni_is_disabled() {
        // The SNI-less fallback client must also be wired into execute; a refused
        // connection through it still classifies as a connect error.
        let transport = ReqwestTransport::new();
        let request = HttpRequest {
            method: Method::Post,
            url: "http://127.0.0.1:1/".to_owned(),
            headers: vec![("x-test".to_owned(), "1".to_owned())],
            body: b"body".to_vec(),
            use_sni: false,
        };
        let err = transport.execute(request).await.unwrap_err();
        assert!(matches!(err, TransportError::Connect(_)), "got {err:?}");
    }
}
