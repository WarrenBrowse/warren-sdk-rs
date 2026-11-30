//! In-process Warren exits at the IP-packet level, for the tests that run the
//! whole stack: `WarrenEndpoint` over `SupervisedUdpSocket` over the SDK's
//! netstack over an exit's NAT.
//!
//! Each exit behaves as a fleet exit does:
//! - its NAT-PMP gateway (10.66.0.1:5351) answers `ExternalAddress` with the
//!   exit's public IP and grants UDP mappings in the forwarded range;
//! - a mapped port is reachable from anywhere (DNAT), and the replies to what
//!   came in on it leave from it (conntrack);
//! - anything else a client sends leaves from a fresh public port per
//!   destination, which only that destination can answer on;
//! - with `stable`, the engine's own NAT-PMP backend (bidirectional mappings,
//!   its nft scripts recorded instead of run) decides which mappings are
//!   source-stable: a mapping requested from the mapped socket itself (the
//!   request's UDP source port equals its internal port) is, and its socket
//!   leaves from its public port for every destination;
//! - with `hairpin`, a client may reach another client's public port on the
//!   same exit; it is seen as its own public mapping when consenting, as the
//!   exit's IP with a random port otherwise, never as a tunnel address.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::sync::mpsc;
use warren_sdk::net::{NetError, NetstackConfig, PacketSink, build_udp_packet, spawn_over_sink};
use warrenguard_natpmp_protocol::{
    MapProto, Request, Response, ResultCode, parse_request, serialize_response,
};
use warrenguard_natpmp_server::nftables::{
    BidirectionalMapping, NftExecutor, NftablesBackend, render_add_inbound_mapping,
    render_add_mapping,
};
use warrenguard_natpmp_server::{PortForwardingBackend, Proto};

/// Records the nft scripts the engine's backend would run.
#[derive(Default)]
struct Recorder(Mutex<Vec<String>>);

impl NftExecutor for Recorder {
    fn run_script(
        &self,
        script: &str,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        self.0.lock().unwrap().push(script.to_owned());
        std::future::ready(Ok(()))
    }
}

/// The engine's NAT-PMP backend for one exit, and what it rendered.
struct Engine {
    backend: NftablesBackend<Recorder>,
    recorder: Arc<Recorder>,
    public_ip: Ipv4Addr,
    /// The engine's last decision per `(client, internal port)`.
    consent: HashMap<(Ipv4Addr, u16), bool>,
}

impl Engine {
    fn new(public_ip: Ipv4Addr) -> Self {
        let recorder = Arc::new(Recorder::default());
        let backend = futures::executor::block_on(NftablesBackend::with_bidirectional(
            Arc::clone(&recorder),
            None,
            BidirectionalMapping::new(public_ip, "tun0"),
        ))
        .expect("engine backend");
        Self {
            backend,
            recorder,
            public_ip,
            consent: HashMap::new(),
        }
    }

    /// Hands the Map request to the engine and reads back whether the
    /// mapping it installed rewrites the socket's source.
    fn consents(&mut self, requester: SocketAddrV4, proto: MapProto, internal_port: u16) -> bool {
        let proto = match proto {
            MapProto::Udp => Proto::Udp,
            MapProto::Tcp => Proto::Tcp,
        };
        let before = self.recorder.0.lock().unwrap().len();
        let granted = futures::executor::block_on(self.backend.allocate_from(
            requester,
            proto,
            internal_port,
            0,
            std::time::Duration::from_secs(3600),
        ));
        let key = (*requester.ip(), internal_port);
        let Ok(alloc) = granted else {
            return self.consent.get(&key).copied().unwrap_or(false);
        };
        let dnat_port = if internal_port == 0 {
            alloc.external_port
        } else {
            internal_port
        };
        let args = (
            self.backend.table().to_owned(),
            alloc.external_port,
            alloc.internal_ip,
        );
        let stable = render_add_mapping(&args.0, proto, args.1, args.2, dnat_port, self.public_ip);
        let inbound =
            render_add_inbound_mapping(&args.0, proto, args.1, args.2, dnat_port, self.public_ip);
        let scripts = self.recorder.0.lock().unwrap()[before..].join("\n");
        let decided = if scripts.contains(&stable) {
            Some(true)
        } else if scripts.contains(&inbound) {
            Some(false)
        } else {
            None
        };
        let consent = decided.unwrap_or_else(|| self.consent.get(&key).copied().unwrap_or(false));
        self.consent.insert(key, consent);
        consent
    }

    fn release(&mut self, client: Ipv4Addr, proto: MapProto, internal_port: u16) {
        let proto = match proto {
            MapProto::Udp => Proto::Udp,
            MapProto::Tcp => Proto::Tcp,
        };
        let _ = futures::executor::block_on(self.backend.release_by_client(
            client,
            internal_port,
            proto,
        ));
        self.consent.remove(&(client, internal_port));
    }
}

pub(crate) const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
const NATPMP_PORT: u16 = 5351;

/// How an exit answers the next Map request that asks for a mapping.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Answer {
    /// Grant, keeping the port already granted to this socket if any.
    Grant,
    /// Grant a fresh port even if one was granted before.
    Rotate,
    /// Refuse with this result code.
    Refuse(ResultCode),
}

#[derive(Debug, Clone, Copy)]
struct Forward {
    tunnel: Ipv4Addr,
    internal: u16,
    stable: bool,
}

#[derive(Default)]
struct State {
    clients: HashMap<Ipv4Addr, mpsc::Sender<Bytes>>,
    next_client: u8,
    next_port: u16,
    forwards: HashMap<u16, Forward>,
    by_socket: HashMap<(Ipv4Addr, u16), u16>,
    /// Remotes that reached a forward: answered from the forwarded port.
    inbound: HashSet<(u16, SocketAddrV4)>,
    snat: HashMap<(Ipv4Addr, u16, SocketAddrV4), u16>,
    snat_back: HashMap<u16, (Ipv4Addr, u16, SocketAddrV4)>,
    answers: VecDeque<Answer>,
    /// Every Map request with a non-zero lifetime, and each delete.
    maps: Vec<(SocketAddrV4, Request)>,
    /// The engine's backend, on an exit with source-stable mappings.
    engine: Option<Engine>,
}

/// One exit.
pub(crate) struct Exit {
    pub(crate) ip: Ipv4Addr,
    hairpin: bool,
    lifetime: u32,
    state: Mutex<State>,
    internet: Internet,
}

/// The internet the exits share.
#[derive(Clone, Default)]
pub(crate) struct Internet(Arc<Mutex<HashMap<Ipv4Addr, Arc<Exit>>>>);

impl Internet {
    pub(crate) fn exit(&self, ip: Ipv4Addr, stable: bool, hairpin: bool) -> Arc<Exit> {
        self.exit_with_lifetime(ip, stable, hairpin, 7200)
    }

    pub(crate) fn exit_with_lifetime(
        &self,
        ip: Ipv4Addr,
        stable: bool,
        hairpin: bool,
        lifetime: u32,
    ) -> Arc<Exit> {
        let exit = Arc::new(Exit {
            ip,
            hairpin,
            lifetime,
            state: Mutex::new(State {
                next_client: 2,
                next_port: 49_152,
                engine: stable.then(|| Engine::new(ip)),
                ..State::default()
            }),
            internet: self.clone(),
        });
        self.0.lock().unwrap().insert(ip, Arc::clone(&exit));
        exit
    }

    fn deliver(&self, src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) {
        let exit = self.0.lock().unwrap().get(dst.ip()).cloned();
        if let Some(exit) = exit {
            exit.inbound(src, dst, payload);
        }
    }
}

/// A client's tunnel to an exit.
pub(crate) struct Tunnel {
    pub(crate) epoch: warren_sdk::UdpEpoch,
    pub(crate) budget: Arc<AtomicUsize>,
    exit: Arc<Exit>,
    tunnel_ip: Ipv4Addr,
}

impl Tunnel {
    /// The tunnel goes away: the exit forgets the client and its mappings.
    pub(crate) fn tear_down(&self) {
        let mut state = self.exit.state.lock().unwrap();
        state.clients.remove(&self.tunnel_ip);
        let ports: Vec<u16> = state
            .forwards
            .iter()
            .filter(|(_, f)| f.tunnel == self.tunnel_ip)
            .map(|(p, _)| *p)
            .collect();
        for port in ports {
            state.forwards.remove(&port);
        }
        state.by_socket.retain(|(t, _), _| *t != self.tunnel_ip);
        state.snat.retain(|(t, _, _), _| *t != self.tunnel_ip);
        state.snat_back.retain(|_, (t, _, _)| *t != self.tunnel_ip);
    }
}

struct ExitSink {
    to_exit: mpsc::Sender<Bytes>,
    from_exit: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    budget: Arc<AtomicUsize>,
}

impl PacketSink for ExitSink {
    async fn send_packet(&self, packet: &[u8]) -> Result<(), NetError> {
        self.to_exit
            .send(Bytes::copy_from_slice(packet))
            .await
            .map_err(|_| NetError::EngineStopped)
    }

    async fn recv_packet(&self) -> Result<Bytes, NetError> {
        self.from_exit
            .lock()
            .await
            .recv()
            .await
            .ok_or(NetError::EngineStopped)
    }

    fn max_payload(&self) -> usize {
        self.budget.load(Ordering::Relaxed)
    }
}

fn parse_udp(packet: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, &[u8])> {
    let ihl = usize::from(packet.first()? & 0x0F) * 4;
    if packet.get(9) != Some(&17) || packet.len() < ihl + 8 {
        return None;
    }
    let ip = |at: usize| Ipv4Addr::new(packet[at], packet[at + 1], packet[at + 2], packet[at + 3]);
    let port = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
    Some((
        SocketAddrV4::new(ip(12), port(ihl)),
        SocketAddrV4::new(ip(16), port(ihl + 2)),
        &packet[ihl + 8..],
    ))
}

impl Exit {
    /// Scripts how the next Map requests are answered (the last repeats).
    pub(crate) fn answer(&self, answers: &[Answer]) {
        self.state.lock().unwrap().answers = answers.iter().copied().collect();
    }

    /// Map requests seen (source, request), deletes included.
    pub(crate) fn maps(&self) -> Vec<(SocketAddrV4, Request)> {
        self.state.lock().unwrap().maps.clone()
    }

    /// Public ports currently mapped.
    pub(crate) fn mapped_ports(&self) -> usize {
        self.state.lock().unwrap().forwards.len()
    }

    /// A client tunnel carrying `budget` bytes per inner packet.
    pub(crate) fn attach(self: &Arc<Self>, budget: usize) -> Tunnel {
        let (to_exit, mut at_exit) = mpsc::channel::<Bytes>(1024);
        let (to_client, from_exit) = mpsc::channel::<Bytes>(1024);
        let tunnel_ip = {
            let mut state = self.state.lock().unwrap();
            state.next_client += 1;
            let ip = Ipv4Addr::new(10, 66, 0, state.next_client);
            state.clients.insert(ip, to_client);
            ip
        };
        let exit = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(packet) = at_exit.recv().await {
                if let Some((src, dst, payload)) = parse_udp(&packet) {
                    if *src.ip() != tunnel_ip {
                        continue;
                    }
                    exit.outbound(src, dst, payload);
                }
            }
        });
        let budget = Arc::new(AtomicUsize::new(budget));
        let sink = ExitSink {
            to_exit,
            from_exit: tokio::sync::Mutex::new(from_exit),
            budget: Arc::clone(&budget),
        };
        let config = NetstackConfig::new(tunnel_ip, 16, GATEWAY, budget.load(Ordering::Relaxed));
        let (connector, _alive) = spawn_over_sink(Arc::new(sink), config);
        Tunnel {
            epoch: warren_sdk::UdpEpoch {
                connector,
                gateway: GATEWAY,
            },
            budget,
            exit: Arc::clone(self),
            tunnel_ip,
        }
    }

    fn send_to_client(
        &self,
        tunnel: Ipv4Addr,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: &[u8],
    ) {
        let client = self.state.lock().unwrap().clients.get(&tunnel).cloned();
        if let (Some(client), Some(packet)) = (
            client,
            build_udp_packet(SocketAddr::V4(src), SocketAddr::V4(dst), payload),
        ) {
            let _ = client.try_send(Bytes::from(packet));
        }
    }

    fn fresh_port(state: &mut State) -> u16 {
        loop {
            state.next_port = if state.next_port == u16::MAX {
                49_152
            } else {
                state.next_port + 1
            };
            let p = state.next_port;
            if !state.forwards.contains_key(&p) && !state.snat_back.contains_key(&p) {
                return p;
            }
        }
    }

    fn natpmp(&self, src: SocketAddrV4, payload: &[u8]) {
        let Ok(request) = parse_request(payload) else {
            return;
        };
        let response = match request {
            Request::ExternalAddress => Response::ExternalAddress {
                result_code: ResultCode::Success,
                epoch_secs: 1,
                external_ip: self.ip,
            },
            Request::Map {
                proto,
                internal_port,
                lifetime_secs,
                ..
            } => {
                let mut state = self.state.lock().unwrap();
                state.maps.push((src, request));
                let key = (*src.ip(), internal_port);
                if lifetime_secs == 0 {
                    if let Some(port) = state.by_socket.remove(&key) {
                        state.forwards.remove(&port);
                    }
                    if let Some(engine) = state.engine.as_mut() {
                        engine.release(*src.ip(), proto, internal_port);
                    }
                    Response::Map {
                        proto,
                        result_code: ResultCode::Success,
                        epoch_secs: 1,
                        internal_port,
                        external_port: 0,
                        lifetime_secs: 0,
                        rate_limit: None,
                    }
                } else {
                    let answer = if state.answers.len() > 1 {
                        state.answers.pop_front().unwrap_or(Answer::Grant)
                    } else {
                        state.answers.front().copied().unwrap_or(Answer::Grant)
                    };
                    let consent = match (&answer, state.engine.as_mut()) {
                        (Answer::Refuse(_), _) | (_, None) => false,
                        (_, Some(engine)) => engine.consents(src, proto, internal_port),
                    };
                    match answer {
                        Answer::Refuse(code) => {
                            if let Some(port) = state.by_socket.remove(&key) {
                                state.forwards.remove(&port);
                            }
                            Response::Map {
                                proto,
                                result_code: code,
                                epoch_secs: 1,
                                internal_port,
                                external_port: 0,
                                lifetime_secs: 0,
                                rate_limit: None,
                            }
                        }
                        Answer::Grant | Answer::Rotate => {
                            let existing = state.by_socket.get(&key).copied();
                            let port = match (answer, existing) {
                                (Answer::Grant, Some(port)) => port,
                                _ => {
                                    if let Some(old) = existing {
                                        state.forwards.remove(&old);
                                    }
                                    Self::fresh_port(&mut state)
                                }
                            };
                            state.by_socket.insert(key, port);
                            state.forwards.insert(
                                port,
                                Forward {
                                    tunnel: *src.ip(),
                                    internal: internal_port,
                                    stable: consent,
                                },
                            );
                            Response::Map {
                                proto,
                                result_code: ResultCode::Success,
                                epoch_secs: 1,
                                internal_port,
                                external_port: port,
                                lifetime_secs: self.lifetime,
                                rate_limit: None,
                            }
                        }
                    }
                }
            }
        };
        let gateway = SocketAddrV4::new(GATEWAY, NATPMP_PORT);
        self.send_to_client(*src.ip(), gateway, src, &serialize_response(&response));
    }

    fn outbound(&self, src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) {
        if dst == SocketAddrV4::new(GATEWAY, NATPMP_PORT) {
            self.natpmp(src, payload);
            return;
        }
        let public_src = {
            let mut state = self.state.lock().unwrap();
            let key = (*src.ip(), src.port());
            let forwarded = state.by_socket.get(&key).copied();
            match forwarded {
                Some(port)
                    if state.forwards.get(&port).is_some_and(|f| f.stable)
                        || state.inbound.contains(&(port, dst)) =>
                {
                    SocketAddrV4::new(self.ip, port)
                }
                _ => {
                    let snat_key = (*src.ip(), src.port(), dst);
                    let port = match state.snat.get(&snat_key) {
                        Some(port) => *port,
                        None => {
                            let port = Self::fresh_port(&mut state);
                            state.snat.insert(snat_key, port);
                            state.snat_back.insert(port, snat_key);
                            port
                        }
                    };
                    SocketAddrV4::new(self.ip, port)
                }
            }
        };
        if *dst.ip() == self.ip {
            if self.hairpin {
                self.inbound(public_src, dst, payload);
            }
            return;
        }
        if dst.ip().is_private() || dst.ip().is_loopback() {
            return;
        }
        self.internet.deliver(public_src, dst, payload);
    }

    fn inbound(&self, src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) {
        let target = {
            let mut state = self.state.lock().unwrap();
            if let Some(forward) = state.forwards.get(&dst.port()).copied() {
                state.inbound.insert((dst.port(), src));
                Some((forward.tunnel, forward.internal))
            } else if let Some(&(tunnel, port, remote)) = state.snat_back.get(&dst.port()) {
                (remote == src).then_some((tunnel, port))
            } else {
                None
            }
        };
        if let Some((tunnel, port)) = target {
            self.send_to_client(tunnel, src, SocketAddrV4::new(tunnel, port), payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use warrenguard_natpmp_protocol::serialize_request;

    fn map(internal_port: u16) -> Vec<u8> {
        serialize_request(&Request::Map {
            proto: MapProto::Udp,
            internal_port,
            suggested_external_port: 0,
            lifetime_secs: 7200,
        })
    }

    fn stable_forward(exit: &Exit, client: Ipv4Addr, internal_port: u16) -> bool {
        let state = exit.state.lock().unwrap();
        let port = state.by_socket[&(client, internal_port)];
        state.forwards[&port].stable
    }

    #[tokio::test]
    async fn the_engine_makes_a_mapping_requested_from_its_socket_source_stable() {
        let exit = Internet::default().exit(Ipv4Addr::new(51, 15, 20, 1), true, false);
        let client = Ipv4Addr::new(10, 66, 0, 2);

        exit.natpmp(SocketAddrV4::new(client, 41_641), &map(41_641));

        assert!(stable_forward(&exit, client, 41_641));
    }

    #[tokio::test]
    async fn the_engine_leaves_a_mapping_requested_from_another_port_inbound_only() {
        let exit = Internet::default().exit(Ipv4Addr::new(51, 15, 20, 1), true, false);
        let client = Ipv4Addr::new(10, 66, 0, 2);

        exit.natpmp(SocketAddrV4::new(client, 50_000), &map(41_641));

        assert!(!stable_forward(&exit, client, 41_641));
    }
}
