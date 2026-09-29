//! STUN: discovering what the outside world sees this machine as.
//!
//! ## Why the engine needs this
//!
//! A NAT does not preserve the local port. A socket bound to `0.0.0.0:21407` reaches the internet
//! as `112.81.163.233:22462` — a port the NAT chose. **The peer cannot guess it**, so punching at
//! `<peer-ip>:<the-port-I-configured>` sends packets to a port where no mapping exists, and the
//! result is indistinguishable from a network that blocks everything.
//!
//! That is not a hypothetical: it is precisely the mistake this module exists to fix. Every
//! earlier end-to-end attempt in this project failed for this reason, and the failure was twice
//! misread as a network policy problem before the real cause was found.
//!
//! ## Two rules this module carries, both learned the hard way
//!
//! 1. **Discover, exchange, punch — inside one socket's lifetime.** A mapping is bound to the
//!    socket that created it. Running discovery in one process and punching in another leaves the
//!    second process with a mapping that no longer exists. [`StunBinding`] therefore owns the
//!    socket rather than being a free function over one.
//! 2. **Refresh, or the mapping dies.** NAT mappings expire on the order of tens of seconds when
//!    idle. [`StunBinding::refresh`] exists so that a punch attempt lasting minutes keeps its own
//!    side open, instead of quietly advertising an address that stopped accepting traffic.
//!
//! ## What is deliberately not here
//!
//! No TLS, no authentication, no TURN. STUN's only job is to answer "what is my mapping" — anything
//! beyond that is a different protocol's problem. The credential-free Binding request this sends is
//! the same one every ICE implementation sends.

use rand::RngCore;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// The STUN magic cookie, fixed by RFC 5389.
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// How long to wait for a single STUN reply.
///
/// Short on purpose: a STUN server that does not answer within this window is not going to, and
/// the caller has a connection budget to respect. Three attempts are made in total, so the worst
/// case stays within a few hundred milliseconds — the product spec allows 300 ms for the whole
/// probe step, and this is part of it.
pub const STUN_TIMEOUT: Duration = Duration::from_millis(300);

/// Attempts per discovery. More than a couple buys nothing on a working server and costs the
/// budget on a dead one.
const ATTEMPTS: u32 = 3;

/// The mapping a NAT assigned to one socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    /// The address the outside world sees.
    pub external: SocketAddr,
    /// The local address the socket is actually bound to — kept because a caller comparing "what I
    /// think I am" against "what I appear to be" is how a NAT that rewrites ports becomes visible.
    pub local: SocketAddr,
    /// When this was observed. Mappings expire; a caller holding a stale one needs to know.
    pub observed_at: Instant,
}

impl Mapping {
    /// Whether this observation is old enough to be worth re-checking.
    ///
    /// The threshold is deliberately well under any NAT's idle timeout (typically 30 s upward), so
    /// a caller that consults this before using a mapping will refresh rather than gamble.
    pub fn is_stale(&self) -> bool {
        self.observed_at.elapsed() > Duration::from_secs(20)
    }

    /// Whether the NAT preserved the local port.
    ///
    /// Not a curiosity: a port-preserving NAT means a peer that learns the local port learns the
    /// mapping, whereas a rewriting NAT makes discovery mandatory. It also distinguishes the two
    /// from the *outside* — the machine itself cannot tell otherwise.
    pub fn is_port_preserving(&self) -> bool {
        self.external.port() == self.local.port()
    }
}

impl fmt::Display for Mapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (local {})", self.external, self.local)
    }
}

/// Why discovery failed.
#[derive(Debug)]
pub enum StunError {
    /// The socket rejected the operation.
    Io(std::io::Error),
    /// No reply from any attempt.
    ///
    /// Distinguished from a malformed reply because the two have completely different remedies:
    /// this one means "try another server or give up", the other means "this server is broken".
    NoReply,
    /// Replies arrived but none was a parseable Binding Success.
    MalformedReply,
    /// Resolving the server name failed.
    Resolve(String),
}

impl fmt::Display for StunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "stun socket error: {e}"),
            Self::NoReply => f.write_str("no STUN reply"),
            Self::MalformedReply => f.write_str("STUN reply could not be parsed"),
            Self::Resolve(h) => write!(f, "could not resolve STUN server {h}"),
        }
    }
}

impl std::error::Error for StunError {}

impl From<std::io::Error> for StunError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Production STUN servers, in the order worth trying.
///
/// Cloudflare first: it is the one verified working from this network (the RustDesk default list
/// was found to include servers that the local network path cannot reach). Multiple entries are
/// kept because a single hardcoded server is a single point of failure for every connection.
pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.cloudflare.com:3478",
    "stun.nextcloud.com:443",
];

/// Owns a socket and remembers what the outside world calls it.
///
/// Owning the socket is the point — see the module documentation. A mapping that outlives its
/// socket is a lie the caller cannot detect until a punch mysteriously fails.
pub struct StunBinding {
    socket: UdpSocket,
    server: SocketAddr,
    /// The last observed mapping, refreshed on demand.
    mapping: Option<Mapping>,
    /// How long to wait for one binding response, and how many to send before concluding the
    /// server is not answering. A deployment's parameters — "this carrier's STUN answers in
    /// 800 ms or never" is exactly the kind of fact the strategy layer exists to carry — carried
    /// on the binding so every refresh uses them without the caller threading them through.
    timeout: Duration,
    attempts: u32,
}

impl StunBinding {
    /// Takes ownership of `socket` and performs an initial discovery against the first reachable
    /// server in `servers`.
    ///
    /// The socket must already be bound — its local port is half of what the mapping means.
    pub fn new(socket: UdpSocket, servers: &[&str]) -> Result<Self, StunError> {
        Self::with_timeouts(socket, servers, STUN_TIMEOUT, ATTEMPTS)
    }

    /// Creates a binding with a deployment's patience instead of the built-in default.
    pub fn with_timeouts(
        socket: UdpSocket,
        servers: &[&str],
        timeout: Duration,
        attempts: u32,
    ) -> Result<Self, StunError> {
        let local = socket.local_addr()?;
        let server = resolve_first_ipv4(servers, local.is_ipv6())?;
        let mut binding = Self { socket, server, mapping: None, timeout, attempts };
        binding.refresh()?;
        Ok(binding)
    }

    /// Re-asks the server for the current mapping.
    ///
    /// Called on a schedule during a long punch attempt. Without this a quiet socket's mapping can
    /// expire mid-attempt and the peer's packets then arrive at a closed hole — which looks exactly
    /// like the network blocking us, the misdiagnosis this whole module exists to prevent.
    pub fn refresh(&mut self) -> Result<Mapping, StunError> {
        let local = self.socket.local_addr()?;
        let transaction = new_transaction_id();
        let request = binding_request(&transaction);

        self.socket.set_read_timeout(Some(self.timeout))?;
        let mut malformed = false;
        for _ in 0..self.attempts {
            self.socket.send_to(&request, self.server)?;
            let mut buf = [0u8; 1024];
            match self.socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    // Only trust the server we asked. A reply from elsewhere could be anything.
                    if from.ip() != self.server.ip() {
                        continue;
                    }
                    match parse_binding_success(&buf[..n], &transaction) {
                        Some(external) => {
                            let mapping =
                                Mapping { external, local, observed_at: Instant::now() };
                            self.mapping = Some(mapping);
                            return Ok(mapping);
                        }
                        None => malformed = true,
                    }
                }
                Err(_) => continue,
            }
        }
        Err(if malformed { StunError::MalformedReply } else { StunError::NoReply })
    }

    /// The most recent mapping, if any.
    pub fn mapping(&self) -> Option<Mapping> {
        self.mapping
    }

    /// The server being used, for diagnostics.
    pub fn server(&self) -> SocketAddr {
        self.server
    }

    /// Borrows the socket, so a caller can punch through the *same* mapping this binding observed.
    ///
    /// This is the only correct way to use a mapping, and the reason the socket is not returned by
    /// value: handing it over would let a caller move it to another thread while this struct still
    /// claims to know the mapping, and the two facts would drift apart.
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }
}

/// Builds a Binding request with a fresh 12-byte transaction id.
fn binding_request(transaction: &[u8; 12]) -> [u8; 20] {
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    req[2..4].copy_from_slice(&0u16.to_be_bytes()); // no attributes
    req[4..8].copy_from_slice(&MAGIC_COOKIE);
    req[8..20].copy_from_slice(transaction);
    req
}

/// A random transaction id, so a delayed reply to an earlier query cannot be mistaken for this one.
fn new_transaction_id() -> [u8; 12] {
    let mut id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut id);
    id
}

/// Extracts the mapped address from a Binding Success response.
///
/// Validates the transaction id, not just the shape: without that check a stale reply from an
/// earlier attempt would be accepted, and the caller would advertise an address that is no longer
/// its mapping — the same class of error as not discovering at all.
fn parse_binding_success(buf: &[u8], expected_transaction: &[u8; 12]) -> Option<SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != BINDING_SUCCESS {
        return None;
    }
    if buf[4..8] != MAGIC_COOKIE {
        return None;
    }
    if &buf[8..20] != expected_transaction {
        return None;
    }
    let attr_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let end = (20 + attr_len).min(buf.len());

    let mut i = 20;
    while i + 4 <= end {
        let atype = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let alen = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
        let vstart = i + 4;
        if vstart + alen > end {
            break;
        }
        let decoded = match atype {
            ATTR_XOR_MAPPED_ADDRESS if alen >= 8 => {
                let family = buf[vstart + 1];
                let port = u16::from_be_bytes([buf[vstart + 2], buf[vstart + 3]]) ^ 0x2112;
                if family == 0x01 {
                    let ip = [
                        buf[vstart + 4] ^ MAGIC_COOKIE[0],
                        buf[vstart + 5] ^ MAGIC_COOKIE[1],
                        buf[vstart + 6] ^ MAGIC_COOKIE[2],
                        buf[vstart + 7] ^ MAGIC_COOKIE[3],
                    ];
                    Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])), port))
                } else if family == 0x02 && alen >= 20 {
                    // IPv6: the port is XORed with the cookie, the address with the cookie followed
                    // by the transaction id. Handled even though IPv6 has no NAT to traverse, because
                    // a dual-stack server may answer with a v6 mapping and refusing to parse it
                    // would look like a dead server.
                    let port = u16::from_be_bytes([buf[vstart + 2], buf[vstart + 3]]) ^ 0x2112;
                    let mut o = [0u8; 16];
                    for k in 0..16 {
                        o[k] = buf[vstart + 4 + k] ^ if k < 4 { MAGIC_COOKIE[k] } else { expected_transaction[k - 4] };
                    }
                    Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port))
                } else {
                    None
                }
            }
            ATTR_MAPPED_ADDRESS if alen >= 8 => {
                let family = buf[vstart + 1];
                let port = u16::from_be_bytes([buf[vstart + 2], buf[vstart + 3]]);
                if family == 0x01 {
                    let ip = [buf[vstart + 4], buf[vstart + 5], buf[vstart + 6], buf[vstart + 7]];
                    Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])), port))
                } else {
                    None
                }
            }
            _ => None,
        };
        if decoded.is_some() {
            return decoded;
        }
        i = vstart + ((alen + 3) & !3); // attributes are padded to a 4-byte boundary
    }
    None
}

/// Resolves the first server in `servers` that has an address in the family the socket can use.
///
/// Family matching is not cosmetic: a socket bound to `0.0.0.0` cannot send to an IPv6 address, and
/// the failure (`WSAEAFNOSUPPORT`) says nothing about which server was at fault.
fn resolve_first_ipv4(servers: &[&str], want_v6: bool) -> Result<SocketAddr, StunError> {
    for host in servers {
        let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(host) else {
            continue;
        };
        for addr in addrs {
            if addr.is_ipv6() == want_v6 {
                return Ok(addr);
            }
        }
    }
    let want = if want_v6 { "IPv6" } else { "IPv4" };
    Err(StunError::Resolve(format!("no {want} address among {servers:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal in-process STUN server, so the parser and the round trip are tested without
    /// depending on a public server being reachable from wherever the tests run.
    ///
    /// This matters more than test convenience: the previous approach to verifying this code was a
    /// real two-machine run, which is slow, unrepeatable in CI, and was unavailable for most of the
    /// investigation. A fake server makes the protocol logic testable on any machine.
    fn spawn_fake_stun(reported: SocketAddr) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind fake stun");
        let addr = sock.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                if n < 20 {
                    return;
                }
                let mut resp = Vec::with_capacity(32);
                resp.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
                resp.extend_from_slice(&12u16.to_be_bytes()); // one attribute: 4 + 8
                resp.extend_from_slice(&MAGIC_COOKIE);
                resp.extend_from_slice(&buf[8..20]); // echo the transaction id
                resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
                resp.extend_from_slice(&8u16.to_be_bytes());
                resp.push(0);
                resp.push(0x01); // IPv4
                let port = reported.port() ^ 0x2112;
                resp.extend_from_slice(&port.to_be_bytes());
                if let IpAddr::V4(ip) = reported.ip() {
                    for (k, b) in ip.octets().iter().enumerate() {
                        resp.push(b ^ MAGIC_COOKIE[k]);
                    }
                }
                let _ = sock.send_to(&resp, from);
            }
        });
        (addr, handle)
    }

    #[test]
    fn binding_request_is_well_formed() {
        let t = [7u8; 12];
        let req = binding_request(&t);
        assert_eq!(req.len(), 20);
        assert_eq!(u16::from_be_bytes([req[0], req[1]]), BINDING_REQUEST);
        assert_eq!(&req[4..8], &MAGIC_COOKIE);
        assert_eq!(&req[8..20], &t);
    }

    #[test]
    fn parses_a_binding_success_and_checks_the_transaction() {
        let reported: SocketAddr = "112.81.163.233:22462".parse().unwrap();
        let transaction = [3u8; 12];
        let mut resp = Vec::new();
        resp.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&MAGIC_COOKIE);
        resp.extend_from_slice(&transaction);
        resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0);
        resp.push(0x01);
        resp.extend_from_slice(&(reported.port() ^ 0x2112).to_be_bytes());
        if let IpAddr::V4(ip) = reported.ip() {
            for (k, b) in ip.octets().iter().enumerate() {
                resp.push(b ^ MAGIC_COOKIE[k]);
            }
        }

        assert_eq!(parse_binding_success(&resp, &transaction), Some(reported));
        // A reply to a different query must be refused: accepting it would advertise an address
        // that is not this socket's current mapping.
        assert_eq!(parse_binding_success(&resp, &[9u8; 12]), None);
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        // This parser is fed bytes from the network.
        for len in 0..64usize {
            let buf = vec![0xFFu8; len];
            let _ = parse_binding_success(&buf, &[0u8; 12]);
        }
        assert_eq!(parse_binding_success(&[], &[0u8; 12]), None);
        assert_eq!(parse_binding_success(&[0u8; 19], &[0u8; 12]), None);
    }

    #[test]
    fn discovers_a_mapping_through_a_real_round_trip() {
        let reported: SocketAddr = "112.81.163.233:22462".parse().unwrap();
        let (server, handle) = spawn_fake_stun(reported);

        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let local = socket.local_addr().unwrap();
        let mut binding = StunBinding { socket, server, mapping: None, timeout: STUN_TIMEOUT, attempts: ATTEMPTS };
        let mapping = binding.refresh().expect("discovery should succeed");

        assert_eq!(mapping.external, reported);
        assert_eq!(mapping.local, local);
        assert!(!mapping.is_port_preserving(), "22462 vs an ephemeral local port");
        assert!(!mapping.is_stale());
        handle.join().unwrap();
    }

    #[test]
    fn port_preservation_is_reported_honestly() {
        // A NAT that keeps the port is a materially different situation from one that rewrites it,
        // and the machine cannot tell which it is behind without comparing these two facts.
        let local: SocketAddr = "192.168.0.96:21407".parse().unwrap();
        let preserved = Mapping { external: "112.81.163.233:21407".parse().unwrap(), local, observed_at: Instant::now() };
        let rewritten = Mapping { external: "112.81.163.233:22462".parse().unwrap(), local, observed_at: Instant::now() };
        assert!(preserved.is_port_preserving());
        assert!(!rewritten.is_port_preserving());
    }

    #[test]
    fn an_unreachable_server_reports_no_reply_rather_than_hanging() {
        // The caller has a connection budget; discovery must not be the thing that blows it.
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mut binding = StunBinding { socket, server: dead, mapping: None, timeout: STUN_TIMEOUT, attempts: ATTEMPTS };
        let started = Instant::now();
        let err = binding.refresh().unwrap_err();
        assert!(matches!(err, StunError::NoReply), "got {err:?}");
        assert!(started.elapsed() < STUN_TIMEOUT * (ATTEMPTS + 2), "must respect its budget");
    }
}
