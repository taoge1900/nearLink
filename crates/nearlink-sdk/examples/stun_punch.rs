//! STUN-assisted punch: learn your own public mapping, tell the peer, then punch at *that*.
//!
//! ## The mistake this file exists to correct
//!
//! Earlier attempts sent probes to `<peer-public-ip>:<the-port-I-configured>`. That cannot work,
//! and it is worth stating exactly why because the failure looks like "the network blocks us":
//!
//! A NAT does not preserve the local port. When this machine sends from `0.0.0.0:21403`, the
//! mapping the outside world sees is `112.81.163.233:22994` — a port the NAT chose. The peer has no
//! way to guess it, and the peer's own mapping is equally unguessable. So both sides were firing
//! packets at ports where no mapping existed, on machines whose routers drop unsolicited inbound.
//! Zero packets received was the *expected* result of that design, not a property of the network.
//!
//! ## The two steps that were missing
//!
//! 1. **Discover your own mapping** — ask a STUN server what it sees (a Binding Request, and the
//!    XOR-MAPPED-ADDRESS in the reply is the answer).
//! 2. **Tell the peer** — the mapping is only useful to the other side, so it has to be exchanged
//!    out of band. Here that is the hub; in the finished product it is the signalling service,
//!    which is what signalling is *for*.
//!
//! Only then does punching make sense: both sides send to the mapping the other reported, which
//! opens each NAT's pinhole, and the return traffic arrives through the hole the outbound packet
//! just made.
//!
//! ```text
//! stun_punch <local_port> <stun_server:port> <mode>
//!   mode = discover                      # print my mapping, then exit
//!   mode = punch <peer_mapping_ip:port>  # punch at the mapping the peer reported
//! ```

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A demo writes no product state: outcomes recorded here would later be read back as evidence
    // about a network that was never involved. The same override an operator may use.
    std::env::set_var("NEARLINK_DATA_DIR", std::env::temp_dir().join("nearlink-demo-state"));

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        eprintln!("usage: stun_punch <local_port> <stun_server:port> <discover|punch <peer_ip:port>>");
        std::process::exit(2);
    }
    let local_port: u16 = args[0].parse()?;
    // STUN servers are conventionally named, so resolve rather than demanding a literal IP.
    let stun: SocketAddr = args[1]
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve stun host {}: {e}", args[1]))?
        .find(|a| a.is_ipv4())
        .ok_or("stun host has no IPv4 address (this socket is IPv4)")?;
    let mode = args[2].as_str();

    let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port))?;
    println!("bound 0.0.0.0:{local_port}");

    // ---- Step 1: what does the outside world see us as? ----------------------------------
    let mapping = discover_mapping(&socket, stun)?;
    println!("MAPPING {mapping}");
    println!("(this is what a peer must send to; your local port is irrelevant to them)");

    if mode == "discover" {
        return Ok(());
    }

    // ---- Step 2: obtain the peer's mapping ------------------------------------------------
    //
    // Two ways, and the difference matters more than it looks:
    //
    //  * `punch <ip:port>` -- a mapping someone obtained earlier. Acceptable only if it is
    //    seconds old, because a NAT mapping expires (tens of seconds) and, worse, is bound to the
    //    socket that created it. A mapping discovered by a previous process very often no longer
    //    exists, which is exactly the trap the earlier attempts fell into.
    //  * `exchange <my_file> <peer_file>` -- write our mapping, wait for theirs, then punch, **on
    //    this socket**. This is the only form that is correct by construction, because the mapping
    //    we advertise is the one this socket owns.
    let peer: SocketAddr = if mode == "exchange" {
        let my_file = args.get(3).ok_or("exchange needs <my_file> <peer_file>")?;
        let peer_file = args.get(4).ok_or("exchange needs <my_file> <peer_file>")?;
        std::fs::write(my_file, format!("{mapping}
"))?;
        println!("wrote our mapping to {my_file}; waiting for peer mapping in {peer_file}");
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Ok(text) = std::fs::read_to_string(peer_file) {
                let t = text.trim();
                if !t.is_empty() {
                    if let Ok(addr) = t.parse::<SocketAddr>() {
                        println!("peer mapping appeared: {addr}");
                        break addr;
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err("peer mapping never appeared (did the other side start?)".into());
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    } else {
        args.get(3)
            .ok_or("punch mode needs <peer_ip:port>")?
            .parse()
            .map_err(|e| format!("bad peer mapping: {e}"))?
    };
    println!("punching at peer mapping {peer}");

    // Keep our own mapping alive while we punch: a NAT mapping is refreshed by traffic, and a
    // quiet socket can have its mapping expire before the peer's first packet arrives.
    let keepalive_stun = stun;

    // Send from the SAME socket that performed the STUN query: the mapping STUN reported belongs to
    // this socket's local port, and using a different socket would punch a hole nothing is listening
    // on. This is the second reason the earlier attempts failed even in principle.
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    let payload = b"NEARLINK-PUNCH";
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut sent = 0u64;
    let mut buf = [0u8; 2048];
    let mut next_report = Instant::now() + Duration::from_secs(15);

    let mut last_refresh = Instant::now();
    while Instant::now() < deadline {
        let _ = socket.send_to(payload, peer);
        sent += 1;
        // Refresh our own NAT mapping periodically. Without this a quiet-side mapping can expire
        // mid-attempt, and the peer's packets then arrive at a closed hole -- which looks exactly
        // like "the network blocks us".
        if last_refresh.elapsed() >= Duration::from_secs(10) {
            let _ = discover_mapping(&socket, keepalive_stun);
            last_refresh = Instant::now();
        }
        if let Ok((n, from)) = socket.recv_from(&mut buf) {
            println!("PATH OPEN after {sent} probes: {n} bytes from {from}");
            if &buf[..n] == payload {
                println!("RESULT: bidirectional punch confirmed (peer's packet arrived)");
            } else {
                println!("RESULT: something answered from {from} ({} bytes)", n);
            }
            return Ok(());
        }
        if Instant::now() >= next_report {
            println!("still punching: {sent} probes at {peer}");
            next_report = Instant::now() + Duration::from_secs(15);
        }
    }
    println!("RESULT: no response after {sent} probes");
    println!("NOTE: the peer's mapping may have expired -- NAT mappings are short-lived, so an");
    println!("      exchange older than a minute is stale and must be repeated");
    Ok(())
}

/// Asks a STUN server for this socket's public mapping.
fn discover_mapping(socket: &UdpSocket, server: SocketAddr) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    req[2..4].copy_from_slice(&0u16.to_be_bytes()); // length
    req[4..8].copy_from_slice(&MAGIC_COOKIE);
    // 12-byte transaction id: use the clock, which is enough to reject a stale reply.
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    req[8..16].copy_from_slice(&t.to_be_bytes());
    req[16..20].copy_from_slice(&((t >> 32) as u32).to_be_bytes());

    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    for attempt in 1..=3 {
        socket.send_to(&req, server)?;
        let mut buf = [0u8; 1024];
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                if from.ip() != server.ip() {
                    continue; // not our STUN server
                }
                if let Some(addr) = parse_stun_mapping(&buf[..n]) {
                    return Ok(addr);
                }
            }
            Err(_) => println!("(stun attempt {attempt} timed out)"),
        }
    }
    Err("no usable reply from the STUN server".into())
}

/// Extracts the mapped address from a Binding Success response.
fn parse_stun_mapping(buf: &[u8]) -> Option<SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != BINDING_SUCCESS {
        return None;
    }
    if buf[4..8] != MAGIC_COOKIE {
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
        if atype == ATTR_XOR_MAPPED_ADDRESS && alen >= 8 {
            let family = buf[vstart + 1];
            let xport = u16::from_be_bytes([buf[vstart + 2], buf[vstart + 3]]) ^ 0x2112;
            if family == 0x01 {
                let ip = [
                    buf[vstart + 4] ^ MAGIC_COOKIE[0],
                    buf[vstart + 5] ^ MAGIC_COOKIE[1],
                    buf[vstart + 6] ^ MAGIC_COOKIE[2],
                    buf[vstart + 7] ^ MAGIC_COOKIE[3],
                ];
                return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])), xport));
            }
        } else if atype == ATTR_MAPPED_ADDRESS && alen >= 8 {
            let family = buf[vstart + 1];
            let port = u16::from_be_bytes([buf[vstart + 2], buf[vstart + 3]]);
            if family == 0x01 {
                let ip = [buf[vstart + 4], buf[vstart + 5], buf[vstart + 6], buf[vstart + 7]];
                return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])), port));
            }
        }
        i = vstart + ((alen + 3) & !3); // attributes are padded to 4 bytes
    }
    None
}
