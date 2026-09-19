//! Finding out where this machine can be reached from.
//!
//! ## The technique, and why it costs nothing
//!
//! A UDP socket that is `connect`ed sends no packets — `connect` on UDP only asks the OS to pick a
//! route and a source address, and remembers them. Reading `local_addr()` afterwards therefore
//! reveals which address this machine *would* use to reach the outside world, with no traffic, no
//! latency, and no dependency on anything being reachable.
//!
//! That is what makes this usable during startup: the product spec budgets ≤300 ms for the whole
//! IPv6 probe and forbids blocking the UI (`规格书` §7), and this part of it is effectively free.
//!
//! ## What this deliberately does not do
//!
//! It does not enumerate every interface. A full enumeration needs platform APIs
//! (`GetAdaptersAddresses` and friends), and — more to the point — it would produce candidates that
//! *look* better without being better: listing a machine's second NIC does not help a peer reach
//! it, because that peer still has to traverse whatever NAT sits in front.
//!
//! What matters is the address a peer can actually reach, and that is learned by a real probe, not
//! by enumeration. This function finds the *starting points*; the caller adds anything else it
//! knows (a LAN address for an on-site session, an address from configuration) and the gate check
//! decides what is worth advertising.
//!
//! ## The probe targets
//!
//! Both are documentation/benchmark ranges that no real host occupies: `192.0.2.0/24`
//! (RFC 5737 TEST-NET-1) and `2001:db8::/32` (RFC 3849). Nothing is sent to them — but if a future
//! change ever did send something, it would go nowhere rather than to a stranger's server.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

/// IPv4 probe target (RFC 5737 TEST-NET-1).
const V4_PROBE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9);

/// IPv6 probe target (RFC 3849 documentation prefix).
const V6_PROBE: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
    9,
);

/// Returns the address this machine would use to reach the outside world, per address family.
///
/// A family that has no route is simply absent from the result — which is itself the useful
/// signal, and is why this returns a list rather than an `Option` per family with an error.
pub fn outbound_candidates() -> Vec<SocketAddr> {
    [V4_PROBE, V6_PROBE]
        .into_iter()
        .filter_map(|probe| {
            let bind: SocketAddr = if probe.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let socket = UdpSocket::bind(bind).ok()?;
            socket.connect(probe).ok()?;
            let local = socket.local_addr().ok()?;
            // Port 0: this address is a *host* candidate. The port a peer would need to reach is
            // decided by the socket that will actually carry the session, not by this probe — and
            // publishing the ephemeral port of a probe socket would advertise a port where
            // nothing is listening.
            Some(SocketAddr::new(local.ip(), 0))
        })
        .collect()
}

/// Adds `port` to each candidate, so they describe a listening socket rather than a host.
///
/// Kept separate from [`outbound_candidates`] because the two facts are genuinely different: which
/// address, and which port. Conflating them is how a service ends up advertising a port it never
/// bound.
pub fn with_port(candidates: &[SocketAddr], port: u16) -> Vec<SocketAddr> {
    candidates
        .iter()
        .map(|c| SocketAddr::new(c.ip(), port))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_at_least_one_address_on_a_machine_with_any_route() {
        // This machine reaches the internet, so at least one family must answer. If this fails in
        // CI, the runner is more isolated than the code assumes — worth knowing rather than
        // papering over.
        let candidates = outbound_candidates();
        assert!(
            !candidates.is_empty(),
            "no outbound route found; the technique assumes a default route exists"
        );
        for c in &candidates {
            assert!(!c.ip().is_unspecified(), "a default route must not yield 0.0.0.0");
            assert!(!c.ip().is_loopback(), "the outbound address must not be loopback");
        }
    }

    #[test]
    fn candidate_addresses_are_unique_per_family() {
        let candidates = outbound_candidates();
        let v4 = candidates.iter().filter(|c| c.is_ipv4()).count();
        let v6 = candidates.iter().filter(|c| c.is_ipv6()).count();
        assert!(v4 <= 1, "at most one IPv4 outbound address is expected");
        assert!(v6 <= 1, "at most one IPv6 outbound address is expected");
    }

    #[test]
    fn port_is_applied_without_changing_the_address() {
        let base = outbound_candidates();
        let with = with_port(&base, 21118);
        assert_eq!(base.len(), with.len());
        for (b, w) in base.iter().zip(with.iter()) {
            assert_eq!(b.ip(), w.ip());
            assert_eq!(w.port(), 21118);
        }
    }

    #[test]
    fn documented_probe_targets_are_not_real_hosts() {
        // Guards against a future edit pointing these at something reachable: the ranges are what
        // makes "we send nothing" a property rather than a promise.
        let IpAddr::V4(v4) = V4_PROBE.ip() else { panic!("v4 probe must be v4") };
        assert_eq!(v4.octets()[..3], [192, 0, 2], "v4 probe must stay in TEST-NET-1");
        let IpAddr::V6(v6) = V6_PROBE.ip() else { panic!("v6 probe must be v6") };
        assert_eq!(v6.segments()[..2], [0x2001, 0x0db8], "v6 probe must stay in 2001:db8::/32");
    }
}
