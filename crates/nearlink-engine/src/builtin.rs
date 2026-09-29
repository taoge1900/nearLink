//! The techniques that ship with NearLink — as plugins, indistinguishable from third-party ones.
//!
//! ## Why these are not built in
//!
//! It would be trivial to special-case the UDP punch in the engine: it is the technique that
//! always exists, it needs no discovery, and calling it directly would save an indirection. That
//! shortcut is exactly what the blueprint warns against, and the reason is not purity — it is that
//! **a built-in path is a path that never gets the plugin system's scrutiny.** If the default
//! technique bypasses the registry, then the registry is only exercised by the plugins nobody
//! depends on, and the first time it breaks is when someone installs their first community plugin.
//!
//! So the built-ins register through [`PluginRegistry::register`] like anything else. They can be
//! disabled, they accumulate a failure record, and a third-party plugin that beats them will win
//! the race on merit.

use nearlink_plugin_abi::{
    FailureReason, NetworkEnvironment, PluginId, PluginKind, PluginOutput, PunchContext,
    PunchPlugin,
};
use nearlink_protocol::{Candidate, Message};
use std::net::SocketAddr;
use std::time::Instant;

/// The general-purpose UDP punch: send probes from both sides until one arrives.
///
/// This is the technique the product lives on today, and the one every other technique is measured
/// against. It works by the mechanism all NAT traversal works by — an outbound datagram opens a
/// mapping, and if both sides do it at overlapping times, each side's mapping admits the other's
/// packets. Nothing is negotiated; the timing is the protocol.
pub struct UdpPunchPlugin;

impl PunchPlugin for UdpPunchPlugin {
    fn id(&self) -> PluginId {
        // Versioned like any third-party plugin, because it will be replaced like one: when a
        // better default exists, this one should be retired by the same mechanism everyone else's
        // is, and a version is what makes that a decision rather than a code change.
        PluginId::new("udp-punch", "1.0.0")
    }

    fn kind(&self) -> PluginKind {
        PluginKind::Puncher
    }

    fn punch(&self, ctx: &PunchContext<'_>) -> PluginOutput<SocketAddr> {
        if ctx.peer_candidates.is_empty() {
            return PluginOutput::Declined(FailureReason::Unsupported);
        }

        let probe = Message::Punch { session: ctx.session }.encode();
        let deadline = Instant::now() + ctx.budget;
        // The cadence comes from the attempt's context, not from a constant: it is the number a
        // network most often disagrees with, and the deployment owns it.
        let interval = ctx.punch_interval;

        while Instant::now() < deadline {
            // Probe every candidate each round rather than sweeping them in sequence: the point of
            // a sweep is to have probes in flight to all of them at overlapping times, and
            // sequential probing means the last candidate is tried long after the peer may have
            // given up.
            for candidate in ctx.peer_candidates {
                match ctx.socket.send_to(candidate.addr, &probe) {
                    Ok(_) => {}
                    // A refused destination is a programming error (the allow-list is the
                    // contract), not a network condition — the plugin misbehaved.
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        eprintln!("nearlink udp-punch: sandbox refused {candidate:?}: {e}");
                        return PluginOutput::Declined(FailureReason::PluginError);
                    }
                    // A real network error (no route, address family unsupported) is a property
                    // of this candidate, not of the technique: try the others before giving up.
                    Err(_) => continue,
                }
            }

            match ctx.socket.recv(interval) {
                Ok(Some((payload, from))) => {
                    // Any packet carrying our session id is proof the path is open. Requiring it
                    // to be an *ack* would be stricter than necessary and slower: a peer whose own
                    // probe reached us before our ack did is already evidence enough, and the
                    // handshake that follows is the real proof of a usable path anyway.
                    if let Ok(message) = Message::decode(&payload) {
                        match message {
                            m if m.session() == ctx.session => {
                                return PluginOutput::Produced(from)
                            }
                            // The peer's own probe, carrying *its* session.
                            //
                            // This arm is the difference between a path that opens and one that
                            // times out on both machines at once. Hole punching requires both ends
                            // to be satisfied, and two ends that both punch choose their session ids
                            // independently -- so waiting for our own id to come back means neither
                            // recognises the other, and each reports "no response" while the other's
                            // probes arrive the whole time.
                            //
                            // A peer's probe is as much proof as an ack: they are there, and this
                            // path reaches them. Answering it lets them see the same, which is why
                            // the ack is sent even though our own return below does not depend on it.
                            Message::Punch { session } => {
                                // The sandbox's `send_to` takes the address first, unlike `std`.
                                let _ = ctx
                                    .socket
                                    .send_to(from, &Message::PunchAck { session }.encode());
                                return PluginOutput::Produced(from);
                            }
                            _ => {}
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => return PluginOutput::Declined(FailureReason::PluginError),
            }
        }

        PluginOutput::Declined(FailureReason::NoResponse)
    }
}

/// Offers this machine's routable addresses as candidates.
///
/// Trivial today, and kept separate anyway: this is the seam where UPnP mappings, NAT-PMP, PCP and
/// STUN-reflexive addresses will arrive, and each of those is its own plugin with its own failure
/// record. Folding them in here later would mean one plugin that is really four, and the registry
/// could no longer tell which of them is failing.
pub struct RouteProbePlugin;

impl PunchPlugin for RouteProbePlugin {
    fn id(&self) -> PluginId {
        PluginId::new("route-probe", "1.0.0")
    }

    fn kind(&self) -> PluginKind {
        PluginKind::CandidateSource
    }

    fn fingerprint(&self, env: &NetworkEnvironment) -> PluginOutput<()> {
        // A machine with no route at all has nothing to offer; saying so is better than
        // contributing an empty list, because the reason ends up in the diagnostics.
        if env.local_addresses.is_empty() {
            return PluginOutput::Declined(FailureReason::Unsupported);
        }
        PluginOutput::Produced(())
    }

    fn candidates(&self, env: &NetworkEnvironment) -> Vec<Candidate> {
        env.local_addresses
            .iter()
            .map(|addr| Candidate { addr: *addr })
            .collect()
    }

    fn punch(&self, _ctx: &PunchContext<'_>) -> PluginOutput<SocketAddr> {
        // A candidate source never punches. Returning NotApplicable rather than panicking is
        // deliberate: the registry already filters by kind, but a plugin should not be able to
        // take the process down if that filter is ever loosened.
        PluginOutput::NotApplicable
    }
}

// The list of built-ins used to live here, as `builtin_plugins()`. It is gone, deliberately: a
// function that returns "the techniques this build has" is a second answer to a question the
// composition already answers, and the two would drift. The built-ins are entries in
// `crate::plugins::CATALOGUE` now, which is also what makes each of them separately mountable and
// separately removable — see the note at the top of this file about built-ins getting the same
// scrutiny as anything else.

#[cfg(test)]
mod tests {
    use super::*;
    use nearlink_plugin_abi::PunchSocket;
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::time::Duration;

    fn env_with(addresses: &[&str]) -> NetworkEnvironment {
        NetworkEnvironment {
            local_addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
            ipv6_usable: false,
            isp: None,
        }
    }

    #[test]
    fn route_probe_offers_what_the_environment_has() {
        let plugin = RouteProbePlugin;
        // IPv6 literal in brackets: an address with a port is ambiguous otherwise, and the parser
        // is right to refuse it.
        let env = env_with(&["192.168.1.5:0", "[2408:823c::1]:0"]);
        let candidates = plugin.candidates(&env);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].addr, "192.168.1.5:0".parse().unwrap());
        assert!(candidates[1].addr.is_ipv6());
    }

    #[test]
    fn route_probe_declines_on_a_machine_with_no_route() {
        // Declining rather than contributing an empty list: the reason lands in the diagnostics,
        // and an empty contribution would look like the plugin worked and found nothing.
        let plugin = RouteProbePlugin;
        assert!(matches!(
            plugin.fingerprint(&env_with(&[])),
            PluginOutput::Declined(FailureReason::Unsupported)
        ));
    }

    #[test]
    fn udp_punch_reports_no_response_when_nobody_answers() {
        // The ordinary outcome on a hostile network — and the signal the registry needs in order
        // to consider retiring this technique on this machine.
        let plugin = UdpPunchPlugin;
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let punch_socket = PunchSocket::new(socket, vec![dead]);
        let candidates = vec![Candidate { addr: dead }];
        let ctx = PunchContext {
            socket: &punch_socket,
            peer_candidates: &candidates,
            punch_interval: Duration::from_millis(nearlink_plugin_abi::PUNCH_INTERVAL_MS),
            budget: Duration::from_millis(300),
            session: nearlink_protocol::SessionId::random(),
        };
        assert!(matches!(
            plugin.punch(&ctx),
            PluginOutput::Declined(FailureReason::NoResponse)
        ));
    }

    #[test]
    fn udp_punch_declines_immediately_with_no_candidates() {
        // Rather than burning the budget discovering there is nowhere to send.
        let plugin = UdpPunchPlugin;
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let punch_socket = PunchSocket::new(socket, vec![]);
        let ctx = PunchContext {
            socket: &punch_socket,
            peer_candidates: &[],
            punch_interval: Duration::from_millis(nearlink_plugin_abi::PUNCH_INTERVAL_MS),
            budget: Duration::from_secs(5),
            session: nearlink_protocol::SessionId::random(),
        };
        let started = Instant::now();
        assert!(matches!(
            plugin.punch(&ctx),
            PluginOutput::Declined(FailureReason::Unsupported)
        ));
        assert!(started.elapsed() < Duration::from_millis(100), "must not wait out the budget");
    }

    #[test]
    fn two_ends_that_both_punch_recognise_each_other() {
        // The failure this prevents, seen on two real machines at once: each side reported
        // "declined after 20s: NoResponse" while both were sending. The plugin accepted only a
        // message carrying *its own* session id, and the two ends choose those independently, so
        // neither ever recognised the other's probe. Punching needs both ends satisfied.
        //
        // The peer here never accepts: it answers a Punch with its own Punch, which is exactly what
        // another `connect` call does.
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let facing = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Ok((_, from)) = peer.recv_from(&mut buf) {
                    // Its own session, not ours: the point of the test.
                    let reply = Message::Punch { session: nearlink_protocol::SessionId::random() };
                    let _ = peer.send_to(&reply.encode(), from);
                    return;
                }
            }
        });

        let plugin = UdpPunchPlugin;
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let punch_socket = PunchSocket::new(socket, vec![peer_addr]);
        let candidates = vec![Candidate { addr: peer_addr }];
        let ctx = PunchContext {
            socket: &punch_socket,
            peer_candidates: &candidates,
            punch_interval: Duration::from_millis(nearlink_plugin_abi::PUNCH_INTERVAL_MS),
            budget: Duration::from_secs(3),
            session: nearlink_protocol::SessionId::random(),
        };

        match plugin.punch(&ctx) {
            PluginOutput::Produced(addr) => assert_eq!(addr, peer_addr),
            PluginOutput::Declined(reason) => {
                panic!("a peer that punches back is present; got a decline: {reason:?}")
            }
            PluginOutput::NotApplicable => panic!("the punch plugin must not decline as inapplicable"),
        }
        facing.join().unwrap();
    }

    #[test]
    fn udp_punch_opens_a_path_to_a_responder() {
        // The technique working, against a real socket that answers with a matching session.
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        let responder_addr = responder.local_addr().unwrap();
        let session = nearlink_protocol::SessionId::random();

        let reply_session = session;
        let answering = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((_, from)) = responder.recv_from(&mut buf) {
                let _ = responder.send_to(&Message::PunchAck { session: reply_session }.encode(), from);
            }
        });

        let plugin = UdpPunchPlugin;
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let punch_socket = PunchSocket::new(socket, vec![responder_addr]);
        let candidates = vec![Candidate { addr: responder_addr }];
        let ctx = PunchContext {
            socket: &punch_socket,
            peer_candidates: &candidates,
            punch_interval: Duration::from_millis(nearlink_plugin_abi::PUNCH_INTERVAL_MS),
            budget: Duration::from_secs(2),
            session,
        };

        match plugin.punch(&ctx) {
            PluginOutput::Produced(addr) => assert_eq!(addr, responder_addr),
            PluginOutput::Declined(reason) => panic!("expected a path, got a decline: {reason:?}"),
            PluginOutput::NotApplicable => panic!("the punch plugin must not decline as inapplicable"),
        }
        answering.join().unwrap();
    }

    #[test]
    fn the_builtins_are_ordinary_plugins() {
        // The property this file exists to preserve: nothing about them is special-cased. They are
        // reachable through the same catalogue as everything else, one plugin each, and are
        // `Arc<dyn PunchPlugin>` like any third-party technique.
        let plugins = crate::plugins::default_plugins();
        assert_eq!(
            plugins.len(),
            crate::plugins::CATALOGUE.len(),
            "the default composition is the whole catalogue"
        );

        let ids: Vec<nearlink_plugin_abi::PluginId> = [
            nearlink_plugin_abi::PluginId::new("route-probe", "1.0.0"),
            nearlink_plugin_abi::PluginId::new("udp-punch", "1.0.0"),
        ]
        .into_iter()
        .collect();
        let built: Vec<Arc<dyn PunchPlugin>> = [
            crate::plugins::Technique::RouteProbe.build(),
            crate::plugins::Technique::UdpPunch.build(),
        ]
        .into_iter()
        .collect();
        assert_eq!(built.len(), 2);
        for technique in &built {
            assert!(ids.contains(&technique.id()), "unexpected id: {}", technique.id());
        }
        let kinds: Vec<PluginKind> = built.iter().map(|t| t.kind()).collect();
        assert!(kinds.contains(&PluginKind::CandidateSource));
        assert!(kinds.contains(&PluginKind::Puncher));
    }
}
