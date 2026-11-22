//! Integration: the link a caller keeps is the link the listener installed as its session.
//!
//! A listener binds both address families and a caller dials both at once, keeping the first
//! handshake it completes. A listener that answers each family it can reach and only afterwards
//! decides which one owns the session can complete two handshakes for one caller: the caller then
//! keeps the family that answered first while the listener installs the other one. Both ends report
//! `Direct` and no application byte ever arrives -- the failure the agent reports as "peer accepted
//! the link but its agent did not answer".
//!
//! This test does not hope the race falls that way: it recreates the condition that produces it.
//! The two families are put behind one-way-delayed UDP relays, so the family that reaches the
//! listener first (and therefore owns the session) is not the family whose answer reaches the caller
//! first. The property asserted is absolute -- the caller's session and the listener's session must
//! be the same link, proved by a payload round trip and by both naming the same address family --
//! so it fails on the racy ordering and cannot fail once the listener arbitrates before answering.

use nearlink_sdk::{ConnectOptions, Connection, LinkState, ReconnectPolicy, Session};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Caller -> listener delay on the family that must lose the caller's own race.
const LATE_HELLO: Duration = Duration::from_millis(250);
/// Listener -> caller delay on the family that must win the listener's arbitration.
const LATE_ANSWER: Duration = Duration::from_millis(300);
/// Establish/drop cycles. More than one exercises the listener re-arming after each session.
const ROUNDS: usize = 3;

/// Keeps this test out of the product's state directory: the composition records outcomes, and a
/// loopback punch recorded where the product reads it is false evidence about a real network.
fn isolate_product_state() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::env::set_var(
            "NEARLINK_DATA_DIR",
            std::env::temp_dir().join("nearlink-sdk-test-state"),
        );
    });
}

/// A UDP forwarder with independent one-way delays, standing in for two families whose round-trip
/// times differ -- which is what a real pair of families is, and what the racy ordering depends on.
struct Relay {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Relay {
    fn new(bind: SocketAddr, upstream: SocketAddr, up: Duration, down: Duration) -> Self {
        let socket = UdpSocket::bind(bind).expect("relay socket");
        let address = socket.local_addr().expect("relay address");
        // Short enough that a delayed datagram is released within a few milliseconds of its due
        // time, which is what makes the ordering below deterministic rather than merely likely.
        socket
            .set_read_timeout(Some(Duration::from_millis(2)))
            .expect("relay read timeout");
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let thread = std::thread::spawn(move || {
            // The single caller currently dialling through this relay. One peer at a time is the
            // whole test, and mapping by source address keeps the relay stateless in every other
            // respect -- it never interprets a datagram.
            let mut caller: Option<SocketAddr> = None;
            let mut waiting: VecDeque<(Instant, SocketAddr, Vec<u8>)> = VecDeque::new();
            let mut buffer = [0u8; 4096];
            while !worker_stop.load(Ordering::Relaxed) {
                let now = Instant::now();
                while let Some((due, _, _)) = waiting.front() {
                    if *due > now {
                        break;
                    }
                    let (_, to, data) = waiting.pop_front().expect("front checked");
                    let _ = socket.send_to(&data, to);
                }
                match socket.recv_from(&mut buffer) {
                    Ok((n, from)) => {
                        let data = buffer[..n].to_vec();
                        let (to, delay) = if from == upstream {
                            let Some(to) = caller else { continue };
                            (to, down)
                        } else {
                            caller = Some(from);
                            (upstream, up)
                        };
                        if delay.is_zero() {
                            let _ = socket.send_to(&data, to);
                        } else {
                            waiting.push_back((Instant::now() + delay, to, data));
                        }
                    }
                    // A read timeout is the relay's idle tick: it exists so queued datagrams are
                    // released on time. Any other error means the socket is gone, which cannot
                    // happen while this struct owns it.
                    Err(_) => {}
                }
            }
        });
        Self { address, stop, thread: Some(thread) }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A concrete port the listener can bind on **both** families.
///
/// The race this test pins only exists when the listener has two accept threads; a platform where
/// one family is unavailable -- or where a dual-stack IPv6 socket already covers IPv4 -- cannot
/// produce it, and the test says so instead of pretending to have exercised it.
fn free_port_on_both_families() -> Option<u16> {
    let v4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    let port = v4.local_addr().ok()?.port();
    drop(v4);
    let v6 = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)).ok()?;
    let v4 = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).ok()?;
    drop(v6);
    drop(v4);
    Some(port)
}

fn wait_until(mut condition: impl FnMut() -> bool, budget: Duration, what: &str) {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out after {budget:?} waiting for {what}");
}

fn wait_for_session(connection: &Connection, budget: Duration, who: &str) -> Session {
    let deadline = Instant::now() + budget;
    loop {
        if let Ok(session) = connection.session() {
            return session;
        }
        assert!(
            Instant::now() < deadline,
            "{who} never installed a session (state {:?}, last error {:?})",
            connection.state(),
            connection.last_error()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The listener's lifetime policy for this test: a dropped session is noticed in about a second, so
/// the next round does not spend five seconds in the production `dead_after` window.
fn listener_options() -> ConnectOptions {
    ConnectOptions {
        direct_timeout: Duration::from_secs(3),
        reconnect: ReconnectPolicy {
            attempts: 5,
            backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(400),
            check_interval: Duration::from_millis(100),
            dead_after: Duration::from_millis(800),
            confirm_timeout: Duration::from_millis(300),
        },
        ..Default::default()
    }
}

fn caller_options() -> ConnectOptions {
    ConnectOptions {
        direct_timeout: Duration::from_secs(3),
        // The punch plugin must notice the relay's delayed answer promptly: the delays below are
        // tens of times longer than the default cadence, and a plugin that waits a whole default
        // interval would blur the ordering this test depends on.
        punch_interval_ms: Some(20),
        ..Default::default()
    }
}

#[test]
fn the_session_the_caller_keeps_is_the_session_the_listener_installed() {
    isolate_product_state();
    let Some(port) = free_port_on_both_families() else {
        eprintln!("skipping: this host cannot bind a port on both address families");
        return;
    };
    let v4_upstream = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let v6_upstream = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);

    let listener = Connection::listen("listener", port, listener_options()).expect("listener starts");
    // Both accept threads must be bound before the caller's probes arrive, or the timing below is
    // measuring thread startup rather than the handshake ordering.
    std::thread::sleep(Duration::from_millis(200));

    // Family A reaches the listener immediately (so it is what the listener can arbitrate first),
    // but its answer is deliberately slow. Family B's answer is fast while its own Hello is late.
    let slow_answer = Relay::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        v4_upstream,
        Duration::ZERO,
        LATE_ANSWER,
    );
    let late_hello = Relay::new(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        v6_upstream,
        LATE_HELLO,
        Duration::ZERO,
    );
    let candidates = vec![slow_answer.address, late_hello.address];

    for round in 0..ROUNDS {
        let caller = Connection::connect(format!("caller-{round}"), &candidates, caller_options())
            .expect("caller starts");
        let deadline = Instant::now() + Duration::from_secs(15);
        while caller.state() != LinkState::Direct {
            assert!(
                Instant::now() < deadline,
                "round {round}: caller never completed a handshake (state {:?}, last error {:?})",
                caller.state(),
                caller.last_error()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let caller_session = caller.session().expect("the caller keeps a session");
        let listener_session = wait_for_session(&listener, Duration::from_secs(10), "the listener");

        // Two links from different families mean the caller kept a link the listener did not
        // install. The one the caller keeps must be the one the listener answers on.
        assert_eq!(
            caller_session.metrics().is_ipv6,
            listener_session.metrics().is_ipv6,
            "round {round}: the caller kept the {} family link while the listener installed the {} one",
            if caller_session.metrics().is_ipv6 { "IPv6" } else { "IPv4" },
            if listener_session.metrics().is_ipv6 { "IPv6" } else { "IPv4" },
        );

        // The decisive one: application bytes must travel between the two sessions the two ends
        // each believe they hold.
        let ping = format!("ping-{round}").into_bytes();
        caller_session.send(&ping).expect("send on the caller's session");
        let heard = listener_session.recv(Duration::from_secs(3)).expect("listener recv");
        assert_eq!(
            heard.as_deref(),
            Some(ping.as_slice()),
            "round {round}: the caller's session is not the listener's session, so no application byte arrives"
        );
        let pong = format!("pong-{round}").into_bytes();
        listener_session.send(&pong).expect("send on the listener's session");
        let answered = caller_session.recv(Duration::from_secs(3)).expect("caller recv");
        assert_eq!(answered.as_deref(), Some(pong.as_slice()), "round {round}: reply lost");

        // End the session for real and wait until the listener has retired it and re-armed: the
        // next round exercises exactly the reconnect path the agent's host runs.
        drop(caller_session);
        caller.stop();
        drop(caller);
        wait_until(
            || listener.state() == LinkState::Punching,
            Duration::from_secs(10),
            "the listener to retire the dropped session and re-arm",
        );
        drop(listener_session);
        // Give both re-armed family threads a moment to bind before the next caller probes.
        std::thread::sleep(Duration::from_millis(100));
    }

    listener.stop();
}
