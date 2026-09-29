//! The plugin registry: the only part of the engine that is not itself a plugin.
//!
//! Everything that *does* something — finding candidates, probing, classifying a network — arrives
//! as a plugin (blueprint §4). What remains here is the part that cannot be a plugin without the
//! system becoming incoherent: deciding which plugins run, running them concurrently, and keeping
//! score so that ineffective ones get retired.
//!
//! ## Why the score-keeping is the point
//!
//! The blueprint's promise is that the direct-connection rate "keeps climbing, keeps evolving" —
//! installable new techniques, removable dead ones. A registry that only loads plugins gives you
//! the first half and none of the second: a technique that stopped working on a given network would
//! keep being tried on every connection, costing time on every attempt, forever. So the registry
//! records outcomes and takes repeated failure as evidence.
//!
//! The counting is deliberately conservative, in three ways that are each a defence against
//! retiring something that works:
//!
//! - **Consecutive, not total.** A technique that works sometimes is conditional, not broken.
//!   Retiring on a total-failure ratio would remove exactly the plugins written for difficult
//!   networks — the ones the project most needs.
//! - **A fresh plugin is never disabled.** Zero samples is not evidence. Disabling on no history
//!   is how a plugin system quietly stops evolving: every new technique retires itself before its
//!   first attempt.
//! - **Plugin errors weigh the same as network failures here, but are labelled differently** —
//!   [`FailureReason::PluginError`] exists so that a future policy can react faster to a bug than
//!   to a hostile network, and so that whoever reads the diagnostics can tell which they have.

use nearlink_plugin_abi::{
    FailureReason, Health, NetworkEnvironment, PluginId, PluginKind, PluginOutput, PunchContext,
    PunchPlugin, PunchResult,
};
use nearlink_strategy::{now_iso8601, Outcome, RecordStore, StrategyParams};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A plugin and what is known about it.
struct Entry {
    plugin: Arc<dyn PunchPlugin>,
    health: Health,
    /// Set when an operator disables it, as distinct from the automatic retirement below.
    disabled_by_operator: bool,
}

/// Holds the plugins and their track records.
#[derive(Default)]
pub struct PluginRegistry {
    entries: Mutex<Vec<Entry>>,
    /// Outcomes that outlive the process, keyed by environment.
    ///
    /// Shared with whoever provided it — the `records` plugin provides the same store as a service,
    /// so a diagnosis can read it while a connection is writing to it. Optional and attached rather
    /// than required: a registry built for a test or a tool needs no writable directory, and absent
    /// means "this build keeps no durable record", which is a legitimate composition, not a
    /// degraded one.
    records: Mutex<Option<Arc<Mutex<RecordStore>>>>,
}

impl PluginRegistry {
    /// Creates an empty registry.
    ///
    /// Empty, not pre-populated: even the built-in UDP punch arrives through
    /// [`PluginRegistry::register`], like any other technique. A registry that special-cased its
    /// own plugins would make "everything is a plugin" a description of the call sites rather than
    /// of the architecture — which is the failure mode the blueprint warns about.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a plugin.
    pub fn register(&self, plugin: Arc<dyn PunchPlugin>) {
        self.entries.lock().unwrap().push(Entry {
            plugin,
            health: Health::default(),
            disabled_by_operator: false,
        });
    }

    /// The punchers that should currently be tried.
    ///
    /// Filters by kind, so a fingerprint plugin is never asked to punch — and, more importantly,
    /// so that a fingerprint plugin's failures cannot get a *punch* plugin disabled. Attributing
    /// failure to the wrong plugin is how a working technique disappears.
    pub fn active_punchers(&self) -> Vec<Arc<dyn PunchPlugin>> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.plugin.kind() == PluginKind::Puncher)
            .filter(|e| !e.disabled_by_operator && !e.health.is_disabled())
            .map(|e| e.plugin.clone())
            .collect()
    }

    /// The punchers to race **on this network**, with this deployment's retirement rule.
    ///
    /// Two things this does that [`PluginRegistry::active_punchers`] cannot. It asks each plugin
    /// [`PunchPlugin::fingerprint`] and drops the ones that answer "not for me here" — the
    /// declaration the ABI calls the *normal* answer for most plugins most of the time, and which
    /// until now nothing acted on. And it counts consecutive failures against the configured
    /// threshold rather than the ABI's default, because how many failures mean "dead here" is a
    /// property of the network, not of the interface.
    ///
    /// Both are what makes the registry's decisions *about an environment* rather than about a
    /// plugin in the abstract: an IPv6-only technique on an IPv4-only network declines instead of
    /// failing, and stops accumulating a record that would have retired it everywhere.
    pub fn select_punchers(
        &self,
        env: &NetworkEnvironment,
        params: &StrategyParams,
    ) -> Vec<Arc<dyn PunchPlugin>> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.plugin.kind() == PluginKind::Puncher)
            .filter(|e| {
                !e.disabled_by_operator
                    && e.health.consecutive_failures < params.failures_before_disable
            })
            .filter(|e| {
                // `NotApplicable` and `Unsupported` both mean "do not try me here"; only a plugin
                // that says it is willing is raced.
                matches!(e.plugin.fingerprint(env), PluginOutput::Produced(()))
            })
            .map(|e| e.plugin.clone())
            .collect()
    }

    /// Attaches the durable record store.
    ///
    /// Separate from construction because a registry does not own a filesystem: the plugin that
    /// knows where the product keeps its files provides the store, and a composition that mounts no
    /// such plugin leaves the registry with its in-process score alone.
    pub fn attach_records(&self, store: Arc<Mutex<RecordStore>>) {
        *self.records.lock().unwrap() = Some(store);
    }

    /// A copy of the durable records, for diagnostics.
    pub fn records(&self) -> Option<RecordStore> {
        self.records.lock().unwrap().as_ref().map(|store| store.lock().unwrap().clone())
    }

    /// Takes a plugin out of the registry.
    ///
    /// The inverse of [`PluginRegistry::register`], and not the same thing as
    /// [`PluginRegistry::disable`]: disabling leaves the technique loaded with its record and its
    /// name, which is what an operator wants for "not on this network". Unregistering removes it,
    /// which is what unmounting a plugin must do — otherwise the contribution outlives the thing
    /// that made it and is invisible to every later decision about the composition.
    pub fn unregister(&self, id: &PluginId) -> bool {
        let mut entries = self.entries.lock().unwrap();
        match entries.iter().position(|entry| entry.plugin.id() == *id) {
            Some(position) => {
                entries.remove(position);
                true
            }
            None => false,
        }
    }

    /// Records an outcome against a plugin, in a durable store when one is attached.
    ///
    /// Both records are kept, and they answer different questions: the in-process one says "is this
    /// technique working right now", the durable one says "how has this technique fared on this kind
    /// of network, over every run this machine has ever done".
    pub fn note(&self, env: &NetworkEnvironment, id: &PluginId, outcome: Outcome, elapsed: Option<Duration>) {
        let store = self.records.lock().unwrap().clone();
        if let Some(store) = store {
            store.lock().unwrap().note(env, id, outcome, elapsed, &now_iso8601());
        }
    }

    /// Asks every candidate-source plugin where the peer might be, and merges the answers.
    ///
    /// Duplicates are removed but order is preserved: order is a hint about which to try first, and
    /// re-sorting here would throw away the one thing a plugin knows better than the registry —
    /// which of the addresses it produced is most likely to work.
    pub fn collect_candidates(&self, env: &NetworkEnvironment) -> Vec<SocketAddr> {
        let plugins: Vec<Arc<dyn PunchPlugin>> = self
            .entries
            .lock()
            .unwrap()
            .iter()
            .filter(|e| !e.disabled_by_operator && !e.health.is_disabled())
            .map(|e| e.plugin.clone())
            .collect();

        let mut merged: Vec<SocketAddr> = Vec::new();
        for plugin in plugins {
            for candidate in plugin.candidates(env) {
                if !merged.contains(&candidate.addr) {
                    merged.push(candidate.addr);
                }
            }
        }
        merged
    }

    /// Runs one plugin's punch and records the outcome.
    ///
    /// Returns the working address if the attempt succeeded. Blocks for at most `budget`, because
    /// the budget is part of the ABI contract — a plugin that ignores it leaks a thread per
    /// attempt, which is why the caller drives plugins concurrently rather than sequentially.
    pub fn run_punch(
        &self,
        plugin: &Arc<dyn PunchPlugin>,
        ctx: &PunchContext<'_>,
    ) -> Option<SocketAddr> {
        let started = std::time::Instant::now();
        let outcome = plugin.punch(ctx);
        match outcome {
            PluginOutput::Produced(addr) => {
                self.record_success(&plugin.id());
                plugin.on_success(&PunchResult {
                    plugin: plugin.id(),
                    working_candidate: Some(addr),
                    elapsed: started.elapsed(),
                });
                Some(addr)
            }
            PluginOutput::Declined(reason) => {
                // `Unsupported` is a mismatch, not a failure: the plugin was honest about not
                // being applicable, and charging it would let an IPv6-only technique be retired
                // by an IPv4-only network.
                if reason != FailureReason::Unsupported {
                    self.record_failure(&plugin.id());
                }
                plugin.on_failure(reason);
                None
            }
            PluginOutput::NotApplicable => {
                plugin.on_failure(FailureReason::Unsupported);
                None
            }
        }
    }

    /// Records a success.
    pub fn record_success(&self, id: &PluginId) {
        if let Some(entry) = self.entries.lock().unwrap().iter_mut().find(|e| e.plugin.id() == *id) {
            entry.health.record(true);
        }
    }

    /// Records a failure.
    pub fn record_failure(&self, id: &PluginId) {
        if let Some(entry) = self.entries.lock().unwrap().iter_mut().find(|e| e.plugin.id() == *id) {
            entry.health.record(false);
        }
    }

    /// Takes a plugin out of rotation by hand.
    ///
    /// Exists because automatic retirement is a heuristic, and a heuristic without an override is
    /// a trap: an operator who knows a technique is counterproductive on their network should not
    /// have to wait for twelve failures to prove it.
    pub fn disable(&self, id: &PluginId) -> bool {
        match self.entries.lock().unwrap().iter_mut().find(|e| e.plugin.id() == *id) {
            Some(entry) => {
                entry.disabled_by_operator = true;
                true
            }
            None => false,
        }
    }

    /// Puts an operator-disabled plugin back into rotation, clearing its failure count.
    ///
    /// Clearing the count is deliberate: an operator who has just fixed or re-enabled something
    /// wants it tried, not immediately re-retired by a stale record.
    pub fn enable(&self, id: &PluginId) -> bool {
        match self.entries.lock().unwrap().iter_mut().find(|e| e.plugin.id() == *id) {
            Some(entry) => {
                entry.disabled_by_operator = false;
                entry.health = Health::default();
                true
            }
            None => false,
        }
    }

    /// A snapshot for diagnostics and reporting: what is loaded, how it has fared, what is inert.
    pub fn snapshot(&self) -> Vec<PluginReport> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| PluginReport {
                id: e.plugin.id(),
                kind: e.plugin.kind(),
                health: e.health.clone(),
                active: !e.disabled_by_operator && !e.health.is_disabled(),
                disabled_by_operator: e.disabled_by_operator,
            })
            .collect()
    }
}

/// What the registry knows about one plugin.
#[derive(Debug, Clone)]
pub struct PluginReport {
    /// Its identity.
    pub id: PluginId,
    /// What it contributes.
    pub kind: PluginKind,
    /// Its record.
    pub health: Health,
    /// Whether its own record leaves it in rotation.
    ///
    /// Not the same as "will be tried on the next attempt": whether it is tried also depends on the
    /// network, because a technique may decline an environment it was not written for. This field is
    /// about the technique's own history, and [`PluginRegistry::select_punchers`] is what combines it
    /// with the environment.
    pub active: bool,
    /// Whether it was taken out of rotation by hand rather than by its own record.
    pub disabled_by_operator: bool,
}

/// Runs every active puncher concurrently and returns the first working address.
///
/// Concurrency here is the whole reason plugin failure is affordable. A sequential sweep pays for
/// every dead technique in wall-clock time, so adding a plugin would slow connections down —
/// which is precisely the argument that would kill a plugin system in practice. Run together, a
/// plugin that does not work costs nothing but a thread.
///
/// First success wins rather than "best after all finish": the product's connection-time budget is
/// a red line (`规格书` §4.2, P50 ≤ 2 s), and waiting to collect every technique's verdict would
/// spend the whole budget learning which one is fastest instead of using one.
///
/// ## One socket, shared by every plugin
///
/// The caller supplies the socket and every plugin works through a handle onto it. This is not an
/// implementation detail: **a punch opens a NAT mapping that is bound to the local port**, so a
/// technique that succeeded on its own private socket would have opened a hole that the handshake
/// — running on a different socket, a different port — cannot use. The attempt would appear to
/// succeed and then fail to connect, which is among the most confusing failures a NAT traversal
/// stack can produce.
///
/// It also means the allow-list handed to each plugin covers the same set of destinations, so no
/// plugin can widen the other's reach.
pub fn race_punchers(
    registry: &PluginRegistry,
    params: &StrategyParams,
    env: &NetworkEnvironment,
    socket: &std::net::UdpSocket,
    peer_candidates: &[SocketAddr],
    session: nearlink_protocol::SessionId,
    budget: Duration,
) -> Option<SocketAddr> {
    let punchers = registry.select_punchers(env, params);
    if punchers.is_empty() || peer_candidates.is_empty() {
        return None;
    }

    let allowed: Vec<SocketAddr> = peer_candidates.to_vec();
    let candidates_as_protocol: Vec<nearlink_protocol::Candidate> = peer_candidates
        .iter()
        .map(|addr| nearlink_protocol::Candidate { addr: *addr })
        .collect();

    let (tx, rx) = std::sync::mpsc::channel();
    let started = std::time::Instant::now();
    let punch_interval = params.punch_interval();

    for plugin in punchers {
        let tx = tx.clone();
        let allowed = allowed.clone();
        let candidates_as_protocol = candidates_as_protocol.clone();
        // A handle onto *the* socket, never a new one — see the note above about NAT mappings.
        let Ok(handle) = socket.try_clone() else { continue };
        std::thread::spawn(move || {
            let punch_socket = nearlink_plugin_abi::PunchSocket::new(handle, allowed);
            let ctx = PunchContext {
                socket: &punch_socket,
                peer_candidates: &candidates_as_protocol,
                budget,
                punch_interval,
                session,
            };
            let outcome = plugin.punch(&ctx);
            let _ = tx.send((plugin.id(), outcome, started.elapsed()));
        });
    }
    drop(tx);

    // Wait until someone succeeds or the budget runs out — and record every verdict that arrives,
    // including the losers', because a technique that fails here is the evidence the registry
    // needs to retire it.
    let deadline = std::time::Instant::now() + budget;
    let mut winner = None;
    loop {
        let received = match winner {
            // Once a path exists the attempt is over, but a verdict that is *already waiting* is
            // still worth keeping: it costs nothing to take, and dropping it would bias the record
            // towards the techniques that happen to be fast, since those are the ones whose verdicts
            // are in the queue before the winner is decided.
            Some(_) => rx.try_recv().ok(),
            None => rx
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .ok(),
        };
        let Some((id, outcome, elapsed)) = received else {
            if winner.is_some() {
                break;
            }
            // Nothing more will arrive before the deadline: every sender is gone.
            break;
        };
        match outcome {
            PluginOutput::Produced(addr) => {
                registry.record_success(&id);
                registry.note(env, &id, Outcome::Success, Some(elapsed));
                if winner.is_none() {
                    eprintln!("nearlink: {id} opened a path to {addr} in {elapsed:?}");
                    winner = Some(addr);
                }
            }
            PluginOutput::Declined(reason) => {
                eprintln!("nearlink: {id} declined after {elapsed:?}: {reason:?}");
                if reason != FailureReason::Unsupported {
                    registry.record_failure(&id);
                    registry.note(env, &id, Outcome::Failure, Some(elapsed));
                }
            }
            PluginOutput::NotApplicable => {}
        }
    }
    winner
}

#[cfg(test)]
mod tests {
    use super::*;
    use nearlink_plugin_abi::PluginId;

    /// A plugin that always succeeds, for testing the registry rather than a network.
    struct AlwaysWins(&'static str);

    impl PunchPlugin for AlwaysWins {
        fn id(&self) -> PluginId {
            PluginId::new(self.0, "1.0.0")
        }
        fn kind(&self) -> PluginKind {
            PluginKind::Puncher
        }
        fn punch(&self, ctx: &PunchContext<'_>) -> PluginOutput<SocketAddr> {
            PluginOutput::Produced(ctx.peer_candidates[0].addr)
        }
    }

    /// A plugin that always declines as unsupported.
    struct NotForThisNetwork;

    impl PunchPlugin for NotForThisNetwork {
        fn id(&self) -> PluginId {
            PluginId::new("ipv6-only", "1.0.0")
        }
        fn kind(&self) -> PluginKind {
            PluginKind::Puncher
        }
        fn punch(&self, _ctx: &PunchContext<'_>) -> PluginOutput<SocketAddr> {
            PluginOutput::Declined(FailureReason::Unsupported)
        }
    }

    /// A plugin that fails because it is broken.
    struct Broken;

    impl PunchPlugin for Broken {
        fn id(&self) -> PluginId {
            PluginId::new("broken", "0.1.0")
        }
        fn kind(&self) -> PluginKind {
            PluginKind::Puncher
        }
        fn punch(&self, _ctx: &PunchContext<'_>) -> PluginOutput<SocketAddr> {
            PluginOutput::Declined(FailureReason::PluginError)
        }
    }

    fn registry_with(plugins: Vec<Arc<dyn PunchPlugin>>) -> PluginRegistry {
        let registry = PluginRegistry::new();
        for p in plugins {
            registry.register(p);
        }
        registry
    }

    fn race(registry: &PluginRegistry) -> Option<SocketAddr> {
        let addr: SocketAddr = "127.0.0.1:21118".parse().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        race_punchers(
            registry,
            &StrategyParams::default(),
            &NetworkEnvironment::default(),
            &socket,
            &[addr],
            nearlink_protocol::SessionId::random(),
            Duration::from_millis(500),
        )
    }

    #[test]
    fn an_empty_registry_produces_no_path_rather_than_a_panic() {
        // A build with no plugins must fail honestly, not crash: the architecture says everything
        // is a plugin, and "no plugins" is a configuration, not an impossible state.
        assert!(race(&PluginRegistry::new()).is_none());
    }

    #[test]
    fn a_working_plugin_wins_the_race() {
        let registry = registry_with(vec![Arc::new(AlwaysWins("udp-punch"))]);
        assert_eq!(race(&registry), Some("127.0.0.1:21118".parse().unwrap()));
        assert_eq!(registry.snapshot()[0].health.successes, 1);
    }

    #[test]
    fn an_unsupported_plugin_is_not_charged_with_a_failure() {
        // Declining because the environment is wrong is not the plugin failing. Charging it would
        // let an IPv4-only network retire an IPv6-only technique — removing the plugins written for
        // the hard cases first.
        let registry = registry_with(vec![Arc::new(NotForThisNetwork)]);
        assert!(race(&registry).is_none());
        let report = &registry.snapshot()[0];
        assert_eq!(report.health.failures, 0, "a mismatch must not count as a failure");
        assert!(report.active, "and must not disable the plugin");
    }

    #[test]
    fn a_broken_plugin_accumulates_failures_and_gets_retired() {
        let registry = registry_with(vec![Arc::new(Broken)]);
        for _ in 0..nearlink_plugin_abi::FAILURES_BEFORE_DISABLE {
            race(&registry);
        }
        let report = &registry.snapshot()[0];
        assert!(report.health.is_disabled(), "a repeatedly failing plugin must leave rotation");
        assert!(!report.active);
        // And once retired, it is not consulted again.
        assert!(registry.active_punchers().is_empty());
    }

    #[test]
    fn a_success_clears_the_failure_streak() {
        let registry = registry_with(vec![Arc::new(AlwaysWins("sometimes"))]);
        let id = PluginId::new("sometimes", "1.0.0");
        for _ in 0..5 {
            registry.record_failure(&id);
        }
        registry.record_success(&id);
        let report = &registry.snapshot()[0];
        assert_eq!(report.health.consecutive_failures, 0);
        assert!(report.active, "a technique that works sometimes is conditional, not broken");
    }

    #[test]
    fn an_operator_can_retire_and_restore_a_plugin() {
        let registry = registry_with(vec![Arc::new(AlwaysWins("udp-punch"))]);
        let id = PluginId::new("udp-punch", "1.0.0");
        assert!(registry.disable(&id));
        assert!(registry.active_punchers().is_empty());
        assert!(registry.snapshot()[0].disabled_by_operator);

        assert!(registry.enable(&id));
        assert_eq!(registry.active_punchers().len(), 1);
        assert!(!registry.snapshot()[0].disabled_by_operator);
        // Re-enabling clears the record, so the plugin is tried rather than instantly re-retired.
        assert_eq!(registry.snapshot()[0].health.failures, 0);
    }

    #[test]
    fn only_punchers_are_asked_to_punch() {
        // A candidate-source plugin that fails must not be able to get a punch plugin disabled —
        // attributing failure to the wrong plugin is how a working technique disappears.
        struct SourceOnly;
        impl PunchPlugin for SourceOnly {
            fn id(&self) -> PluginId {
                PluginId::new("route-probe", "1.0.0")
            }
            fn kind(&self) -> PluginKind {
                PluginKind::CandidateSource
            }
            fn candidates(&self, _env: &NetworkEnvironment) -> Vec<nearlink_protocol::Candidate> {
                vec![nearlink_protocol::Candidate { addr: "127.0.0.1:1".parse().unwrap() }]
            }
            fn punch(&self, _ctx: &PunchContext<'_>) -> PluginOutput<SocketAddr> {
                panic!("a candidate source must never be asked to punch")
            }
        }

        let registry = registry_with(vec![Arc::new(SourceOnly), Arc::new(AlwaysWins("udp-punch"))]);
        assert_eq!(registry.active_punchers().len(), 1, "only the puncher runs");
        let merged = registry.collect_candidates(&NetworkEnvironment::default());
        assert_eq!(merged, vec!["127.0.0.1:1".parse().unwrap()]);
    }

    #[test]
    fn candidate_lists_are_merged_without_duplicates_and_in_order() {
        struct Fixed(&'static str, &'static str);
        impl PunchPlugin for Fixed {
            fn id(&self) -> PluginId {
                PluginId::new(self.0, "1.0.0")
            }
            fn kind(&self) -> PluginKind {
                PluginKind::CandidateSource
            }
            fn candidates(&self, _env: &NetworkEnvironment) -> Vec<nearlink_protocol::Candidate> {
                vec![nearlink_protocol::Candidate { addr: self.1.parse().unwrap() }]
            }
            fn punch(&self, _ctx: &PunchContext<'_>) -> PluginOutput<SocketAddr> {
                PluginOutput::NotApplicable
            }
        }

        let registry = registry_with(vec![
            Arc::new(Fixed("a", "127.0.0.1:1")),
            Arc::new(Fixed("b", "127.0.0.1:2")),
            Arc::new(Fixed("a-again", "127.0.0.1:1")),
        ]);
        let merged = registry.collect_candidates(&NetworkEnvironment::default());
        assert_eq!(merged.len(), 2, "duplicates are dropped");
        assert_eq!(merged[0], "127.0.0.1:1".parse().unwrap(), "order is a hint, not re-sorted away");
    }

    /// A technique that says, before being asked to try, that this network is not for it.
    struct RefusesThisNetwork;

    impl PunchPlugin for RefusesThisNetwork {
        fn id(&self) -> PluginId {
            PluginId::new("ipv6-only", "2.0.0")
        }
        fn kind(&self) -> PluginKind {
            PluginKind::Puncher
        }
        fn fingerprint(&self, _env: &NetworkEnvironment) -> PluginOutput<()> {
            PluginOutput::NotApplicable
        }
        fn punch(&self, _ctx: &PunchContext<'_>) -> PluginOutput<SocketAddr> {
            panic!("a technique that declined this environment must not be raced in it")
        }
    }

    #[test]
    fn a_technique_that_declines_this_network_is_not_raced_in_it() {
        // The ABI's fingerprint is documented as the *normal* answer for most plugins most of the
        // time. Until the registry acted on it, a technique written for one kind of network was
        // raced on every kind — and collected the failures.
        let registry =
            registry_with(vec![Arc::new(RefusesThisNetwork), Arc::new(AlwaysWins("udp-punch"))]);
        let raced = registry.select_punchers(&NetworkEnvironment::default(), &StrategyParams::default());
        assert_eq!(raced.len(), 1, "only the technique that is willing is raced");

        let outcome = race(&registry);
        assert_eq!(outcome, Some("127.0.0.1:21118".parse().unwrap()));
        let declined = registry
            .snapshot()
            .into_iter()
            .find(|report| report.id.name == "ipv6-only")
            .expect("it is still registered");
        assert_eq!(declined.health.failures, 0, "declining a network is not failing at it");
    }

    #[test]
    fn an_outcome_is_written_to_the_durable_record_keyed_by_environment() {
        // The half of the loop that has to survive the process: "the second time on this machine".
        let dir = std::env::temp_dir().join("nearlink-registry-record-test");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("records.json");

        let registry = registry_with(vec![Arc::new(AlwaysWins("udp-punch"))]);
        registry.attach_records(std::sync::Arc::new(std::sync::Mutex::new(RecordStore::at(&path))));
        let env = NetworkEnvironment { isp: Some("some-isp".into()), ..Default::default() };
        let addr: SocketAddr = "127.0.0.1:21118".parse().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        race_punchers(
            &registry,
            &StrategyParams::default(),
            &env,
            &socket,
            &[addr],
            nearlink_protocol::SessionId::random(),
            Duration::from_millis(500),
        );

        let key = nearlink_strategy::environment_key(&env);
        let id = PluginId::new("udp-punch", "1.0.0");
        assert_eq!(registry.records().unwrap().health(&key, &id).unwrap().successes, 1);

        let reloaded = RecordStore::load(&path);
        assert_eq!(
            reloaded.health(&key, &id).unwrap().successes,
            1,
            "and it is on disk, so the next process starts from what this one learned"
        );
    }

    #[test]
    fn the_retirement_threshold_is_the_deployments_choice_not_the_interfaces() {
        // Twelve is a judgement about a network. An operator whose carrier flaps in the evening may
        // legitimately want more patience, and that is a fact about their network, not about the ABI.
        let registry = registry_with(vec![Arc::new(Broken)]);
        let env = NetworkEnvironment::default();
        for _ in 0..2 {
            race(&registry);
        }
        let strict = StrategyParams { failures_before_disable: 2, ..StrategyParams::default() };
        assert!(
            registry.select_punchers(&env, &strict).is_empty(),
            "under a two-failure rule it is already out"
        );
        let patient = StrategyParams::default();
        assert_eq!(
            registry.select_punchers(&env, &patient).len(),
            1,
            "and under the default rule it is still being tried"
        );
    }
}
