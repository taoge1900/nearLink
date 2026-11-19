//! Staged rollouts: canary first, then waves, stop at the first bad gate.
//!
//! ## Why the staging lives in the fleet layer
//!
//! Requirement 10 asks for one agent to improve nearDesk and push the result to its own group of
//! machines. The hard part is not moving bytes — the file domain does that — it is
//! **not bricking the group**: an agent that upgrades ten machines at once has no evidence
//! until ten machines are broken.
//!
//! The policy is therefore mechanical and lives here, next to [`crate::hub`]:
//!
//! 1. the **canary** group goes first;
//! 2. every canary machine must both *install* and then *reported healthy on the new version*;
//!    an install that succeeds but whose process comes back on the old version is a failure, not
//!    a success;
//! 3. only then do the waves run, in order;
//! 4. the first failed gate stops the rollout — later waves are recorded as *not attempted*,
//!    which is what lets a human or an agent tell "we stopped" apart from "we never got there".
//!
//! What is deliberately *not* here: signing, manifest verification, swapping files, rollback.
//! Those belong to the update subsystem (`nearDesk/libs/neardesk-update`) and are reached through
//! [`Deployer`]. This module only decides **when it is safe to ask the next group** — and that
//! decision is the same whether the deployer is real or a test double.
//!
//! ## The result is a report, not a boolean
//!
//! Same reason as the fan-out matrix: "the rollout failed" is not actionable. A row carries the
//! installed version *and* the version actually running, so "installed 1.5.33 but still running
//! 1.5.32" — a helper that never completed its swap — is visible instead of hidden behind
//! `ok: true`.

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// What a machine did with the artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployOutcome {
    /// The artifact was accepted (staged, activated, or hot-swapped — the deployer decides which).
    Installed {
        /// The version that was installed.
        version: String,
    },
    /// Nothing was installed on this machine.
    Failed {
        /// Why, as the deployer saw it.
        reason: String,
    },
}

/// What the machine reports about itself afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthOutcome {
    /// Running the new version.
    Healthy {
        /// The version the process reports, not the one on disk.
        version: String,
    },
    /// Not healthy, or healthy but still running something else.
    Unhealthy {
        /// Why, including the version actually running when it is known.
        reason: String,
    },
}

/// One machine's operations, as this layer needs them.
///
/// Implementations are expected to be idempotent per peer: a rollout retried after a partial
/// failure re-issues the same deploy for machines that have not confirmed, and the update
/// subsystem's sequence numbers already make a repeated install a no-op.
pub trait Deployer: Send + Sync {
    /// Asks a machine to install the artifact.
    fn deploy(&self, peer: &str) -> DeployOutcome;
    /// Asks a machine what it is running.
    fn verify(&self, peer: &str) -> HealthOutcome;
}

/// Which group a report row came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The canary group.
    Canary,
    /// Wave `n`, zero-based, in plan order.
    Wave(usize),
}

impl Stage {
    /// Stable label for logs and JSON.
    pub fn label(&self) -> String {
        match self {
            Stage::Canary => "canary".to_string(),
            Stage::Wave(index) => format!("wave-{index}"),
        }
    }
}

/// One machine's row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// The peer name as the plan wrote it.
    pub peer: String,
    /// Install result.
    pub deploy: DeployOutcome,
    /// Health result; `None` when the deploy failed and verification was not applicable.
    pub health: Option<HealthOutcome>,
    /// Wall time for this machine.
    pub elapsed_ms: u64,
}

impl Attempt {
    /// Whether this machine is fully on the new version.
    ///
    /// Both conditions are required. An install without a healthy report is not success.
    pub fn is_ok(&self) -> bool {
        matches!(self.deploy, DeployOutcome::Installed { .. })
            && matches!(self.health, Some(HealthOutcome::Healthy { .. }))
    }

    /// Machine-readable row.
    pub fn to_json(&self) -> Value {
        let mut row = json!({
            "peer": self.peer,
            "status": if self.is_ok() { "ok" } else { "failed" },
            "elapsed_ms": self.elapsed_ms,
        });
        match &self.deploy {
            DeployOutcome::Installed { version } => row["installed"] = json!(version),
            DeployOutcome::Failed { reason } => {
                row["deploy_error"] = json!(reason);
                return row;
            }
        }
        match &self.health {
            Some(HealthOutcome::Healthy { version }) => row["running"] = json!(version),
            Some(HealthOutcome::Unhealthy { reason }) => {
                row["health_error"] = json!(reason);
            }
            None => {
                row["health_error"] = json!("not verified");
            }
        }
        row
    }
}

/// Rows for one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageReport {
    /// Which group.
    pub stage: Stage,
    /// One row per peer in the group, in plan order.
    pub attempts: Vec<Attempt>,
}

impl StageReport {
    /// Whether every machine in this group is fully on the new version.
    pub fn passed(&self) -> bool {
        self.attempts.iter().all(Attempt::is_ok)
    }
}

/// The whole rollout's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloutReport {
    /// Groups that were actually run, in order.
    pub stages: Vec<StageReport>,
    /// The group whose failure stopped the rollout, if any.
    pub stopped_at: Option<Stage>,
    /// Peers the plan listed but the rollout never reached.
    pub not_attempted: Vec<String>,
}

impl RolloutReport {
    /// Every row that was produced.
    pub fn attempts(&self) -> Vec<&Attempt> {
        self.stages
            .iter()
            .flat_map(|stage| stage.attempts.iter())
            .collect()
    }

    /// Machines fully on the new version.
    pub fn succeeded(&self) -> Vec<&Attempt> {
        self.attempts().into_iter().filter(|a| a.is_ok()).collect()
    }

    /// Machines that were tried and did not finish.
    pub fn failed(&self) -> Vec<&Attempt> {
        self.attempts().into_iter().filter(|a| !a.is_ok()).collect()
    }

    /// Whether the rollout completed every group.
    pub fn completed(&self) -> bool {
        self.stopped_at.is_none() && self.not_attempted.is_empty()
    }

    /// Machine-readable form: the summary an agent reads first, then the rows.
    pub fn to_json(&self) -> Value {
        json!({
            "completed": self.completed(),
            "stopped_at": self.stopped_at.map(|stage| stage.label()),
            "attempted": self.attempts().len(),
            "succeeded": self.succeeded().len(),
            "failed": self.failed().len(),
            "not_attempted": self.not_attempted,
            "stages": self.stages.iter().map(|stage| json!({
                "stage": stage.stage.label(),
                "passed": stage.passed(),
                "rows": stage.attempts.iter().map(Attempt::to_json).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })
    }
}

/// A rollout plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Machines that go first. Usually one.
    pub canary: Vec<String>,
    /// Groups that go after the canary, in order.
    pub waves: Vec<Vec<String>>,
}

impl Plan {
    /// An empty plan.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the canary group.
    pub fn canary(mut self, peers: Vec<String>) -> Self {
        self.canary = peers;
        self
    }

    /// Appends a wave.
    pub fn wave(mut self, peers: Vec<String>) -> Self {
        self.waves.push(peers);
        self
    }

    /// Every peer in the plan, in the order it would be reached (canary first).
    pub fn peers(&self) -> Vec<String> {
        self.canary
            .iter()
            .chain(self.waves.iter().flatten())
            .cloned()
            .collect()
    }
}

/// Runs a plan against a deployer.
pub struct Rollout {
    deployer: Arc<dyn Deployer>,
    concurrency: usize,
}

impl Rollout {
    /// A rollout that contacts one machine at a time.
    pub fn new(deployer: Arc<dyn Deployer>) -> Self {
        Self {
            deployer,
            concurrency: 1,
        }
    }

    /// Contacts up to `concurrency` machines of one group at once.
    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.max(1);
        self
    }

    /// Runs the plan.
    pub fn run(&self, plan: &Plan) -> RolloutReport {
        let mut stages = Vec::new();
        let mut stopped_at = None;

        if !plan.canary.is_empty() {
            let report = self.run_stage(Stage::Canary, &plan.canary);
            let passed = report.passed();
            stages.push(report);
            if !passed {
                stopped_at = Some(Stage::Canary);
            }
        }

        if stopped_at.is_none() {
            for (index, wave) in plan.waves.iter().enumerate() {
                if wave.is_empty() {
                    continue;
                }
                let report = self.run_stage(Stage::Wave(index), wave);
                let passed = report.passed();
                stages.push(report);
                if !passed {
                    stopped_at = Some(Stage::Wave(index));
                    break;
                }
            }
        }

        let not_attempted = match stopped_at {
            None => Vec::new(),
            Some(Stage::Canary) => plan.waves.iter().flatten().cloned().collect(),
            Some(Stage::Wave(index)) => plan.waves[index + 1..]
                .iter()
                .flatten()
                .cloned()
                .collect(),
        };

        RolloutReport {
            stages,
            stopped_at,
            not_attempted,
        }
    }

    fn run_stage(&self, stage: Stage, peers: &[String]) -> StageReport {
        let queue = Mutex::new(VecDeque::from(peers.to_vec()));
        let collected = Mutex::new(Vec::with_capacity(peers.len()));
        let workers = usize::min(self.concurrency, peers.len().max(1));

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let next = {
                        let mut queue = queue.lock().unwrap_or_else(|e| e.into_inner());
                        queue.pop_front()
                    };
                    let Some(peer) = next else {
                        break;
                    };
                    let attempt = self.attempt(&peer);
                    collected
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(attempt);
                });
            }
        });

        let mut attempts = collected.into_inner().unwrap_or_else(|e| e.into_inner());
        attempts.sort_by_key(|attempt: &Attempt| {
            peers
                .iter()
                .position(|peer| peer == &attempt.peer)
                .unwrap_or(usize::MAX)
        });
        StageReport { stage, attempts }
    }

    fn attempt(&self, peer: &str) -> Attempt {
        let started = Instant::now();
        let deploy = self.deployer.deploy(peer);
        // Verification only makes sense after an install: asking "what are you running" of a
        // machine that was never touched would report the old healthy version and look like
        // success.
        let health = match &deploy {
            DeployOutcome::Installed { .. } => Some(self.deployer.verify(peer)),
            DeployOutcome::Failed { .. } => None,
        };
        Attempt {
            peer: peer.to_string(),
            deploy,
            health,
            elapsed_ms: started.elapsed().as_millis() as u64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type DeployFn = Box<dyn Fn(&str) -> DeployOutcome + Send + Sync>;
    type VerifyFn = Box<dyn Fn(&str) -> HealthOutcome + Send + Sync>;

    struct Scripted {
        deploy: DeployFn,
        verify: VerifyFn,
        deployed: Mutex<Vec<String>>,
        verified: Mutex<Vec<String>>,
    }

    impl Deployer for Scripted {
        fn deploy(&self, peer: &str) -> DeployOutcome {
            self.deployed.lock().unwrap().push(peer.to_string());
            (self.deploy)(peer)
        }

        fn verify(&self, peer: &str) -> HealthOutcome {
            self.verified.lock().unwrap().push(peer.to_string());
            (self.verify)(peer)
        }
    }

    fn scripted(
        deploy: impl Fn(&str) -> DeployOutcome + Send + Sync + 'static,
        verify: impl Fn(&str) -> HealthOutcome + Send + Sync + 'static,
    ) -> Arc<Scripted> {
        Arc::new(Scripted {
            deploy: Box::new(deploy),
            verify: Box::new(verify),
            deployed: Mutex::new(Vec::new()),
            verified: Mutex::new(Vec::new()),
        })
    }

    fn all_good(peer: &str) -> DeployOutcome {
        DeployOutcome::Installed {
            version: format!("1.6.0+{peer}"),
        }
    }

    fn healthy(peer: &str) -> HealthOutcome {
        HealthOutcome::Healthy {
            version: format!("1.6.0+{peer}"),
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn plan() -> Plan {
        Plan::new()
            .canary(names(&["canary"]))
            .wave(names(&["w0-a", "w0-b"]))
            .wave(names(&["w1-a", "w1-b"]))
    }

    #[test]
    fn a_healthy_rollout_reaches_every_wave_in_order() {
        let deployer = scripted(all_good, healthy);
        let report = Rollout::new(deployer.clone()).with_concurrency(4).run(&plan());
        assert!(report.completed());
        assert_eq!(report.attempts().len(), 5);
        assert!(report.stages[0].passed());
        assert_eq!(report.stages[0].stage, Stage::Canary);
        assert_eq!(report.stages[1].stage, Stage::Wave(0));
        assert_eq!(report.stages[2].stage, Stage::Wave(1));
        assert_eq!(report.stages[1].attempts[0].peer, "w0-a");
        assert_eq!(report.stages[1].attempts[1].peer, "w0-b");
        // Every installed machine was also verified, exactly once.
        assert_eq!(deployer.verified.lock().unwrap().len(), 5);
    }

    #[test]
    fn a_failed_canary_stops_before_the_first_wave() {
        let deployer = scripted(
            |peer| {
                if peer == "canary" {
                    DeployOutcome::Failed {
                        reason: "signature rejected".into(),
                    }
                } else {
                    all_good(peer)
                }
            },
            healthy,
        );
        let report = Rollout::new(deployer.clone()).run(&plan());
        assert!(!report.completed());
        assert_eq!(report.stopped_at, Some(Stage::Canary));
        assert_eq!(report.attempts().len(), 1, "only the canary should be contacted");
        let not_attempted = &report.not_attempted;
        assert_eq!(not_attempted.len(), 4);
        assert!(not_attempted.contains(&"w1-b".to_string()));
        assert_eq!(
            deployer.deployed.lock().unwrap().clone(),
            vec!["canary".to_string()],
            "a failed gate must not contact later machines"
        );
        // A failed install is not verified: the question is meaningless.
        assert!(deployer.verified.lock().unwrap().is_empty());
    }

    #[test]
    fn installing_but_running_the_old_version_fails_the_gate() {
        let report = Rollout::new(scripted(all_good, |peer| {
            if peer == "canary" {
                HealthOutcome::Unhealthy {
                    reason: "helper swap did not complete; still running 1.5.32".into(),
                }
            } else {
                healthy(peer)
            }
        }))
        .run(&plan());
        assert_eq!(report.stopped_at, Some(Stage::Canary));
        let row = &report.stages[0].attempts[0];
        assert!(!row.is_ok(), "an install without a healthy report is not success");
        assert!(matches!(row.health, Some(HealthOutcome::Unhealthy { .. })));
        let json = row.to_json();
        assert_eq!(json["status"], "failed");
        assert!(json["health_error"].as_str().unwrap().contains("1.5.32"));
    }

    #[test]
    fn a_failed_wave_stops_the_next_wave() {
        let report = Rollout::new(scripted(
            |peer| {
                if peer == "w0-b" {
                    DeployOutcome::Failed {
                        reason: "disk full".into(),
                    }
                } else {
                    all_good(peer)
                }
            },
            healthy,
        ))
        .run(&plan());
        assert_eq!(report.stopped_at, Some(Stage::Wave(0)));
        assert_eq!(report.not_attempted, names(&["w1-a", "w1-b"]));
        assert_eq!(report.stages.len(), 2, "wave 1 must not be started");
        let failed: Vec<&str> = report.failed().iter().map(|a| a.peer.as_str()).collect();
        assert_eq!(failed, vec!["w0-b"]);
        assert_eq!(report.succeeded().len(), 2, "the healthy peers in the wave still count");
    }

    #[test]
    fn an_empty_plan_produces_an_empty_report() {
        let deployer = scripted(all_good, healthy);
        let report = Rollout::new(deployer.clone()).run(&Plan::new());
        assert!(report.completed());
        assert!(report.attempts().is_empty());
        assert_eq!(report.to_json()["attempted"], 0);
    }

    #[test]
    fn a_plan_without_a_canary_starts_at_wave_zero() {
        let report = Rollout::new(scripted(all_good, healthy)).run(&Plan::new().wave(names(&["a"])));
        assert!(report.completed());
        assert_eq!(report.stages[0].stage, Stage::Wave(0));
    }

    #[test]
    fn the_report_serializes_installed_and_running_versions() {
        let report = Rollout::new(scripted(all_good, healthy)).run(
            &Plan::new().canary(names(&["c"])),
        );
        let json = report.to_json();
        assert_eq!(json["completed"], true);
        assert_eq!(json["succeeded"], 1);
        let row = &json["stages"][0]["rows"][0];
        assert_eq!(row["installed"], "1.6.0+c");
        assert_eq!(row["running"], "1.6.0+c");
    }

    #[test]
    fn concurrency_does_not_change_the_reported_order() {
        let deployer = scripted(all_good, healthy);
        let report = Rollout::new(deployer).with_concurrency(8).run(
            &Plan::new().wave(names(&["a", "b", "c", "d"])),
        );
        let peers: Vec<&str> = report.attempts().iter().map(|a| a.peer.as_str()).collect();
        assert_eq!(peers, vec!["a", "b", "c", "d"]);
    }

    #[test]
    fn a_deployer_can_be_shared_across_threads() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        struct Counting(Arc<AtomicUsize>);
        impl Deployer for Counting {
            fn deploy(&self, peer: &str) -> DeployOutcome {
                self.0.fetch_add(1, Ordering::SeqCst);
                all_good(peer)
            }
            fn verify(&self, peer: &str) -> HealthOutcome {
                healthy(peer)
            }
        }
        let report = Rollout::new(Arc::new(Counting(counter))).with_concurrency(4).run(&plan());
        assert!(report.completed());
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }
}
