//! The catalogue: what a composition file may name, and therefore what this build can be made of.
//!
//! ## Why a catalogue instead of "load whatever is named"
//!
//! Because the interesting half of "everything is a plugin" is the half that is *not* a plugin.
//! Encryption, the handshake, the link state machine and the authorization path are fixed parts of
//! the engine: a composition that could swap the handshake could hand a session to whoever answered,
//! and one that could mount an authorization provider could decide for itself whether the user was
//! asked. Those are not configuration; they are the invariants that make a plugin from a stranger a
//! safe thing to try.
//!
//! So a composition names plugins **from this list**, and the list has no factory for any of them.
//! [`lookup`] returning `None` is the guarantee; [`RESERVED`] exists only so that the refusal can
//! explain itself instead of saying "unknown plugin" about a name somebody reasonably expected to
//! work. If a factory for one were ever added, the list would have to be edited in the same change,
//! which is exactly the kind of edit a reviewer sees.
//!
//! ## The built-ins are in the catalogue like anything else
//!
//! `route-probe` and `udp-punch` are entries, not defaults applied when nothing is said. That is the
//! same rule the technique registry already follows for its own plugins: a built-in path is a path
//! that never gets the plugin system's scrutiny.

use crate::builtin::{RouteProbePlugin, UdpPunchPlugin};
use crate::registry::PluginRegistry;
use nearlink_context::{Context, Key, Plugin, ServiceKey};
use nearlink_plugin_abi::{PluginId, PunchPlugin};
use nearlink_strategy::RecordStore;
use std::sync::{Arc, Mutex};

/// The technique registry.
///
/// A service like any other, and deliberately not a global: a build whose composition omits
/// [`TECHNIQUES_PLUGIN`] has no registry, which is a configuration that fails visibly ("nothing can
/// be tried") rather than one that quietly falls back to something.
pub const TECHNIQUES: Key<PluginRegistry> = Key::new("techniques");

/// The durable outcome record.
pub const RECORDS: Key<Arc<Mutex<RecordStore>>> = Key::new("records");

/// The name of the plugin that provides [`TECHNIQUES`].
pub const TECHNIQUES_PLUGIN: &str = "techniques";

/// The name of the plugin that provides [`RECORDS`].
pub const RECORDS_PLUGIN: &str = "records";

/// Names that are not mountable, with the reason to give whoever asked for one.
///
/// Documentation of an absence, not the mechanism of it: the mechanism is that [`CATALOGUE`] has no
/// entry for these. Kept short and specific so a refusal reads as a boundary rather than a typo.
pub const RESERVED: &[(&str, &str)] = &[
    (
        "handshake",
        "authenticating the peer is not a swappable capability: a plugin decides *where* to try, never *who* is on the other end",
    ),
    (
        "crypto",
        "the session encryption is not a swappable capability: a composition that could replace it could read what it claims to protect",
    ),
    (
        "link",
        "the link state machine is not a swappable capability: it is what makes an established link mean something",
    ),
    (
        "authorization",
        "whether the user is asked is not configuration: the consent path is owned by the adapter, and this engine cannot name it",
    ),
];

/// One mountable capability.
pub struct Catalogued {
    /// The name a composition file uses.
    pub name: &'static str,
    /// One line for a human or an agent reading the list.
    pub description: &'static str,
    build: fn() -> Box<dyn Plugin>,
}

/// Everything this build can be made of.
///
/// The order is the order they are mounted and — because activation reacts to services appearing —
/// also the order that works without anyone thinking about it: the registry first, then the records
/// that attach to it, then the techniques that register into it.
pub const CATALOGUE: &[Catalogued] = &[
    Catalogued {
        name: TECHNIQUES_PLUGIN,
        description: "the technique registry: what runs, and how each technique has fared",
        build: || Box::new(TechniqueRegistryPlugin),
    },
    Catalogued {
        name: RECORDS_PLUGIN,
        description: "durable outcomes, keyed by kind of network, so this machine learns",
        build: || Box::new(RecordStorePlugin),
    },
    Catalogued {
        name: "route-probe",
        description: "offers this machine's routable addresses as candidates to advertise",
        build: || Box::new(TechniquePlugin::new(Technique::RouteProbe)),
    },
    Catalogued {
        name: "udp-punch",
        description: "the general-purpose UDP hole punch: probe both sides until one arrives",
        build: || Box::new(TechniquePlugin::new(Technique::UdpPunch)),
    },
];

/// The names a composition may use.
pub fn catalogue_names() -> Vec<&'static str> {
    CATALOGUE.iter().map(|entry| entry.name).collect()
}

/// Builds the plugin for a name, if this build has one.
pub fn lookup(name: &str) -> Option<Box<dyn Plugin>> {
    CATALOGUE.iter().find(|entry| entry.name == name).map(|entry| (entry.build)())
}

/// Why a name in a composition was not mounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No such capability in this build.
    Unknown {
        /// The name as written.
        name: String,
        /// What could have been written instead.
        catalogue: Vec<&'static str>,
    },
    /// A name that is fixed by design, with the reason.
    Reserved {
        /// The name as written.
        name: String,
        /// Why it is not mountable.
        why: &'static str,
    },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown { name, catalogue } => {
                write!(f, "no capability named `{name}`; this build has: {}", catalogue.join(", "))
            }
            Self::Reserved { name, why } => write!(f, "`{name}` is not mountable: {why}"),
        }
    }
}

/// Turns a list of names into plugins, refusing the ones that cannot be built.
///
/// Refusing one name does not abandon the rest: a composition that asks for six techniques and
/// misspells the seventh should run with six and say what happened to the seventh. Dropping all
/// seven would turn a typo into an outage, and saying nothing would turn it into a mystery.
pub fn build(names: &[String]) -> (Vec<Box<dyn Plugin>>, Vec<Refusal>) {
    let mut plugins = Vec::new();
    let mut refusals = Vec::new();
    for name in names {
        if let Some(plugin) = lookup(name) {
            plugins.push(plugin);
            continue;
        }
        match RESERVED.iter().find(|(reserved, _)| reserved == name) {
            Some((_, why)) => refusals.push(Refusal::Reserved { name: name.clone(), why }),
            None => refusals.push(Refusal::Unknown {
                name: name.clone(),
                catalogue: catalogue_names(),
            }),
        }
    }
    (plugins, refusals)
}

/// The composition this build runs when nobody says otherwise: everything in the catalogue.
pub fn default_plugins() -> Vec<Box<dyn Plugin>> {
    CATALOGUE.iter().map(|entry| (entry.build)()).collect()
}

/// Provides the technique registry.
pub struct TechniqueRegistryPlugin;

impl Plugin for TechniqueRegistryPlugin {
    fn name(&self) -> &str {
        TECHNIQUES_PLUGIN
    }

    fn apply(&self, ctx: &Context) -> Result<(), String> {
        // The registry starts empty even here: the techniques arrive as their own plugins, and a
        // registry that pre-populated itself would make "everything is a plugin" a description of
        // the call sites rather than of the architecture.
        ctx.provide(TECHNIQUES, PluginRegistry::new()).map_err(|e| format!("{e:?}"))?;
        Ok(())
    }
}

/// Provides the durable outcome record, and hands it to the registry.
///
/// A plugin rather than a line in `main`, because "this machine remembers what worked" is a
/// capability a composition may decline — a build that wants no record on disk mounts no record
/// store, and the registry then keeps only its in-process score.
pub struct RecordStorePlugin;

impl Plugin for RecordStorePlugin {
    fn name(&self) -> &str {
        RECORDS_PLUGIN
    }

    fn needs(&self) -> Vec<ServiceKey> {
        // It attaches the store to the registry, so it waits for one.
        vec![TECHNIQUES.name()]
    }

    fn apply(&self, ctx: &Context) -> Result<(), String> {
        let store = RecordStore::load_default();
        if let Some(problem) = store.load_problem() {
            // Reported rather than fatal: refusing to connect because a record file is corrupt would
            // trade a diagnostic for an outage. The reason travels with the store, so the diagnosis
            // can still say that this run started from nothing and why.
            eprintln!("nearlink: the outcome record could not be read back: {problem}");
        }
        let store = Arc::new(Mutex::new(store));
        let registry = ctx.require(TECHNIQUES)?;
        registry.attach_records(Arc::clone(&store));
        ctx.provide(RECORDS, store).map_err(|e| format!("{e:?}"))?;
        Ok(())
    }
}

/// The built-in techniques, as plugins.
///
/// One plugin per technique rather than one plugin for "the built-ins": a composition can then
/// decline a single technique, and — this is the point — a technique that later turns out to be
/// counterproductive on some network can be pulled out of that machine's composition without
/// touching the others.
pub struct TechniquePlugin {
    technique: Technique,
}

impl TechniquePlugin {
    /// Names a technique.
    pub fn new(technique: Technique) -> Self {
        Self { technique }
    }
}

/// Which built-in technique a plugin contributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Technique {
    /// Offers this machine's routable addresses.
    RouteProbe,
    /// The UDP hole punch.
    UdpPunch,
}

impl Technique {
    /// The plugin name, and the name a composition file uses.
    pub fn name(self) -> &'static str {
        match self {
            Self::RouteProbe => "route-probe",
            Self::UdpPunch => "udp-punch",
        }
    }

    /// The technique, as the registry sees it.
    pub fn build(self) -> Arc<dyn PunchPlugin> {
        match self {
            Self::RouteProbe => Arc::new(RouteProbePlugin),
            Self::UdpPunch => Arc::new(UdpPunchPlugin),
        }
    }
}

impl Plugin for TechniquePlugin {
    fn name(&self) -> &str {
        self.technique.name()
    }

    fn needs(&self) -> Vec<ServiceKey> {
        // Nothing to register into without a registry, so this waits rather than failing. If no
        // composition provides one, the plugin stays visibly pending — which is how "no techniques
        // are running" becomes a fact somebody can read instead of a connection that mysteriously
        // never opens.
        vec![TECHNIQUES.name()]
    }

    fn apply(&self, ctx: &Context) -> Result<(), String> {
        let registry = ctx.require(TECHNIQUES)?;
        let technique = self.technique.build();
        let id = technique.id();
        let name = self.technique.name();

        registry.register(Arc::clone(&technique));
        // Registration is an effect: unmounting the plugin takes the technique back out of the
        // registry. Without this, "pull out the plugin that stopped working here" would leave it in
        // the race — a removal that removes nothing.
        let removed_id = id.clone();
        ctx.effect(move || {
            Box::new(move || {
                let removed = registry.unregister(&removed_id);
                eprintln!("nearlink: technique {removed_id} unregistered: {removed}");
            })
        });
        eprintln!("nearlink: technique {id} registered as `{name}`");
        Ok(())
    }
}

/// The plugin id of a built-in technique, for tests and diagnostics.
pub fn technique_id(technique: Technique) -> PluginId {
    technique.build().id()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nearlink_context::PluginState;

    #[test]
    fn the_invariants_are_not_in_the_catalogue_and_say_why() {
        // This is the boundary, as a test. Encryption, the handshake, the link state machine and the
        // authorization path are not mountable capabilities: a composition that could swap the
        // handshake could hand a session to whoever answered, and one that could mount an
        // authorization provider could decide for itself whether the user was asked.
        //
        // The guarantee is structural — there is no factory to call — and this test is what keeps it
        // that way: adding one of these to the catalogue fails here, in the same change.
        for (name, why) in RESERVED {
            assert!(
                lookup(name).is_none(),
                "`{name}` must not be mountable: it is a fixed part of the engine"
            );
            assert!(!why.is_empty(), "a reserved name without a reason cannot explain its refusal");

            let (plugins, refusals) = build(&[(*name).to_string()]);
            assert!(plugins.is_empty());
            assert_eq!(refusals.len(), 1);
            match &refusals[0] {
                Refusal::Reserved { name: refused, why: reason } => {
                    assert_eq!(refused, name);
                    assert!(!reason.is_empty());
                }
                other => panic!("expected a reservation refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn an_unknown_name_is_refused_with_the_list_of_what_exists() {
        // A typo must produce an answer someone can act on, not "unknown plugin".
        let (plugins, refusals) = build(&["udp-punchh".to_string()]);
        assert!(plugins.is_empty());
        match &refusals[0] {
            Refusal::Unknown { catalogue, .. } => {
                assert!(catalogue.contains(&"udp-punch"), "the list of what exists is the answer");
            }
            other => panic!("expected an unknown-name refusal, got {other:?}"),
        }
    }

    #[test]
    fn one_bad_name_does_not_abandon_the_others() {
        // A typo in a seventh entry must not turn into an outage for the six that are right.
        let (plugins, refusals) = build(&[
            "techniques".to_string(),
            "nonsense".to_string(),
            "udp-punch".to_string(),
        ]);
        assert_eq!(plugins.len(), 2);
        assert_eq!(refusals.len(), 1);
    }

    #[test]
    fn the_default_composition_mounts_the_catalogue_and_the_registry_becomes_available() {
        // The whole path, end to end: compose, mount, and see the services the plugins provided.
        let ctx = Context::new();
        let mounted: Vec<_> = default_plugins().into_iter().map(|p| ctx.mount(p)).collect();

        assert!(ctx.has(TECHNIQUES.name()), "the registry plugin provided the registry");
        assert!(ctx.has(RECORDS.name()), "the records plugin provided the records");

        let registry = ctx.require(TECHNIQUES).expect("provided");
        let ids: Vec<String> = registry.snapshot().into_iter().map(|r| r.id.to_string()).collect();
        assert!(ids.contains(&"udp-punch@1.0.0".to_string()), "got {ids:?}");
        assert!(ids.contains(&"route-probe@1.0.0".to_string()), "got {ids:?}");

        assert!(ctx.pending().is_empty(), "everything found what it needed");
        assert!(ctx.faults().is_empty(), "and nothing failed: {:?}", ctx.faults());
        assert!(mounted.iter().all(|m| m.state() == PluginState::Active));
    }

    #[test]
    fn unmounting_a_technique_takes_it_out_of_the_registry() {
        // Registration is an effect. Without the inverse, "pull out the plugin that stopped working
        // here" would leave the technique in the race — a removal that removes nothing.
        let ctx = Context::new();
        let mounted: Vec<_> = default_plugins().into_iter().map(|p| ctx.mount(p)).collect();
        let registry = ctx.require(TECHNIQUES).expect("provided");
        assert_eq!(registry.snapshot().len(), 2);

        let udp = mounted
            .iter()
            .find(|m| m.name() == "udp-punch")
            .expect("the udp punch is mounted");
        udp.dispose();

        let remaining: Vec<String> =
            registry.snapshot().into_iter().map(|r| r.id.to_string()).collect();
        assert_eq!(
            remaining,
            vec!["route-probe@1.0.0".to_string()],
            "exactly the unmounted technique is gone, and the other is untouched"
        );
    }

    #[test]
    fn a_composition_without_the_registry_leaves_techniques_visibly_pending() {
        // The failure mode this rules out is the quiet one: a build whose techniques silently do
        // nothing because nobody provided what they register into. Here the technique is mounted,
        // contributes nothing, and says exactly what it is waiting for.
        let ctx = Context::new();
        let mounted = ctx.mount(lookup("udp-punch").expect("in the catalogue"));
        assert_eq!(mounted.state(), PluginState::Pending);
        assert!(!ctx.has(TECHNIQUES.name()));

        let pending = ctx.pending();
        assert_eq!(pending.len(), 1);
        match &pending[0] {
            nearlink_context::Diagnostic::Pending { plugin, missing } => {
                assert_eq!(plugin, "udp-punch");
                assert_eq!(missing, &vec![TECHNIQUES.name()]);
            }
            other => panic!("expected a pending diagnostic, got {other:?}"),
        }
    }

    #[test]
    fn the_record_store_is_a_plugin_and_a_composition_may_decline_it() {
        // A build that wants no record on disk mounts no record store. The registry then keeps only
        // its in-process score, which is a legitimate configuration — and one the composition says
        // out loud by not providing the service.
        let ctx = Context::new();
        ctx.mount(lookup(TECHNIQUES_PLUGIN).expect("in the catalogue"));
        ctx.mount(lookup("udp-punch").expect("in the catalogue"));
        assert!(ctx.has(TECHNIQUES.name()));
        assert!(!ctx.has(RECORDS.name()));
        assert!(ctx.faults().is_empty(), "declining a capability is not a fault");
    }

    #[test]
    fn catalogue_doc_is_current() {
        // The catalogue is what a composition may name; `CATALOGUE.md` is its projection for
        // whoever needs to know without reading Rust. A projection that drifts is worse than none:
        // an agent would write a name the build does not have, and the refusal would look like a
        // typo it cannot find. So the two are checked against each other here.
        let doc = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../CATALOGUE.md"),
        )
        .expect("CATALOGUE.md sits at the nearLink root");

        for name in catalogue_names() {
            assert!(
                doc.contains(&format!("`{name}`")),
                "`{name}` is mountable but missing from CATALOGUE.md"
            );
        }
        for (name, _) in RESERVED {
            assert!(
                doc.contains(&format!("`{name}`")),
                "`{name}` is reserved but missing from CATALOGUE.md"
            );
        }
    }
}
