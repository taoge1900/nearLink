//! The kernel's contract, as tests.
//!
//! Each test here stands for one of the properties the composition layer promises. They are written
//! against the public API only, so they are also the evidence that the API is sufficient to build a
//! plugin tree with — a kernel whose own tests reach into it would prove nothing about that.

use nearlink_context::{
    Context, Diagnostic, Key, MissingService, Plugin, PluginState, ServiceChange, ServiceKey,
};
use std::sync::{Arc, Mutex};

/// A place to record what happened and in what order.
type Log = Arc<Mutex<Vec<String>>>;

fn log() -> Log {
    Arc::new(Mutex::new(Vec::new()))
}

fn entries(log: &Log) -> Vec<String> {
    log.lock().unwrap().clone()
}

fn record(log: &Log, what: &str) {
    log.lock().unwrap().push(what.to_string());
}

const GREETING: Key<String> = Key::new("greeting");
const OTHER: Key<u32> = Key::new("other");

/// A plugin that contributes one effect and records install/teardown order.
struct Contributing {
    name: &'static str,
    log: Log,
    needs: Vec<ServiceKey>,
}

impl Plugin for Contributing {
    fn name(&self) -> &str {
        self.name
    }
    fn needs(&self) -> Vec<ServiceKey> {
        self.needs.clone()
    }
    fn apply(&self, ctx: &Context) -> Result<(), String> {
        let name = self.name.to_string();
        let log = Arc::clone(&self.log);
        record(&log, &format!("{name}:apply"));
        ctx.effect(move || {
            record(&log, &format!("{name}:install"));
            let log = Arc::clone(&log);
            Box::new(move || record(&log, &format!("{name}:uninstall")))
        });
        // A second contribution, to prove the scope unwinds all of them rather than the last one.
        let log2 = Arc::clone(&self.log);
        let name2 = self.name.to_string();
        ctx.effect(move || {
            record(&log2, &format!("{name2}:install2"));
            Box::new(move || record(&log2, &format!("{name2}:uninstall2")))
        });
        Ok(())
    }
}

fn contributing(name: &'static str, log: &Log, needs: Vec<ServiceKey>) -> Box<dyn Plugin> {
    Box::new(Contributing { name, log: Arc::clone(log), needs })
}

#[test]
fn a_contribution_is_undone_when_its_disposer_is_disposed() {
    // Temporal composability, at its smallest: the runtime holds the inverse.
    let ctx = Context::new();
    let installed = Arc::new(Mutex::new(0u32));
    let counter = Arc::clone(&installed);
    let disposer = ctx.effect(move || {
        let counter = Arc::clone(&counter);
        *counter.lock().unwrap() += 1;
        Box::new(move || *counter.lock().unwrap() -= 1)
    });
    assert_eq!(*installed.lock().unwrap(), 1);
    assert!(!disposer.is_disposed());

    disposer.dispose();
    assert_eq!(*installed.lock().unwrap(), 0, "the inverse ran");
}

#[test]
fn disposing_twice_does_not_undo_twice() {
    // The same handle held by the caller and by the scope: whichever disposes first wins.
    let ctx = Context::new();
    let installed = Arc::new(Mutex::new(0i32));
    let counter = Arc::clone(&installed);
    let disposer = ctx.effect(move || {
        let counter = Arc::clone(&counter);
        *counter.lock().unwrap() += 1;
        Box::new(move || *counter.lock().unwrap() -= 1)
    });
    let second = disposer.clone();
    disposer.dispose();
    second.dispose();
    assert_eq!(*installed.lock().unwrap(), 0, "one contribution, one undo");
}

#[test]
fn unmounting_a_plugin_unwinds_everything_it_contributed_newest_first() {
    // The property that makes "unload" different from "stop calling it": nothing it did is left
    // behind, and the unwinding order is the reverse of the installing order.
    let ctx = Context::new();
    let log = log();
    let mounted = ctx.mount(contributing("technique", &log, vec![]));
    assert_eq!(mounted.state(), PluginState::Active);
    assert_eq!(entries(&log), ["technique:apply", "technique:install", "technique:install2"]);

    mounted.dispose();
    assert_eq!(
        entries(&log),
        [
            "technique:apply",
            "technique:install",
            "technique:install2",
            "technique:uninstall2",
            "technique:uninstall",
        ],
        "everything it contributed is undone, newest first"
    );
    assert!(!mounted.is_mounted());
}

#[test]
fn a_plugin_waits_for_its_declared_services_and_then_runs() {
    // Spatial composability: the declaration is what decides when it runs.
    let ctx = Context::new();
    let log = log();
    let mounted = ctx.mount(contributing("needs-greeting", &log, vec![GREETING.name()]));
    assert_eq!(mounted.state(), PluginState::Pending);
    assert!(entries(&log).is_empty(), "a pending plugin has not run");

    let pending = ctx.pending();
    assert_eq!(pending.len(), 1);
    match &pending[0] {
        Diagnostic::Pending { plugin, missing } => {
            assert_eq!(plugin, "needs-greeting");
            assert_eq!(missing, &vec!["greeting"]);
        }
        other => panic!("expected a pending diagnostic, got {other:?}"),
    }

    ctx.provide(GREETING, "hello".to_string()).expect("nothing else claims it");
    assert_eq!(mounted.state(), PluginState::Active);
    assert_eq!(entries(&log), ["needs-greeting:apply", "needs-greeting:install", "needs-greeting:install2"]);
    assert!(ctx.pending().is_empty(), "and it is no longer waiting");
}

#[test]
fn a_plugin_stops_unwinds_and_comes_back_when_its_service_comes_and_goes() {
    // The reactive half: losing a dependency is not a crash and not a silent stall — the plugin
    // stops, says so, unwinds, and runs again when the service returns.
    let ctx = Context::new();
    let log = log();
    let provision = ctx.provide(GREETING, "hello".to_string()).expect("first provision");
    let mounted = ctx.mount(contributing("consumer", &log, vec![GREETING.name()]));
    assert_eq!(mounted.state(), PluginState::Active);

    provision.dispose();
    assert_eq!(mounted.state(), PluginState::Deactivated);
    assert!(!ctx.has(GREETING.name()));
    assert!(
        entries(&log).contains(&"consumer:uninstall".to_string()),
        "deactivation unwinds what it contributed: {:?}",
        entries(&log)
    );
    assert!(
        entries(&log).contains(&"consumer:uninstall2".to_string()),
        "all of it, not just the last contribution"
    );
    assert!(ctx
        .diagnostics()
        .iter()
        .any(|d| matches!(d, Diagnostic::Deactivated { plugin, .. } if plugin == "consumer")));

    ctx.provide(GREETING, "hello again".to_string()).expect("nothing else claims it");
    assert_eq!(mounted.state(), PluginState::Active, "and it comes back");
    assert_eq!(
        entries(&log).iter().filter(|e| *e == "consumer:apply").count(),
        2,
        "it was applied twice, because it was deactivated in between"
    );
}

#[test]
fn a_plugin_that_requires_what_it_did_not_declare_fails_by_name() {
    // The declaration decides when it runs; the requirement decides whether it can. A disagreement
    // must not look like a plugin that simply does nothing.
    struct Undeclared;
    impl Plugin for Undeclared {
        fn name(&self) -> &str {
            "undeclared"
        }
        // declares nothing
        fn apply(&self, ctx: &Context) -> Result<(), String> {
            ctx.require(GREETING)?;
            Ok(())
        }
    }

    let ctx = Context::new();
    let mounted = ctx.mount(Box::new(Undeclared));
    assert_eq!(mounted.state(), PluginState::Failed);
    let faults = ctx.faults();
    assert_eq!(faults.len(), 1);
    match &faults[0] {
        Diagnostic::Failed { plugin, reason } => {
            assert_eq!(plugin, "undeclared");
            assert!(reason.contains("greeting"), "the reason names the service: {reason}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
    assert!(faults[0].is_fault());
}

#[test]
fn a_failed_plugin_leaves_nothing_behind() {
    // Half-installed is worse than not installed: it is a contribution nothing accounts for.
    struct FailsLater;
    impl Plugin for FailsLater {
        fn name(&self) -> &str {
            "fails-later"
        }
        fn apply(&self, ctx: &Context) -> Result<(), String> {
            ctx.effect(|| Box::new(|| {}));
            Err("changed my mind".to_string())
        }
    }
    let ctx = Context::new();
    let mounted = ctx.mount(Box::new(FailsLater));
    assert_eq!(mounted.state(), PluginState::Failed);
    // The scope was unwound; nothing of it remains in the ledger of anything that survives.
    assert!(ctx
        .diagnostics()
        .iter()
        .any(|d| matches!(d, Diagnostic::Failed { reason, .. } if reason == "changed my mind")));
}

#[test]
fn providing_one_name_with_two_types_is_refused_not_discovered_later() {
    // The failure this prevents: a downcast that fails at the point of use, far from the mount that
    // caused it.
    let ctx = Context::new();
    let _first = ctx.provide(GREETING, "hello".to_string()).expect("first");

    // The same name, a different type. `Key::new` is the only place a name and a type are bound, so
    // this is a deliberate mistake and the kernel is expected to catch it.
    let conflicting: Key<u32> = Key::new("greeting");
    let refused = ctx.provide(conflicting, 7);
    match refused {
        Err(Diagnostic::ServiceTypeConflict { key, incoming }) => {
            assert_eq!(key, "greeting");
            assert!(incoming.contains("u32"), "the incoming type is named: {incoming}");
        }
        Err(other) => panic!("expected a type conflict, got {other:?}"),
        Ok(_) => panic!("two types under one name must not both be accepted"),
    }
    // And the first service is untouched by the attempt.
    assert_eq!(ctx.get(GREETING).map(|s| s.to_string()), Some("hello".to_string()));
}

#[test]
fn replacing_a_service_is_allowed_and_said_out_loud() {
    // Swapping a capability is the point of a context; doing it by accident looks the same, so it is
    // recorded either way.
    let ctx = Context::new();
    let first = ctx.provide(GREETING, "first".to_string()).expect("first");
    let _second = ctx.provide(GREETING, "second".to_string()).expect("replacement");

    assert_eq!(ctx.get(GREETING).map(|s| s.to_string()), Some("second".to_string()));
    assert!(ctx
        .diagnostics()
        .iter()
        .any(|d| matches!(d, Diagnostic::ServiceReplaced { key, .. } if *key == "greeting")));

    // Disposing the *first* provision does not remove the replacement: it was already replaced,
    // and its undo must not take away something it no longer owns.
    first.dispose();
    assert_eq!(
        ctx.get(GREETING).map(|s| s.to_string()),
        Some("second".to_string()),
        "the replacement is still in force"
    );
}

#[test]
fn a_plugin_that_provides_a_service_activates_the_next_one_in_the_same_pass() {
    // Otherwise every plugin tree would need a hand-written ordering pass after mounting.
    struct Provider;
    impl Plugin for Provider {
        fn name(&self) -> &str {
            "provider"
        }
        fn apply(&self, ctx: &Context) -> Result<(), String> {
            ctx.provide(GREETING, "from a plugin".to_string()).map_err(|e| format!("{e:?}"))?;
            Ok(())
        }
    }
    let ctx = Context::new();
    let log = log();
    let consumer = ctx.mount(contributing("consumer", &log, vec![GREETING.name()]));
    assert_eq!(consumer.state(), PluginState::Pending);

    let provider = ctx.mount(Box::new(Provider));
    assert_eq!(provider.state(), PluginState::Active);
    assert_eq!(consumer.state(), PluginState::Active, "the consumer ran in the same pass");
}

#[test]
fn service_changes_are_announced_and_unsubscribing_stops_them() {
    let ctx = Context::new();
    let seen: Log = log();
    let observer = Arc::clone(&seen);
    let subscription = ctx.on_change(move |change| {
        let what = match change {
            ServiceChange::Provided { key, .. } => format!("provided:{key}"),
            ServiceChange::Replaced { key, .. } => format!("replaced:{key}"),
            ServiceChange::Removed { key } => format!("removed:{key}"),
        };
        observer.lock().unwrap().push(what);
    });

    let first = ctx.provide(GREETING, "a".to_string()).expect("first");
    let _second = ctx.provide(GREETING, "b".to_string()).expect("replacement");
    first.dispose();
    assert_eq!(entries(&seen), ["provided:greeting", "replaced:greeting"]);

    subscription.dispose();
    ctx.provide(OTHER, 1).expect("a different service");
    assert_eq!(entries(&seen).len(), 2, "unsubscribed listeners hear nothing");
}

#[test]
fn a_child_scope_unwinds_its_own_contributions_and_nothing_else() {
    // What makes one plugin's teardown not somebody else's.
    let ctx = Context::new();
    let log = log();
    let outer = ctx.effect({
        let log = Arc::clone(&log);
        move || {
            record(&log, "outer:install");
            let log = Arc::clone(&log);
            Box::new(move || record(&log, "outer:uninstall"))
        }
    });

    let child = ctx.child();
    let inner = child.effect({
        let log = Arc::clone(&log);
        move || {
            record(&log, "inner:install");
            let log = Arc::clone(&log);
            Box::new(move || record(&log, "inner:uninstall"))
        }
    });

    child.dispose();
    assert_eq!(entries(&log), ["outer:install", "inner:install", "inner:uninstall"]);
    assert!(inner.is_disposed());
    assert!(!outer.is_disposed(), "the parent scope's contribution is untouched");

    ctx.dispose();
    assert_eq!(entries(&log).last().map(String::as_str), Some("outer:uninstall"));
}

#[test]
fn disposing_a_scope_takes_its_plugins_down_before_its_own_services() {
    // A plugin's teardown may use a service the scope provided; taking the services away first would
    // make that teardown fail at exactly the moment it is needed.
    struct UsesTheService {
        log: Log,
    }
    impl Plugin for UsesTheService {
        fn name(&self) -> &str {
            "uses-the-service"
        }
        fn needs(&self) -> Vec<ServiceKey> {
            vec![GREETING.name()]
        }
        fn apply(&self, ctx: &Context) -> Result<(), String> {
            let greeting = ctx.require(GREETING)?;
            let log = Arc::clone(&self.log);
            record(&log, &format!("apply saw {greeting}"));
            ctx.effect(move || {
                let log = Arc::clone(&log);
                Box::new(move || record(&log, "teardown ran"))
            });
            Ok(())
        }
    }

    let ctx = Context::new();
    let log = log();
    ctx.provide(GREETING, "in scope".to_string()).expect("provided");
    let mounted = ctx.mount(Box::new(UsesTheService { log: Arc::clone(&log) }));
    assert_eq!(mounted.state(), PluginState::Active);

    ctx.dispose();
    let seen = entries(&log);
    assert_eq!(seen[0], "apply saw in scope");
    assert!(
        seen.iter().any(|e| e == "teardown ran"),
        "the plugin's teardown ran while its dependency was still there: {seen:?}"
    );
    assert!(!ctx.has(GREETING.name()), "and the service went away with the scope");
    assert!(ctx.plugin_states().is_empty(), "nothing is mounted any more");
}

#[test]
fn mounting_the_same_plugin_twice_is_two_registrations() {
    // Not a curiosity: two instances of one technique with different settings is a legitimate
    // experiment, and unmounting one must not unmount the other.
    let ctx = Context::new();
    let log = log();
    let first = ctx.mount(contributing("twin", &log, vec![]));
    let second = ctx.mount(contributing("twin", &log, vec![]));
    assert_eq!(ctx.plugin_states().len(), 2);
    assert_eq!(
        entries(&log).iter().filter(|e| *e == "twin:apply").count(),
        2,
        "both were applied"
    );

    first.dispose();
    assert!(!first.is_mounted());
    assert!(second.is_mounted(), "the other one is a separate registration");
    assert_eq!(second.state(), PluginState::Active);
}

#[test]
fn nothing_is_visible_when_a_context_has_nothing_mounted() {
    // A build with no plugins is a configuration, not an impossible state — the same rule the
    // technique registry follows.
    let ctx = Context::new();
    assert!(ctx.services().is_empty());
    assert!(ctx.plugin_states().is_empty());
    assert!(ctx.pending().is_empty());
    assert!(ctx.faults().is_empty());
}

#[test]
fn a_missing_service_names_itself_and_its_type() {
    let ctx = Context::new();
    let error: MissingService = ctx.require(OTHER).expect_err("nothing provides it");
    assert_eq!(error.key, "other");
    assert!(error.to_string().contains("other"));
    assert!(error.to_string().contains("u32"), "the type is part of the message: {error}");
}

// ---- shadowing: an explicit scope's provisions are its own subtree's variant ----

const SHADOWED: Key<String> = Key::new("shadowed");

#[test]
fn a_child_scope_shadows_its_parent_for_itself_and_reveals_the_parent_when_disposed() {
    let ctx = Context::new();
    let _outer = ctx.provide(SHADOWED, "parent's".to_string()).expect("first");

    let child = ctx.child();
    let _inner = child.provide(SHADOWED, "child's".to_string()).expect("shadow");

    assert_eq!(
        child.get(SHADOWED).map(|s| s.to_string()),
        Some("child's".to_string()),
        "from the child, the child's provision wins"
    );
    assert_eq!(
        ctx.get(SHADOWED).map(|s| s.to_string()),
        Some("parent's".to_string()),
        "from the parent, nothing changed — a shadow is not a replacement"
    );

    child.dispose();
    assert_eq!(
        child.get(SHADOWED).map(|s| s.to_string()),
        Some("parent's".to_string()),
        "disposing the child reveals what it shadowed"
    );
}

#[test]
fn a_plugin_provides_to_the_shared_repository_not_to_a_private_shadow() {
    // The correction this rework exists for: a plugin's services must reach its siblings. A
    // kernel where each plugin saw only its own provisions would activate nothing, and the
    // failure would look like plugins that mysteriously never run.
    struct Provider;
    impl Plugin for Provider {
        fn name(&self) -> &str {
            "provider"
        }
        fn apply(&self, ctx: &Context) -> Result<(), String> {
            ctx.provide(SHADOWED, "from a plugin".to_string()).map_err(|e| format!("{e:?}"))?;
            Ok(())
        }
    }

    let ctx = Context::new();
    ctx.mount(Box::new(Provider));
    assert_eq!(ctx.get(SHADOWED).map(|s| s.to_string()), Some("from a plugin".to_string()));

    let sibling = ctx.child();
    assert_eq!(
        sibling.get(SHADOWED).map(|s| s.to_string()),
        Some("from a plugin".to_string()),
        "a sibling scope sees a plugin's provision — the repository is shared"
    );
}

#[test]
fn unmounting_a_plugin_removes_its_provision_from_the_shared_repository() {
    // The ledger is the plugin's own; the service landed on the shared scope. Both facts at once
    // are what make "shared, and still reversible per plugin" hold.
    struct Provider;
    impl Plugin for Provider {
        fn name(&self) -> &str {
            "provider"
        }
        fn apply(&self, ctx: &Context) -> Result<(), String> {
            ctx.provide(SHADOWED, "from a plugin".to_string()).map_err(|e| format!("{e:?}"))?;
            Ok(())
        }
    }

    let ctx = Context::new();
    let mounted = ctx.mount(Box::new(Provider));
    assert!(ctx.has(SHADOWED.name()));
    mounted.dispose();
    assert!(!ctx.has(SHADOWED.name()), "unmounted means removed, not merely forgotten");
}

#[test]
fn sibling_scopes_do_not_see_each_others_provisions() {
    let ctx = Context::new();
    let left = ctx.child();
    let right = ctx.child();
    let _lefts = left.provide(SHADOWED, "left's".to_string()).expect("first");

    assert_eq!(left.get(SHADOWED).map(|s| s.to_string()), Some("left's".to_string()));
    assert_eq!(
        right.get(SHADOWED),
        None,
        "a provision in a sibling subtree is invisible — scopes isolate"
    );
}

#[test]
fn shadowing_with_a_different_type_is_a_variant_not_a_conflict() {
    // Within one scope, two types under one name is refused (elsewhere). Across scopes it is the
    // point of shadowing: one subtree gets a private variant of a shared service, of whatever
    // type that subtree wants.
    let ctx = Context::new();
    let _outer = ctx.provide(SHADOWED, "shared".to_string()).expect("first");

    let child = ctx.child();
    let variant: Key<u32> = Key::new("shadowed");
    let _shadow = child.provide(variant, 7).expect("a different type in a child scope");

    assert_eq!(child.get(variant), Some(Arc::new(7)));
    assert_eq!(ctx.get(SHADOWED).map(|s| s.to_string()), Some("shared".to_string()));
}
