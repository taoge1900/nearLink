//! The event contract, as tests: observe, intercept, answer — and every registration unwinds.

use nearlink_context::{Context, EventKey};
use std::sync::{Arc, Mutex};

type Log = Arc<Mutex<Vec<String>>>;

fn log() -> Log {
    Arc::new(Mutex::new(Vec::new()))
}

fn entries(log: &Log) -> Vec<String> {
    log.lock().unwrap().clone()
}

#[derive(Debug, Default, Clone, PartialEq)]
struct Plan {
    allowed: Vec<String>,
}

const OBSERVED: EventKey<String> = EventKey::new("observed");
const PLAN: EventKey<Plan> = EventKey::new("plan");
const ASKED: EventKey<String> = EventKey::new("asked");

#[test]
fn emit_runs_observers_in_registration_order() {
    let ctx = Context::new();
    let seen = log();
    let first = Arc::clone(&seen);
    ctx.on(OBSERVED, move |what| first.lock().unwrap().push(format!("a:{what}")));
    let second = Arc::clone(&seen);
    ctx.on(OBSERVED, move |what| second.lock().unwrap().push(format!("b:{what}")));

    ctx.emit(OBSERVED, &"hello".to_string());
    assert_eq!(entries(&seen), vec!["a:hello", "b:hello"]);
}

#[test]
fn a_waterfall_listener_sees_what_the_previous_one_left() {
    // The cooperative case from the docs: annotate and delegate.
    let ctx = Context::new();
    ctx.on_waterfall(PLAN, |plan, next| {
        plan.allowed.retain(|name| name != "webrtc");
        next.delegate();
    });
    ctx.on_waterfall(PLAN, |plan, next| {
        plan.allowed.push("nearlink".into());
        next.delegate();
    });

    let settled = ctx.waterfall(
        PLAN,
        Plan { allowed: vec!["udp".into(), "webrtc".into()] },
    );
    assert_eq!(settled.allowed, vec!["udp".to_string(), "nearlink".to_string()]);
}

#[test]
fn a_listener_that_owns_the_decision_stops_the_chain() {
    // Returning without next() is not a forgotten call — it is the veto. The listener after it
    // must not even see the event, or a policy plugin could not decide anything.
    let ctx = Context::new();
    let seen = log();
    ctx.on_waterfall(PLAN, |plan, _next| {
        plan.allowed = vec!["nearlink".into()]; // owns the decision
    });
    let observer = Arc::clone(&seen);
    ctx.on_waterfall(PLAN, move |_plan, next| {
        observer.lock().unwrap().push("downstream ran".into());
        next.delegate();
    });

    let settled = ctx.waterfall(PLAN, Plan::default());
    assert_eq!(settled.allowed, vec!["nearlink".to_string()]);
    assert!(entries(&seen).is_empty(), "the chain stopped before the downstream listener");
}

#[test]
fn a_first_listener_runs_before_the_ordinary_ones() {
    // The seat of a policy that decides whether the rest run at all.
    let ctx = Context::new();
    ctx.on_waterfall(PLAN, |plan, next| {
        plan.allowed.push("second".into());
        next.delegate();
    });
    ctx.on_waterfall_first(PLAN, |plan, next| {
        plan.allowed.push("first".into());
        next.delegate();
    });

    let settled = ctx.waterfall(PLAN, Plan::default());
    assert_eq!(settled.allowed, vec!["first".to_string(), "second".to_string()]);
}

#[test]
fn an_unintercepted_event_passes_through_unchanged() {
    // An event nobody intercepts is not an error.
    let ctx = Context::new();
    let settled = ctx.waterfall(PLAN, Plan { allowed: vec!["udp".into()] });
    assert_eq!(settled.allowed, vec!["udp".to_string()]);
}

#[test]
fn bail_returns_the_first_definite_answer_and_skips_the_rest() {
    let ctx = Context::new();
    let asked = log();
    let first = Arc::clone(&asked);
    ctx.on_bail(ASKED, move |question: &String| {
        first.lock().unwrap().push(format!("asked:{question}"));
        (question == "who knows").then(|| 1)
    });
    let second = Arc::clone(&asked);
    ctx.on_bail(ASKED, move |question: &String| {
        second.lock().unwrap().push(format!("asked:{question}"));
        Some(2)
    });

    assert_eq!(ctx.bail::<_, i32>(ASKED, &"who knows".to_string()), Some(1));
    assert_eq!(entries(&asked).len(), 1, "the second respondent was not asked");

    assert_eq!(ctx.bail::<_, i32>(ASKED, &"who else".to_string()), Some(2));
    assert_eq!(entries(&asked).len(), 3, "nobody knew, so the second was asked");

    let nobody = Context::new();
    nobody.on(ASKED, |_observed| {}); // a listener of the wrong mode is not a respondent
    assert_eq!(nobody.bail::<_, i32>(ASKED, &"anything".to_string()), None);
}

#[test]
fn unsubscribing_removes_exactly_that_listener() {
    let ctx = Context::new();
    let seen = log();
    let keep = Arc::clone(&seen);
    let subscription_keep = ctx.on(OBSERVED, move |what| keep.lock().unwrap().push(format!("keep:{what}")));
    let drop_it = Arc::clone(&seen);
    let subscription_drop = ctx.on(OBSERVED, move |what| drop_it.lock().unwrap().push(format!("drop:{what}")));

    subscription_drop.dispose();
    ctx.emit(OBSERVED, &"x".to_string());
    assert_eq!(entries(&seen), vec!["keep:x"], "one disposal removed one registration");
    let _ = subscription_keep;
}

#[test]
fn disposing_the_scope_removes_the_listeners_it_registered() {
    // The temporal guarantee, for events: unmount the plugin, and its interception chain goes too.
    // A plugin that stopped being consulted but left a listener behind would still be running.
    let ctx = Context::new();
    let child = ctx.child();
    let seen = log();
    let observer = Arc::clone(&seen);
    child.on(OBSERVED, move |what| observer.lock().unwrap().push(what.clone()));

    ctx.emit(OBSERVED, &"one".to_string());
    assert_eq!(entries(&seen).len(), 1);

    child.dispose();
    ctx.emit(OBSERVED, &"two".to_string());
    assert_eq!(entries(&seen).len(), 1, "the listener went with the scope");
}
