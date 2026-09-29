//! Hot recomposition: editing `composition.json` changes what the next attempt runs with, and
//! leaves a record with the previous mount list as the inverse.
//!
//! In its own test binary on purpose — `runtime()` is process-global state, and a test that
//! composes it must not race every other test's composition.

use std::path::PathBuf;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nearlink-reload-test-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn isolate_product_state() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let dir = scratch("state");
        std::env::set_var("NEARLINK_DATA_DIR", dir);
    });
}

fn write_composition(data_dir: &PathBuf, body: &str) {
    std::fs::create_dir_all(data_dir.join("strategy")).unwrap();
    std::fs::write(data_dir.join("strategy").join("composition.json"), body).unwrap();
}

#[test]
fn editing_the_composition_takes_effect_on_the_next_runtime_call_and_is_journaled() {
    isolate_product_state();
    let data_dir = std::env::var("NEARLINK_DATA_DIR").unwrap().into();

    // Start from an explicit composition: both built-in techniques.
    write_composition(
        &data_dir,
        r#"{"version":1,"mount":["techniques","records","route-probe","udp-punch"]}"#,
    );
    let first = nearlink_sdk::runtime();
    assert!(
        first.composition().mounted.iter().any(|name| name == "route-probe"),
        "started with route-probe mounted: {:?}",
        first.composition().mounted
    );

    // Remove route-probe from the file. The mtime must move for the reload to see it.
    std::thread::sleep(std::time::Duration::from_millis(30));
    write_composition(
        &data_dir,
        r#"{"version":1,"mount":["techniques","records","udp-punch"]}"#,
    );

    let second = nearlink_sdk::runtime();
    assert!(
        !second.composition().mounted.iter().any(|name| name == "route-probe"),
        "route-probe left the composition on the next call: {:?}",
        second.composition().mounted
    );
    assert!(
        second.composition().mounted.iter().any(|name| name == "udp-punch"),
        "and what stayed kept its mount"
    );

    // The registry agrees: the technique the composition removed is not registered.
    let registry = second.registry().expect("techniques are still mounted");
    let names: Vec<String> = registry.snapshot().into_iter().map(|r| r.id.to_string()).collect();
    assert!(!names.iter().any(|id| id.starts_with("route-probe")), "got {names:?}");
    assert!(names.iter().any(|id| id.starts_with("udp-punch")), "got {names:?}");

    // And the journal says what changed, with the previous list as the inverse.
    let journal = nearlink_sdk::strategy::Journal::load_default();
    let composed: Vec<&nearlink_sdk::strategy::JournalEntry> = journal
        .entries()
        .iter()
        .filter(|entry| entry.kind == nearlink_sdk::strategy::JournalKind::Composed)
        .collect();
    assert_eq!(composed.len(), 1, "one composition change, one entry");
    let entry = composed[0];
    assert!(entry.previous_mount.as_deref().unwrap().contains(&"route-probe".to_string()));
    assert!(!entry.mount.as_deref().unwrap().contains(&"route-probe".to_string()));
}
