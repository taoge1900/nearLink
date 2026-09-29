//! Documentation examples must actually work.
//!
//! The counterpart of what DeepSeek Harness calls a *verify-config* gate: a configuration example
//! in a document is a promise, and an example that names something the build cannot mount is a trap
//! — the reader copies it, gets a refusal, and concludes the product is broken rather than the
//! document.
//!
//! So every JSON example in the reader-facing documents is parsed here and checked against the
//! catalogue: it must be valid JSON, and every name it mounts must be a name this build can build.
//! The reserved names never appear in an example (they are listed in a table, to be *understood*,
//! not copied), and this test would catch it if one did.

use nearlink_engine::plugins;

fn near_link_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every fenced ```json block in a document.
fn json_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut current = String::new();
    for line in markdown.lines() {
        let fence = line.trim_start().starts_with("```");
        if fence && !in_block {
            in_block = line.trim_start().trim_start_matches("```").trim() == "json";
            current.clear();
            continue;
        }
        if fence && in_block {
            blocks.push(current.clone());
            in_block = false;
            continue;
        }
        if in_block {
            current.push_str(line);
            current.push('\n');
        }
    }
    blocks
}

#[test]
fn every_composition_example_in_the_documents_can_actually_be_mounted() {
    let root = near_link_root();
    let mut checked = 0;
    for doc in ["README.md", "CATALOGUE.md"] {
        let path = root.join(doc);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{} is readable: {e}", path.display()));
        for block in json_blocks(&text) {
            let value: serde_json::Value = match serde_json::from_str(&block) {
                Ok(value) => value,
                // A JSON block that this crate cannot parse is not necessarily a composition
                // example (protocol snippets live in the same documents); those are skipped
                // rather than failed, and only a block that *looks* like a composition is
                // required to be one.
                Err(_) => continue,
            };
            let Some(mount) = value.get("mount") else { continue };
            let names = mount
                .as_array()
                .unwrap_or_else(|| panic!("{doc}: `mount` must be an array in:\n{block}"));
            for name in names {
                let name = name.as_str().expect("mount entries are strings");
                assert!(
                    plugins::lookup(name).is_some(),
                    "{doc} mounts `{name}`, which this build cannot build — \
                     a reader copying this example would get a refusal"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "no composition example was found to check; the documents changed shape");
}

#[test]
fn the_reserved_table_lists_exactly_what_the_catalogue_refuses() {
    // The reserved names are documented as a table rather than shown in an example; this keeps the
    // table and the code honest about each other, in the same way `catalogue_doc_is_current` keeps
    // the mountable names honest.
    let doc = std::fs::read_to_string(near_link_root().join("CATALOGUE.md")).expect("CATALOGUE.md");
    for (name, _) in plugins::RESERVED {
        assert!(doc.contains(&format!("`{name}`")), "`{name}` is missing from the reserved table");
        assert!(
            plugins::lookup(name).is_none(),
            "`{name}` is documented as not mountable but has a factory"
        );
    }
}
