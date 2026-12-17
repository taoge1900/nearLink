//! Self-description: the text and JSON an assistant reads to learn how to use NearLink.
//!
//! Two artifacts, one purpose. `agent-manifest.txt` is prose for a model encountering NearLink
//! for the first time; `manifest.json` is the machine-readable identity an MCP-aware host scans
//! for. Both are generated here so that the capability list has exactly one source.

/// Plain-language self-description, served at `/agent-manifest.txt`.
///
/// Written as prose on purpose: a model that has never seen this project can act on it without
/// training or examples, which is the whole point of publishing a standard rather than building
/// integrations.
pub const AGENT_MANIFEST: &str = "\
I am NearLink.

I establish direct, low-latency links between two machines, and I diagnose why such a link is
slow, unstable, or failing. I run entirely on this machine. Nothing you read from me has left
it, and nothing you tell me is sent anywhere.

WHO I AM FOR
  You, when the user asks you to fix a slow or unreliable remote connection. You do not need to
  know anything about networking to use me — that is the point of my existing.

HOW TO START
  1. Call getDiagnosis. I report what I *measured*, and I separate that from what I could not
     determine. Read the blockers array first.
  2. Each blocker may carry a solution_hint and a suggested_action. The hint is written for you
     to translate into the user's own language; do not read it out verbatim if it contains
     networking terms — the user should hear about an action, not a protocol.
  3. If a blocker has requires_privilege: true, explain what would change and ask the user ONCE.
     Most users say yes; some say no. If they decline, tell them the current state and stop. Do
     not ask again, and do not treat their refusal as a problem to solve.

WHAT I WILL NOT DO
  - I will not change anything on the machine without the user's stored authorization. If I
    refuse an action, that refusal is correct behaviour. Do not look for another way in.
  - I will not authenticate to a router, an optical modem, or any network device. I will never
    try a default password. If a fix requires that device, I will explain it and let the user do
    it.
  - I will not report a guess as a measurement. Where I could not determine something, I say
    'unverified'. Do not convert that into a diagnosis on my behalf — a user sent chasing a
    problem that does not exist has been made worse off, not better.
  - I will not tell you the user's screen contents, keystrokes, or files. I do not have them.

A NOTE ON HONESTY
  If a fix improves nothing measurable, I will say so. Please pass that on. A number invented to
  make a change look effective is the one thing that would make me worse than useless.

TRYING A CHANGE
  For a diagnostic dial send an Authorization: Bearer header with the try_connect scope.
  Changing or rolling back a strategy requires the write_strategy scope in the same header.
  POST /api/v1/try-connect runs one real dial and answers structurally: ok, path, error_code,
  elapsed_ms, blocker. One dial at a time, and a short cooldown between dials — a diagnosis tool
  must never become a packet flood against a peer. Use it after writing a strategy adaptation to
  learn whether the change helped, instead of guessing from logs.

CAPABILITIES
  diagnose_network   read-only   what is wrong, and what could not be determined
  get_network_stats  read-only   round-trip time, loss, direct-or-relayed, address family
  test_connection    read-only   probe reachability without changing anything

  Actions that change this machine exist (firewall rule, UPnP client, network service restart).
  They require a token the user grants through a consent step you cannot perform. That boundary
  is deliberate. In this version add_firewall_rule is implemented: with the user's authorization
  it adds one inbound TCP allow rule for a port you pass, and answers performed:false with error
  needs-elevation when the product is not running as administrator. The other two actions are
  placeholders that answer performed:false and change nothing. Do not report a placeholder as
  done.

WHAT I AM TUNED TO
  diagnose_network also reports a strategy section: the timings I currently run with, the
  adaptations in force and who wrote each one, anything I was told to apply and refused, and what
  I have learned on each kind of network. The files behind it are ordinary JSON under the
  product's data directory (strategy/ inside it) — reading them is how you see what has been
  changed on this machine, and writing one is how you change how I try.

  Those files can change one thing only: how I try.

HOW TO CHANGE HOW I TRY
  POST /api/v1/strategy            one adaptation rule, as JSON: id, when, params, why, source,
                                   expires_at (recommended), note. Validated against what this build reads
                                   (diagnosis strategy.wired lists it), merged into the local
                                   agent's layer, and journalled: the record names what the rule
                                   replaced, so undoing it is data, not a reconstruction.
  POST /api/v1/strategy/rollback   with an id undoes that rule's latest write; with no body
                                   fields it undoes the most recent one; with composition=true it
                                   puts back the previous mount list. Undoing an undo is a redo —
                                   say which you mean.
  Writing a rule that names a parameter this build does not read is refused with the list of
  what it does. A refused write touches no file.
  These endpoints change MY OWN configuration file — the same act as the local user editing it
  by hand, which is exactly the permission they carry: what the user can do, you can do here;
  what the user cannot (what gets reported, what needs consent, whom I may talk to) is not
  behind these endpoints at all. What I report, whether I ask for permission,
  and who I am allowed to talk to are not parameters, and no value in them reaches those layers.
  If you write an adaptation, read the strategy section back before you tell the user it helped:
  a change nobody verified is a change whose effect is unknown, and 'worse' and 'no change' are
  answers I will give you rather than hide.
";

/// The machine-readable identity, mirroring the blueprint's manifest shape.
///
/// `capabilities` lists only the read-only tools on purpose: an MCP host that auto-discovers
/// tools must not find one that changes the machine.
pub fn manifest_json(port: u16) -> serde_json::Value {
    serde_json::json!({
        "name": "nearlink",
        "version": crate::version(),
        "description": "Direct peer-to-peer connectivity and network triage, local only.",
        "capabilities": ["diagnose_network", "get_network_stats", "test_connection"],
        // MCP hosts launch the binary and speak JSON-RPC over its standard streams; the HTTP
        // port below is a separate path for callers that are not MCP hosts. Naming the port
        // here used to imply an HTTP MCP endpoint that does not exist.
        "mcp_transport": "stdio",
        "mcp_launcher": "nearlink-mcp mcp",
        "privileged_actions_require_user_authorization": [
            "add_firewall_rule", "enable_upnp_client", "restart_network_service"
        ],
        "privileged_actions_implemented": ["add_firewall_rule"],
        "http_bearer_scopes": crate::auth::HTTP_SCOPES,
        "privileged_actions_note": "add_firewall_rule adds one inbound TCP allow rule and needs \
                                    administrator rights; the other two are v0.1 placeholders \
                                    that answer performed:false and change nothing.",
        "endpoints": {
            "diagnosis": format!("http://127.0.0.1:{port}/api/v1/diagnosis"),
            "actions": format!("http://127.0.0.1:{port}/api/v1/actions"),
            "try_connect": format!("http://127.0.0.1:{port}/api/v1/try-connect"),
            "manifest": format!("http://127.0.0.1:{port}/agent-manifest.txt")
        },
        "bind_policy": "loopback only"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_exposes_only_read_only_tools() {
        let m = manifest_json(9876);
        let caps = m["capabilities"].as_array().expect("capabilities array");
        for cap in caps {
            let name = cap.as_str().unwrap_or_default();
            assert!(
                crate::auth::READ_ONLY_ACTIONS.contains(&name),
                "manifest must not advertise a mutating tool: {name}"
            );
        }
    }

    #[test]
    fn the_manifest_names_the_real_mcp_transport() {
        // An MCP host reads this file and would try to reach the transport it names; naming a
        // loopback port implied an HTTP MCP endpoint that never existed. The transport is stdio.
        let m = manifest_json(9876);
        assert_eq!(m["mcp_transport"], "stdio");
        assert_eq!(m["mcp_launcher"], "nearlink-mcp mcp");
        assert!(m["endpoints"].get("mcp").is_none());
    }

    #[test]
    fn the_manifest_claims_exactly_the_actions_that_are_implemented() {
        // Naming an action on the authorization list is not a claim that authorizing it performs
        // anything; `privileged_actions_implemented` is that claim, and it must match reality.
        let m = manifest_json(9876);
        let implemented = m["privileged_actions_implemented"].as_array().unwrap();
        assert_eq!(implemented.len(), 1);
        assert_eq!(implemented[0], "add_firewall_rule");
        let note = m["privileged_actions_note"].as_str().unwrap();
        assert!(note.contains("add_firewall_rule"));
        assert!(note.contains("performed:false"));
        assert!(AGENT_MANIFEST.contains("needs-elevation"));
        assert!(AGENT_MANIFEST.contains("placeholders"));
    }

    #[test]
    fn every_endpoint_is_loopback() {
        let m = manifest_json(9876);
        let endpoints = m["endpoints"].as_object().expect("endpoints object");
        for (_, v) in endpoints {
            let url = v.as_str().unwrap_or_default();
            assert!(
                url.contains("127.0.0.1"),
                "endpoint {url} is not loopback-bound"
            );
        }
    }

    #[test]
    fn agent_manifest_states_the_refusal_contract() {
        // The two behaviours an assistant most needs to be told: do not re-ask after a refusal,
        // and do not turn an unknown into a diagnosis. Matched loosely because the manifest is
        // hard-wrapped prose — asserting on a full sentence would break on any reflow.
        assert!(AGENT_MANIFEST.contains("not ask again"));
        assert!(AGENT_MANIFEST.contains("unverified"));
        assert!(AGENT_MANIFEST.contains("refusal is correct behaviour"));
    }

    #[test]
    fn the_manifest_documents_the_write_surface_and_its_permission_class() {
        // A model that can read the diagnosis must be able to find the write path too — and the
        // sentence that bounds it, or the first thing it tries to write is the thing that is not
        // behind the endpoint.
        assert!(AGENT_MANIFEST.contains("POST /api/v1/strategy"));
        assert!(AGENT_MANIFEST.contains("what the user can do"));
        // The manifest is hard-wrapped prose; assertions match on phrases, not sentences.
        let flattened = AGENT_MANIFEST.replace("
  ", " ");
        assert!(
            flattened.contains("is not behind these endpoints"),
            "the boundary sentence must survive the wrapping"
        );
    }

    #[test]
    fn agent_manifest_says_the_strategy_files_can_change_how_it_tries_and_nothing_else() {
        // The boundary an agent has to know before it writes to those files: a program that can be
        // adjusted by its environment must say what the adjustment cannot reach, or the first thing
        // an agent will try is adjusting the part that is supposed to be out of bounds.
        assert!(AGENT_MANIFEST.contains("strategy section"));
        assert!(AGENT_MANIFEST.contains("how I try"));
        assert!(AGENT_MANIFEST.contains("not parameters"));
    }
}
