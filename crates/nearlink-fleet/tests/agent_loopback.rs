//! Real signalling and authenticated UDP, with both endpoints on this computer.
//! No laptop, hardware, production signalling or persistent product state is touched.

use nearlink_fleet::access::public_key_hex;
use nearlink_fleet::agent::Agent;
use nearlink_fleet::runtime::{serve_host, ControllerConfig, HostConfig, PeerConfig};
use nearlink_fleet::Policy;
use nearlink_sdk::Identity;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn signaling() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    std::thread::spawn(move || nearlink_signaling::serve(address).unwrap());
    let deadline = Instant::now() + Duration::from_secs(3);
    while TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_err() {
        assert!(
            Instant::now() < deadline,
            "local signalling failed to start"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    address
}

fn call(agent: &Agent, tool: &str, arguments: Value) -> (bool, Value) {
    let reply = agent
        .handle(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call", "params":{
                "name":tool,"arguments":arguments,
            }}),
        )
        .unwrap();
    let result = &reply["result"];
    (
        result["isError"].as_bool().unwrap(),
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap(),
    )
}

#[test]
fn agent_runs_remote_collector_and_reads_its_log_over_an_authenticated_link() {
    let root = Scratch(std::env::temp_dir().join(format!(
        "fleet-agent-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    )));
    std::fs::create_dir_all(root.0.join("logs")).unwrap();
    std::env::set_var("NEARLINK_DATA_DIR", root.0.join("network-state"));
    let controller_identity = Identity::generate();
    let host_identity = Identity::generate();
    let controller_key = root.0.join("controller.pk8");
    let host_key = root.0.join("host.pk8");
    std::fs::write(&controller_key, controller_identity.to_pkcs8()).unwrap();
    std::fs::write(&host_key, host_identity.to_pkcs8()).unwrap();
    let log_dir = std::fs::canonicalize(root.0.join("logs")).unwrap();
    let program = if cfg!(windows) { "cmd.exe" } else { "/bin/sh" };
    let policy = Policy::from_json_str(
        &json!({
            "sys":{}, "fs":{"roots":[log_dir],"max_read_bytes":32768},
            "term":{"allow_programs":[program],"cwd_roots":[log_dir]},
        })
        .to_string(),
    )
    .unwrap();
    let server = signaling();
    let config = HostConfig {
        local_id: "field-laptop".into(),
        identity_file: host_key.clone(),
        signaling_server: server,
        controllers: BTreeMap::from([(public_key_hex(&controller_identity.public_key()), policy)]),
        local_port: 0,
    };
    let (connection, host) = config.listen().unwrap();
    let connection = Arc::new(connection);
    let stop = Arc::new(AtomicBool::new(false));
    let host_thread = {
        let connection = connection.clone();
        let stop = stop.clone();
        std::thread::spawn(move || serve_host(&connection, &host, &stop))
    };
    let denied_config = HostConfig {
        local_id: "unpaired-laptop".into(),
        identity_file: host_key,
        signaling_server: server,
        controllers: BTreeMap::new(),
        local_port: 0,
    };
    let (denied_connection, denied_host) = denied_config.listen().unwrap();
    let denied_connection = Arc::new(denied_connection);
    let denied_thread = {
        let connection = denied_connection.clone();
        let stop = stop.clone();
        std::thread::spawn(move || serve_host(&connection, &denied_host, &stop))
    };
    let agent = Agent::new(
        ControllerConfig {
            local_id: "desktop".into(),
            identity_file: controller_key,
            signaling_server: server,
            peers: BTreeMap::from([
                (
                    "laptop".into(),
                    PeerConfig {
                        peer_id: "field-laptop".into(),
                        public_key: public_key_hex(&host_identity.public_key()),
                    },
                ),
                (
                    "unpaired".into(),
                    PeerConfig {
                        peer_id: "unpaired-laptop".into(),
                        public_key: public_key_hex(&host_identity.public_key()),
                    },
                ),
            ]),
            connect_timeout_ms: 10_000,
        }
        .build()
        .unwrap(),
    );

    let args = if cfg!(windows) {
        json!(["/d", "/c", "echo flight=42 status=landed>flight.log"])
    } else {
        json!(["-c", "printf 'flight=42 status=landed\\n' > flight.log"])
    };
    let (failed, report) = call(
        &agent,
        "fleet_exec",
        json!({
            "peers":["laptop"],"program":program,"args":args,"cwd":log_dir,"timeout_ms":15000,
        }),
    );
    assert!(!failed, "collector: {report}");
    assert_eq!(report["outcomes"][0]["data"]["exit_code"], 0);

    let (failed, report) = call(
        &agent,
        "fleet_read_file",
        json!({
            "peers":["laptop"],"path":log_dir.join("flight.log"),
        }),
    );
    assert!(!failed, "log read: {report}");
    assert_eq!(
        report["outcomes"][0]["data"]["text"]
            .as_str()
            .unwrap()
            .trim(),
        "flight=42 status=landed"
    );
    assert_eq!(report["outcomes"][0]["data"]["truncated"], false);

    let (failed, report) = call(
        &agent,
        "fleet_read_file",
        json!({
            "peers":["laptop"],"path":root.0.join("controller.pk8"),
        }),
    );
    assert!(failed);
    assert_eq!(report["outcomes"][0]["error"]["code"], "forbidden");
    assert!(matches!(
        connection.send_to_identity(&[0; 32], b"must not be sent"),
        Err(nearlink_sdk::Error::IdentityMismatch)
    ));

    let (failed, report) = call(
        &agent,
        "fleet_snapshot",
        json!({"peers":["laptop","not-configured"]}),
    );
    assert!(failed);
    assert_eq!(report["outcomes"][0]["status"], "ok");
    assert_eq!(report["outcomes"][1]["status"], "not_registered");

    let (failed, report) = call(
        &agent,
        "fleet_exec",
        json!({
            "peers":["unpaired"],"program":program,"args":[],"timeout_ms":15000,
        }),
    );
    assert!(failed);
    assert_eq!(report["outcomes"][0]["error"]["code"], "unauthorized_peer");

    drop(agent);
    stop.store(true, Ordering::Relaxed);
    host_thread.join().unwrap().unwrap();
    connection.stop();
    denied_thread.join().unwrap().unwrap();
    denied_connection.stop();
}
