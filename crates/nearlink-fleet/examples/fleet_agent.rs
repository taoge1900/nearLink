//! Local acceptance/embedding harness. This is not installed as a background service.

use nearlink_fleet::access::public_key_hex;
use nearlink_fleet::agent::Agent;
use nearlink_fleet::runtime::{serve_host, ControllerConfig, HostConfig};
use nearlink_sdk::Identity;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;

fn main() {
    if let Err(error) = run() {
        eprintln!("fleet_agent: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        return Err("usage: fleet_agent identity-new <private.pk8> | identity-show <private.pk8> | host <host.json> | mcp <controller.json>".into());
    }
    match args[0].as_str() {
        "identity-new" => {
            let identity = Identity::generate();
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(Path::new(&args[1]))
                .map_err(|e| e.to_string())?;
            file.write_all(&identity.to_pkcs8())
                .map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            println!("{}", public_key_hex(&identity.public_key()));
        }
        "identity-show" => {
            let bytes = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
            let identity = Identity::from_pkcs8(&bytes).map_err(|e| e.to_string())?;
            println!("{}", public_key_hex(&identity.public_key()));
        }
        "host" => {
            let config = HostConfig::from_file(&args[1])?;
            let (connection, host) = config.listen()?;
            eprintln!("{}: waiting for paired controllers", config.local_id);
            let result = serve_host(&connection, &host, &AtomicBool::new(false));
            connection.stop();
            result?;
        }
        "mcp" => {
            let hub = ControllerConfig::from_file(&args[1])?.build()?;
            Agent::new(hub)
                .serve(std::io::stdin().lock(), std::io::stdout().lock())
                .map_err(|e| e.to_string())?;
        }
        other => return Err(format!("unknown mode {other:?}")),
    }
    Ok(())
}
