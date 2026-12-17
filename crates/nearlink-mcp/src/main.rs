//! CLI entry point.
//!
//! Two audiences, two front doors: `serve` for a caller that speaks HTTP, `mcp` for an MCP host
//! that launches this binary and talks over stdio. Everything else is for a human at a terminal.

use nearlink_mcp::{auth, diagnosis, http, manifest, mcp};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("--help");

    let rc = match cmd {
        "serve" => {
            let port = port_from(&args).unwrap_or(nearlink_mcp::MCP_PORT);
            match http::serve(port) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("nearlink-mcp: could not serve on {}:{}: {e}", nearlink_mcp::LISTEN_ADDR, port);
                    1
                }
            }
        }
        "mcp" => match mcp::serve_stdio() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("nearlink-mcp: stdio session failed: {e}");
                1
            }
        },
        "diagnose" => {
            let d = diagnosis::diagnose(&diagnosis::WindowsSource);
            match serde_json::to_string_pretty(&d) {
                Ok(s) => {
                    println!("{s}");
                    0
                }
                Err(e) => {
                    eprintln!("nearlink-mcp: could not serialize diagnosis: {e}");
                    1
                }
            }
        }
        "manifest" => {
            if args.iter().any(|a| a == "--text") {
                print!("{}", manifest::AGENT_MANIFEST);
            } else {
                let port = port_from(&args).unwrap_or(nearlink_mcp::MCP_PORT);
                match serde_json::to_string_pretty(&manifest::manifest_json(port)) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("nearlink-mcp: could not serialize manifest: {e}");
                        std::process::exit(1);
                    }
                }
            }
            0
        }
        "authorize" => {
            // The consent step. Nothing in this program grants authority without reaching here,
            // because reaching here requires someone at a terminal typing the word.
            println!(
                "NearLink would like permission to make one specific change to this machine's\n\
                 network settings when it diagnoses a problem you have asked it to fix.\n\n\
                 Available scopes include local network actions, editing connection strategy,\n\
                 and making a diagnostic connection to a selected peer. You can\n\
                 revoke this at any time with `nearlink-mcp revoke`.\n"
            );
            let scopes: Vec<_> = auth::PRIVILEGED_ACTIONS.iter().chain(auth::HTTP_SCOPES).copied().collect();
            println!("Which actions do you authorize? all / none / a comma-separated list of {}", scopes.join(", "));
            let mut input = String::new();
            if std::io::stdin().read_line(&mut input).is_err() {
                eprintln!("nearlink-mcp: could not read your answer; nothing was authorized.");
                std::process::exit(1);
            }
            let answer = input.trim().to_ascii_lowercase();
            let granted: Vec<&str> = match answer.as_str() {
                "all" | "yes" | "y" => scopes.clone(),
                "none" | "no" | "n" | "" => vec![],
                other => other
                    .split(',')
                    .map(str::trim)
                    .filter(|a| scopes.contains(a))
                    .collect(),
            };
            match auth::Authorization::grant(&granted) {
                Ok(a) if a.actions.is_empty() => {
                    println!("Authorized nothing. NearLink will report problems but not change them.");
                    0
                }
                Ok(a) => {
                    println!("Authorized: {}", a.actions.join(", "));
                    println!("Stored at {}", auth::store_path().display());
                    0
                }
                Err(e) => {
                    eprintln!("nearlink-mcp: could not store the authorization: {e}");
                    1
                }
            }
        }
        "revoke" => match auth::Authorization::revoke() {
            Ok(()) => {
                println!("Authorization revoked. NearLink will no longer change anything.");
                0
            }
            Err(e) => {
                eprintln!("nearlink-mcp: could not revoke: {e}");
                1
            }
        },
        "--version" | "-V" => {
            println!("nearlink-mcp {}", nearlink_mcp::version());
            0
        }
        _ => {
            print!(
                "nearlink-mcp {}\n\n\
                 Local-only diagnosis API and MCP server for NearLink.\n\
                 Every listener binds {} only.\n\n\
                 USAGE:\n\
                 \x20 nearlink-mcp serve [--port N]   HTTP API (default port {})\n\
                 \x20 nearlink-mcp mcp                MCP server over stdio\n\
                 \x20 nearlink-mcp diagnose           print a diagnosis and exit\n\
                 \x20 nearlink-mcp manifest [--text]  print manifest JSON (or the agent text)\n\
                 \x20 nearlink-mcp authorize          ask for, and store, your consent\n\
                 \x20 nearlink-mcp revoke             remove stored consent\n",
                nearlink_mcp::version(),
                nearlink_mcp::LISTEN_ADDR,
                nearlink_mcp::MCP_PORT,
            );
            0
        }
    };
    std::process::exit(rc);
}

/// Extracts `--port N` or `--port=N`.
fn port_from(args: &[String]) -> Option<u16> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--port" {
            return iter.next().and_then(|v| v.parse().ok());
        }
        if let Some(rest) = arg.strip_prefix("--port=") {
            return rest.parse().ok();
        }
    }
    None
}
