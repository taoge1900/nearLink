//! CLI entry point for the NearLink MCP server.
//!
//! Real subcommands arrive with task 11 (`serve`, `diagnose`, `manifest`). For now the binary
//! exists so the workspace builds and so `--version` is meaningful in packaging checks.

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") | Some("-V") => {
            println!("nearlink-mcp {}", nearlink_mcp::version());
        }
        Some("--help") | Some("-h") | None => {
            println!(
                "nearlink-mcp {}\n\n\
                 Local-only diagnosis API and MCP server for NearLink.\n\
                 Listens on {}:{} exclusively.\n\n\
                 USAGE:\n    nearlink-mcp [--version]\n\n\
                 Subcommands (serve/diagnose/manifest) are implemented in task 11.",
                nearlink_mcp::version(),
                nearlink_mcp::LISTEN_ADDR,
                nearlink_mcp::MCP_PORT,
            );
        }
        Some(other) => {
            eprintln!("unknown argument: {other}");
            std::process::exit(2);
        }
    }
}
