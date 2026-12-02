mod mcp_server;

use mcp_slim::{audit_config, discover_config_paths, format_report, VERSION};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!(
        "mcp-slim v{VERSION} (Rust) — Audit MCP token bloat, startup latency & plaintext secrets\n\
         \n\
         USAGE:\n\
           mcp-slim audit [OPTIONS]\n\
           mcp-slim serve\n\
         \n\
         SUBCOMMANDS:\n\
           audit              Audit local MCP configs for token bloat, latency & plaintext secrets\n\
           serve              Run as a stdio MCP JSON-RPC 2.0 server (tools: audit_mcp_config, discover_mcp_configs, estimate_schema_tokens)\n\
         \n\
         AUDIT OPTIONS:\n\
           --config <PATH>    Audit a specific MCP JSON config file\n\
           --probe            Spawn stdio MCP servers and measure exact tool-schema token bloat\n\
           --timeout <SECS>   Per-server probe timeout in seconds (default: 8.0)\n\
           --json             Emit machine-readable JSON report\n\
           -h, --help         Show this help message\n\
           -V, --version      Show version"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return ExitCode::SUCCESS;
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("mcp-slim {VERSION}");
        return ExitCode::SUCCESS;
    }
    if args[0] == "serve" {
        return match mcp_server::run_stdio_server() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("MCP server error: {e}");
                ExitCode::from(1)
            }
        };
    }
    if args[0] != "audit" {
        eprintln!("Unknown subcommand '{}'. Run `mcp-slim --help`.", args[0]);
        return ExitCode::from(2);
    }

    let mut config_path: Option<PathBuf> = None;
    let mut probe = false;
    let mut timeout = 8.0_f64;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --config");
                    return ExitCode::from(2);
                };
                config_path = Some(PathBuf::from(val));
            }
            "--probe" => probe = true,
            "--timeout" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Missing value for --timeout");
                    return ExitCode::from(2);
                };
                timeout = match val.parse::<f64>() {
                    Ok(v) if v > 0.0 => v,
                    _ => {
                        eprintln!("Invalid --timeout value: {val}");
                        return ExitCode::from(2);
                    }
                };
            }
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let targets: Vec<PathBuf> = if let Some(p) = config_path {
        vec![p]
    } else {
        discover_config_paths(None).into_iter().map(|(_, p)| p).collect()
    };

    if targets.is_empty() {
        println!("No MCP config files found. Pass --config path/to/mcp.json to audit a specific file.");
        return ExitCode::SUCCESS;
    }

    let mut reports = Vec::new();
    for p in targets {
        match audit_config(&p, probe, timeout) {
            Ok(r) => reports.push(r),
            Err(e) => eprintln!("Warning: {e}"),
        }
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&reports).unwrap());
    } else {
        println!("{}", format_report(&reports, 80, 3.0));
    }
    ExitCode::SUCCESS
}
