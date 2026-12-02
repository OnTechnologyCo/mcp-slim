//! Stdio MCP (Model Context Protocol) JSON-RPC 2.0 server for `mcp-slim serve`.
//! Supports both newline-delimited JSON-RPC (MCP stdio spec) and Content-Length framing.

use mcp_slim::{audit_config, discover_config_paths, estimate_tokens, format_report, VERSION};
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;

fn tools_schema() -> Value {
    json!([
        {
            "name": "audit_mcp_config",
            "description": "Audit an MCP JSON config file (or inline JSON content) for server token bloat, disabled entries, and plaintext API secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "config_path": {
                        "type": "string",
                        "description": "Absolute or relative path to an MCP JSON config file (e.g. claude_desktop_config.json or .mcp.json)."
                    },
                    "config_json": {
                        "type": "string",
                        "description": "Optional raw MCP JSON string to audit directly without reading from disk."
                    },
                    "probe": {
                        "type": "boolean",
                        "description": "If true, spawns stdio servers to measure live tool-schema token count and startup latency (default: false).",
                        "default": false
                    },
                    "timeout_secs": {
                        "type": "number",
                        "description": "Per-server probe timeout in seconds (default: 8.0).",
                        "default": 8.0
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "discover_mcp_configs",
            "description": "Discover MCP configuration files across Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Antigravity, and Gemini CLI.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Optional workspace directory to scan for project-local MCP configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json)."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "estimate_schema_tokens",
            "description": "Estimate LLM context token overhead for an MCP tools/list JSON payload or tool schema.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "schema_json": {
                        "type": "string",
                        "description": "JSON string of an MCP tool definition or tools/list response."
                    }
                },
                "required": ["schema_json"],
                "additionalProperties": false
            }
        }
    ])
}

fn handle_tool_call(name: &str, args: &Value) -> Value {
    match name {
        "discover_mcp_configs" => {
            let cwd = args.get("cwd").and_then(Value::as_str).map(PathBuf::from);
            let found = discover_config_paths(cwd.as_deref());
            let list: Vec<Value> = found
                .into_iter()
                .map(|(label, path)| json!({ "client": label, "path": path.display().to_string() }))
                .collect();
            json!({
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into())
                }]
            })
        }
        "estimate_schema_tokens" => {
            let Some(raw) = args.get("schema_json").and_then(Value::as_str) else {
                return json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": "Missing required argument: schema_json" }]
                });
            };
            let parsed: Value = serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()));
            let tokens = estimate_tokens(&parsed);
            let chars = raw.chars().count();
            json!({
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string_pretty(&json!({
                        "estimated_tokens": tokens,
                        "characters": chars,
                        "valid_json": serde_json::from_str::<Value>(raw).is_ok()
                    })).unwrap_or_default()
                }]
            })
        }
        "audit_mcp_config" => {
            let probe = args.get("probe").and_then(Value::as_bool).unwrap_or(false);
            let timeout = args.get("timeout_secs").and_then(Value::as_f64).unwrap_or(8.0);
            if let Some(raw_json) = args.get("config_json").and_then(Value::as_str) {
                let tmp = std::env::temp_dir().join(format!("mcp_slim_inline_{}.json", std::process::id()));
                if let Err(e) = std::fs::write(&tmp, raw_json) {
                    return json!({
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("Failed to write temp config: {e}") }]
                    });
                }
                let res = audit_config(&tmp, probe, timeout);
                let _ = std::fs::remove_file(&tmp);
                return match res {
                    Ok(rep) => json!({
                        "content": [{
                            "type": "text",
                            "text": format_report(&[rep], 80, 3.0)
                        }]
                    }),
                    Err(e) => json!({
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("Audit error: {e}") }]
                    }),
                };
            }

            let target = args.get("config_path").and_then(Value::as_str).map(PathBuf::from);
            let paths: Vec<PathBuf> = match target {
                Some(p) => vec![p],
                None => discover_config_paths(None).into_iter().map(|(_, p)| p).collect(),
            };
            if paths.is_empty() {
                return json!({
                    "content": [{ "type": "text", "text": "No MCP config files found. Pass config_path or config_json." }]
                });
            }
            let mut reports = Vec::new();
            let mut warnings = Vec::new();
            for p in paths {
                match audit_config(&p, probe, timeout) {
                    Ok(r) => reports.push(r),
                    Err(e) => warnings.push(format!("{}: {e}", p.display())),
                }
            }
            let mut out = if reports.is_empty() {
                String::new()
            } else {
                format_report(&reports, 80, 3.0)
            };
            if !warnings.is_empty() {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(&warnings.join("\n"));
            }
            json!({
                "content": [{ "type": "text", "text": out }]
            })
        }
        other => json!({
            "isError": true,
            "content": [{ "type": "text", "text": format!("Unknown tool: {other}") }]
        }),
    }
}

pub fn handle_request(req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str)?;
    let id = req.get("id").cloned();

    // JSON-RPC notifications have no id and expect no response.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }

    let id = id.unwrap();
    let result = match method {
        "initialize" => {
            let client_ver = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2024-11-05");
            Ok(json!({
                "protocolVersion": client_ver,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "mcp-slim",
                    "version": VERSION
                }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools_schema() })),
        "resources/list" => Ok(json!({ "resources": [] })),
        "prompts/list" => Ok(json!({ "prompts": [] })),
        "tools/call" => {
            let name = req.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
            let args = req.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
            Ok(handle_tool_call(name, &args))
        }
        other => Err((-32601, format!("Method not found: {other}"))),
    };

    match result {
        Ok(res) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })),
        Err((code, msg)) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": msg }
        })),
    }
}

pub fn run_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut out = stdout.lock();

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (payload, use_content_length) = if trimmed.to_ascii_lowercase().starts_with("content-length:") {
            let len: usize = trimmed
                .split_once(':')
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0);
            // Drain headers until blank line
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr)? == 0 || hdr.trim().is_empty() {
                    break;
                }
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
            (String::from_utf8_lossy(&buf).into_owned(), true)
        } else {
            (trimmed.to_string(), false)
        };

        let Ok(req) = serde_json::from_str::<Value>(&payload) else {
            continue;
        };

        if let Some(resp) = handle_request(&req) {
            let body = serde_json::to_string(&resp).unwrap_or_default();
            if use_content_length {
                write!(out, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
            } else {
                writeln!(out, "{body}")?;
            }
            out.flush()?;
        }
    }
    Ok(())
}
