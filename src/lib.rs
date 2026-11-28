//! MCP Slim (Open-Source Core) — Blazing-fast Rust library & CLI to audit MCP token bloat,
//! startup latency & plaintext secrets across Claude Code, Claude Desktop, Cursor, Windsurf,
//! VS Code, Antigravity & Gemini CLI.

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub server: String,
    pub key: String,
    pub kind: String,
    pub masked: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolStat {
    pub name: String,
    pub tokens: usize,
    pub desc_chars: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerReport {
    pub command: String,
    pub disabled: bool,
    pub secret_warnings: usize,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_count: Option<usize>,
    pub tokens: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u128>,
    pub tools: Vec<ToolStat>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub file: String,
    pub server_count: usize,
    pub total_tokens: usize,
    pub secrets: Vec<SecretFinding>,
    pub servers: BTreeMap<String, ServerReport>,
}

/// Fast BPE-like token estimate (~3.7 chars/token for dense JSON schemas).
pub fn estimate_tokens(val: &Value) -> usize {
    let text = match val {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    if text.is_empty() {
        return 0;
    }
    ((text.chars().count() as f64) / 3.7).round().max(1.0) as usize
}

fn home_dir() -> PathBuf {
    env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn discover_config_paths(cwd: Option<&Path>) -> Vec<(String, PathBuf)> {
    let home = home_dir();
    let cwd_buf = cwd
        .map(Path::to_path_buf)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let appdata = env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData").join("Roaming"));

    let candidates: Vec<(&str, PathBuf)> = vec![
        ("Claude Desktop (Win)", appdata.join("Claude").join("claude_desktop_config.json")),
        (
            "Claude Desktop (Mac)",
            home.join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json"),
        ),
        (
            "Claude Desktop (Linux)",
            home.join(".config").join("Claude").join("claude_desktop_config.json"),
        ),
        ("Claude Code (Global)", home.join(".claude.json")),
        ("Claude Code (Project)", cwd_buf.join(".mcp.json")),
        ("Cursor (Global)", home.join(".cursor").join("mcp.json")),
        ("Cursor (Project)", cwd_buf.join(".cursor").join("mcp.json")),
        (
            "Windsurf (Global)",
            home.join(".codeium").join("windsurf").join("mcp_config.json"),
        ),
        ("VS Code (Project)", cwd_buf.join(".vscode").join("mcp.json")),
        (
            "Antigravity (Global)",
            home.join(".gemini").join("antigravity").join("mcp_config.json"),
        ),
        ("Gemini CLI (Global)", home.join(".gemini").join("settings.json")),
    ];

    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for (label, p) in candidates {
        if !p.is_file() {
            continue;
        }
        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen.insert(canon) {
            found.push((label.to_string(), p));
        }
    }
    found
}

pub fn extract_servers(data: &Value) -> Map<String, Value> {
    if let Some(m) = data.get("mcpServers").and_then(|v| v.as_object()) {
        return m.clone();
    }
    if let Some(m) = data.get("servers").and_then(|v| v.as_object()) {
        return m.clone();
    }
    Map::new()
}

fn mask_secret(val: &str) -> String {
    let chars: Vec<char> = val.chars().collect();
    if chars.len() <= 7 {
        return "***".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 3..].iter().collect();
    format!("{head}...{tail}")
}

pub fn scan_secrets(server_name: &str, cfg: &Map<String, Value>) -> Vec<SecretFinding> {
    let patterns: Vec<(&str, Regex)> = vec![
        ("OpenAI / Anthropic Key", Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}\b").unwrap()),
        ("GitHub Token", Regex::new(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b").unwrap()),
        ("AWS Access Key", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap()),
        ("Slack Token", Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{15,}\b").unwrap()),
        ("Bearer / JWT", Regex::new(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b").unwrap()),
    ];
    let generic_key_re = Regex::new(r"(?i)(api[_-]?key|secret|token|password|passwd|auth)").unwrap();

    let mut findings = Vec::new();
    let Some(env_map) = cfg.get("env").and_then(|v| v.as_object()) else {
        return findings;
    };

    for (k, v) in env_map {
        let Some(raw) = v.as_str() else { continue };
        let val = raw.trim();
        if val.is_empty() || (val.starts_with("${") && val.ends_with('}')) || val.starts_with('$') {
            continue;
        }
        let mut matched = false;
        for (label, re) in &patterns {
            if re.is_match(val) {
                findings.push(SecretFinding {
                    server: server_name.to_string(),
                    key: k.clone(),
                    kind: (*label).to_string(),
                    masked: mask_secret(val),
                });
                matched = true;
                break;
            }
        }
        if !matched && generic_key_re.is_match(k) && val.len() >= 12 {
            findings.push(SecretFinding {
                server: server_name.to_string(),
                key: k.clone(),
                kind: "Plaintext Secret in env".to_string(),
                masked: mask_secret(val),
            });
        }
    }
    findings
}

pub fn probe_stdio_server(cfg: &Map<String, Value>, timeout_secs: f64) -> ServerReport {
    let command_str = cfg
        .get("command")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let url_str = cfg.get("url").and_then(|v| v.as_str()).map(str::to_string);
    let display_cmd = command_str
        .clone()
        .or(url_str)
        .unwrap_or_else(|| "unknown".to_string());

    let Some(cmd_bin) = command_str else {
        return ServerReport {
            command: display_cmd,
            disabled: false,
            secret_warnings: 0,
            status: "remote_or_non_stdio".to_string(),
            error: None,
            tool_count: None,
            tokens: 0,
            latency_ms: Some(0),
            tools: Vec::new(),
        };
    };

    let args: Vec<String> = cfg
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|a| match a {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_default();

    let mut cmd = Command::new(&cmd_bin);
    cmd.args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    if let Some(env_map) = cfg.get("env").and_then(|v| v.as_object()) {
        for (k, v) in env_map {
            if let Some(s) = v.as_str() {
                cmd.env(k, s);
            }
        }
    }

    let t0 = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let status = if e.kind() == std::io::ErrorKind::NotFound {
                "command_not_found"
            } else {
                "spawn_error"
            };
            return ServerReport {
                command: display_cmd,
                disabled: false,
                secret_warnings: 0,
                status: status.to_string(),
                error: Some(e.to_string()),
                tool_count: None,
                tokens: 0,
                latency_ms: Some(0),
                tools: Vec::new(),
            };
        }
    };

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel::<String>();

    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let send_rpc = |w: &mut std::process::ChildStdin, payload: &Value| -> std::io::Result<()> {
        let s = serde_json::to_string(payload).unwrap();
        w.write_all(s.as_bytes())?;
        w.write_all(b"\n")?;
        w.flush()
    };

    let deadline = Instant::now() + Duration::from_secs_f64(timeout_secs.max(0.5));
    let read_response = |expected_id: i64| -> Option<Value> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let rem = deadline.saturating_duration_since(now);
            match rx.recv_timeout(rem) {
                Ok(line) => {
                    let trimmed = line.trim();
                    if !trimmed.starts_with('{') {
                        continue;
                    }
                    if let Ok(msg) = serde_json::from_str::<Value>(trimmed) {
                        if msg.get("id").and_then(|v| v.as_i64()) == Some(expected_id) {
                            return Some(msg);
                        }
                    }
                }
                Err(_) => return None,
            }
        }
    };

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "mcp-slim", "version": VERSION }
        }
    });

    let result = (|| {
        if let Err(e) = send_rpc(&mut stdin, &init_req) {
            return ServerReport {
                command: display_cmd.clone(),
                disabled: false,
                secret_warnings: 0,
                status: "probe_error".to_string(),
                error: Some(e.to_string()),
                tool_count: None,
                tokens: 0,
                latency_ms: Some(t0.elapsed().as_millis()),
                tools: Vec::new(),
            };
        }

        let Some(init_resp) = read_response(1) else {
            return ServerReport {
                command: display_cmd.clone(),
                disabled: false,
                secret_warnings: 0,
                status: "init_failed".to_string(),
                error: Some("Timed out waiting for initialize response".to_string()),
                tool_count: None,
                tokens: 0,
                latency_ms: Some(t0.elapsed().as_millis()),
                tools: Vec::new(),
            };
        };
        if init_resp.get("error").is_some() {
            return ServerReport {
                command: display_cmd.clone(),
                disabled: false,
                secret_warnings: 0,
                status: "init_failed".to_string(),
                error: Some(init_resp.to_string()),
                tool_count: None,
                tokens: 0,
                latency_ms: Some(t0.elapsed().as_millis()),
                tools: Vec::new(),
            };
        }

        let _ = send_rpc(&mut stdin, &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        let _ = send_rpc(&mut stdin, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}));
        let tools_resp = read_response(2);
        let latency_ms = t0.elapsed().as_millis();

        let tools_arr = tools_resp
            .as_ref()
            .and_then(|v| v.get("result"))
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();

        let mut total_tokens = 0usize;
        let mut tool_stats: Vec<ToolStat> = tools_arr
            .iter()
            .map(|t| {
                let tok = estimate_tokens(t);
                total_tokens += tok;
                ToolStat {
                    name: t
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string(),
                    tokens: tok,
                    desc_chars: t
                        .get("description")
                        .and_then(|v| v.as_str())
                        .map(|s| s.chars().count())
                        .unwrap_or(0),
                }
            })
            .collect();
        tool_stats.sort_by(|a, b| b.tokens.cmp(&a.tokens));

        ServerReport {
            command: display_cmd.clone(),
            disabled: false,
            secret_warnings: 0,
            status: "ok".to_string(),
            error: None,
            tool_count: Some(tools_arr.len()),
            tokens: total_tokens,
            latency_ms: Some(latency_ms),
            tools: tool_stats,
        }
    })();

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    result
}

pub fn audit_config(path: &Path, probe: bool, timeout_secs: f64) -> Result<AuditReport, String> {
    let raw_text = fs::read_to_string(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let data: Value = serde_json::from_str(&raw_text)
        .map_err(|e| format!("Invalid JSON in {}: {e}", path.display()))?;
    let servers_map = extract_servers(&data);

    let mut report = AuditReport {
        file: path.display().to_string(),
        server_count: servers_map.len(),
        total_tokens: 0,
        secrets: Vec::new(),
        servers: BTreeMap::new(),
    };

    for (sname, scfg_val) in servers_map {
        let Some(scfg) = scfg_val.as_object() else { continue };
        let sec = scan_secrets(&sname, scfg);
        let sec_count = sec.len();
        report.secrets.extend(sec);

        let disabled = scfg.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let cmd = scfg
            .get("command")
            .and_then(|v| v.as_str())
            .or_else(|| scfg.get("url").and_then(|v| v.as_str()))
            .unwrap_or("unknown")
            .to_string();

        let mut entry = if probe && !disabled {
            let mut p = probe_stdio_server(scfg, timeout_secs);
            p.secret_warnings = sec_count;
            report.total_tokens += p.tokens;
            p
        } else {
            ServerReport {
                command: cmd,
                disabled,
                secret_warnings: sec_count,
                status: if disabled { "disabled" } else { "config-only" }.to_string(),
                error: None,
                tool_count: None,
                tokens: 0,
                latency_ms: None,
                tools: Vec::new(),
            }
        };
        entry.disabled = disabled;
        report.servers.insert(sname, entry);
    }

    Ok(report)
}

fn format_commas(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

pub fn format_report(reports: &[AuditReport], turns_per_day: usize, price_per_1m: f64) -> String {
    let mut lines = vec![
        format!("MCP Slim v{VERSION} (Rust) — MCP Token Bloat & Security Audit"),
        "=".repeat(64),
    ];
    let mut grand_tokens = 0usize;
    let mut grand_secrets = 0usize;

    for rep in reports {
        lines.push(format!("\nConfig: {} ({} servers)", rep.file, rep.server_count));
        for (sname, info) in &rep.servers {
            grand_tokens += info.tokens;
            let tc = info
                .tool_count
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".to_string());
            let lat = info
                .latency_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "-".to_string());
            let warn = if info.secret_warnings > 0 {
                format!(" [! {} SECRET(S)]", info.secret_warnings)
            } else {
                String::new()
            };
            lines.push(format!(
                "  - {:22} | status={:12} | tools={:>3} | ~{:>7} tok | {}{}",
                sname,
                info.status,
                tc,
                format_commas(info.tokens),
                lat,
                warn
            ));
            for top in info.tools.iter().take(3) {
                lines.push(format!("      * {} (~{} tok)", top.name, top.tokens));
            }
        }
        for sec in &rep.secrets {
            grand_secrets += 1;
            lines.push(format!(
                "  [SECURITY] {}.env.{} ({}: {})",
                sec.server, sec.key, sec.kind, sec.masked
            ));
        }
    }

    lines.push(format!("\n{}", "-".repeat(64)));
    lines.push(format!(
        "Total Startup Schema Bloat : ~{} tokens/turn",
        format_commas(grand_tokens)
    ));
    if grand_tokens > 0 {
        let monthly_tokens = (grand_tokens as f64) * (turns_per_day as f64) * 22.0;
        let monthly_usd = (monthly_tokens / 1_000_000.0) * price_per_1m;
        lines.push(format!(
            "Est. Uncached Monthly Cost : ~${monthly_usd:.2}/mo ({turns_per_day} turns/day x 22d @ ${price_per_1m}/1M)"
        ));
        lines.push(format!(
            "Est. Savings w/ 70% Prune  : ~${:.2}/mo + faster tool selection",
            monthly_usd * 0.7
        ));
    }
    lines.push(format!("Plaintext Secret Warnings  : {grand_secrets}"));
    lines.push("\nWant to cut MCP token bloat by 60-85% with a <2ms Rust proxy, cross-IDE sync & local Web UI?".to_string());
    lines.push("-> Upgrade to MCP Slim Pro: https://ontech.bytesell.app/products/mcp-slim-pro".to_string());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_plaintext_secrets_and_ignores_env_placeholders() {
        let cfg = json!({
            "command": "npx",
            "env": {
                "OPENAI_API_KEY": "sk-proj-1234567890abcdefghij1234567890",
                "GITHUB_TOKEN": "${GITHUB_TOKEN}",
                "SAFE_VAR": "$MY_SECRET",
                "CUSTOM_TOKEN": "supersecretvalue12345"
            }
        });
        let findings = scan_secrets("demo", cfg.as_object().unwrap());
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.key == "OPENAI_API_KEY"));
        assert!(findings.iter().any(|f| f.key == "CUSTOM_TOKEN"));
    }

    #[test]
    fn estimates_tokens_consistently() {
        let tool = json!({
            "name": "search_issues",
            "description": "Search GitHub issues across repositories with labels and query syntax.",
            "inputSchema": { "type": "object", "properties": { "query": { "type": "string" } } }
        });
        let tok = estimate_tokens(&tool);
        assert!(tok > 20 && tok < 120);
    }
}
