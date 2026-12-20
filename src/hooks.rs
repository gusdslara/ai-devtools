use crate::procfs::{is_dev_server_command, resolve_project};
use crate::scan::{scan, ProcessView};
use serde_json::{json, Value};
use std::env;
use std::io::{self, Read};

pub fn run_hook_session_start_with(procs: &[ProcessView]) -> String {
    let alive_procs: Vec<&ProcessView> = procs.iter().filter(|p| p.alive).collect();
    if alive_procs.is_empty() {
        return "{}".to_string();
    }

    let mut lines = vec!["Active devctl-tracked processes across sessions:".to_string()];
    for p in alive_procs {
        let port_s = p
            .port
            .map(|port| format!(" :{port}"))
            .unwrap_or_default();
        let proj_s = if p.project.name.is_empty() {
            "unknown"
        } else {
            &p.project.name
        };
        let sess_s = if p.session.label.is_empty() {
            "orphan"
        } else {
            &p.session.label
        };
        lines.push(format!(
            "- {} (id={}, pid={}{}, project={}, session={}): {}",
            p.name, p.id, p.pid, port_s, proj_s, sess_s, p.cmdline
        ));
    }
    lines.push(
        "Use `devctl status`, `devctl logs <id>`, or `devctl stop <id>` instead of starting duplicate servers."
            .to_string(),
    );

    let payload = json!({
        "injectSteps": [{
            "systemMessage": {
                "systemMessage": lines.join("\n")
            }
        }]
    });
    payload.to_string()
}

pub fn cmd_hook_session_start() -> i32 {
    let procs = scan(false);
    println!("{}", run_hook_session_start_with(&procs));
    0
}

fn extract_hook_command(payload: &Value) -> Option<String> {
    let obj = payload.as_object()?;
    let tool_call = obj
        .get("toolCall")
        .or_else(|| obj.get("tool_call"))
        .and_then(|v| v.as_object());

    if let Some(tc) = tool_call {
        if let Some(args) = tc.get("args").and_then(|v| v.as_object()) {
            if let Some(cmd) = args
                .get("CommandLine")
                .or_else(|| args.get("command"))
                .and_then(|v| v.as_str())
            {
                if !cmd.is_empty() {
                    return Some(cmd.to_string());
                }
            }
        }
    }

    if let Some(ti) = obj.get("tool_input").and_then(|v| v.as_object()) {
        if let Some(cmd) = ti
            .get("command")
            .or_else(|| ti.get("CommandLine"))
            .and_then(|v| v.as_str())
        {
            if !cmd.is_empty() {
                return Some(cmd.to_string());
            }
        }
    }

    None
}

pub fn run_hook_pre_tool_with(stdin_raw: &str, procs: &[ProcessView], cwd: Option<&str>) -> String {
    let allow = || json!({"decision": "allow"}).to_string();

    if stdin_raw.trim().is_empty() {
        return allow();
    }
    let Ok(payload) = serde_json::from_str::<Value>(stdin_raw) else {
        return allow();
    };
    let Some(cmd_line) = extract_hook_command(&payload) else {
        return allow();
    };
    if cmd_line
        .split_whitespace()
        .take(2)
        .any(|tok| tok.contains("devctl"))
    {
        return allow();
    }
    if !is_dev_server_command(&cmd_line) {
        return allow();
    }

    let alive_procs: Vec<&ProcessView> = procs.iter().filter(|p| p.alive).collect();
    if alive_procs.is_empty() {
        return allow();
    }

    let cmd_lower = cmd_line.to_lowercase();
    let cur_proj = resolve_project(cwd).name;

    let mut matched: Option<&ProcessView> = None;
    for p in alive_procs {
        if let Some(port) = p.port {
            if cmd_line.contains(&port.to_string()) {
                matched = Some(p);
                break;
            }
        }
        if p.project.name == cur_proj && !matches!(cur_proj.as_str(), "" | "unknown" | "home") {
            matched = Some(p);
            break;
        }
        if !p.name.is_empty() && cmd_lower.contains(&p.name.to_lowercase()) {
            matched = Some(p);
            break;
        }
    }

    if let Some(m) = matched {
        let port_s = m
            .port
            .map(|port| format!(" on port {port}"))
            .unwrap_or_default();
        let reason = format!(
            "devctl detected an already-running process: {} (id={}, pid={}{}, session={}). Consider `devctl status` / `devctl logs {}` or wrapping with `devctl run -- ...`.",
            m.name, m.id, m.pid, port_s, m.session.label, m.id
        );
        return json!({"decision": "ask", "reason": reason}).to_string();
    }

    allow()
}

pub fn cmd_hook_pre_tool() -> i32 {
    let mut raw = String::new();
    if io::stdin().read_to_string(&mut raw).is_err() {
        println!("{}", json!({"decision": "allow"}));
        return 0;
    }
    let procs = scan(false);
    let cwd = env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    println!(
        "{}",
        run_hook_pre_tool_with(&raw, &procs, cwd.as_deref())
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{ProjectInfo, SessionInfo};

    fn fake_proc(name: &str, port: Option<u16>, cmdline: &str) -> ProcessView {
        ProcessView {
            id: "deadbeef".to_string(),
            managed: true,
            pid: 4242,
            pgid: 4242,
            name: name.to_string(),
            command: cmdline.split_whitespace().map(String::from).collect(),
            cmdline: cmdline.to_string(),
            cwd: "/tmp/demo".to_string(),
            project: ProjectInfo {
                name: "demo".to_string(),
                root: "/tmp/demo".to_string(),
            },
            port,
            session: SessionInfo {
                session_type: "agy".to_string(),
                id: Some("1234".to_string()),
                pid: Some(100),
                label: "agy:1234".to_string(),
                dead_type: None,
            },
            alive: true,
            status: "running".to_string(),
            started_at: Some(1.0),
            log_path: None,
            wrappers: Vec::new(),
        }
    }

    #[test]
    fn test_hook_session_start_empty_and_active() {
        let empty: Value = serde_json::from_str(&run_hook_session_start_with(&[])).unwrap();
        assert_eq!(empty, json!({}));

        let procs = vec![fake_proc(
            "test-web",
            Some(18923),
            "python3 -m http.server 18923",
        )];
        let out: Value = serde_json::from_str(&run_hook_session_start_with(&procs)).unwrap();
        let msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .unwrap();
        assert!(msg.contains("test-web"));
        assert!(msg.contains("18923"));
    }

    #[test]
    fn test_hook_pre_tool_decisions() {
        // Malformed JSON -> fail open (allow)
        let bad: Value =
            serde_json::from_str(&run_hook_pre_tool_with("{bad json", &[], None)).unwrap();
        assert_eq!(bad["decision"], "allow");

        // Matching running server -> ask
        let procs = vec![fake_proc(
            "http.server",
            Some(18923),
            "python3 -m http.server 18923",
        )];
        let payload = json!({
            "toolCall": {
                "args": {
                    "CommandLine": "python3 -m http.server 18923"
                }
            }
        })
        .to_string();
        let out: Value =
            serde_json::from_str(&run_hook_pre_tool_with(&payload, &procs, None)).unwrap();
        assert_eq!(out["decision"], "ask");
        assert!(out["reason"].as_str().unwrap().contains("18923"));
    }
}
