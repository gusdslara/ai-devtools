use crate::registry::{ProjectInfo, SessionInfo};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ProcStat {
    pub pid: i32,
    pub comm: String,
    pub state: char,
    pub ppid: i32,
    pub pgrp: i32,
    #[allow(dead_code)]
    pub session: i32,
    pub starttime: u64,
}

const SHELL_COMMS: &[&str] = &[
    "bash",
    "zsh",
    "fish",
    "sh",
    "dash",
    "ash",
    "tmux",
    "tmux: server",
    "tmux: client",
];

const IGNORED_COMMS: &[&str] = &["devctl", "devctl.py", "agy", "claude", "sshd", "logcat", "init"];

pub fn is_shell_comm(comm: &str) -> bool {
    SHELL_COMMS.contains(&comm)
}

pub fn dev_binary_ecosystem(name: &str) -> Option<&'static str> {
    match name {
        // JS / TS
        "node" | "npm" | "npx" | "pnpm" | "yarn" | "bun" | "deno" | "vite" | "next" | "nuxt"
        | "webpack" | "esbuild" | "tsx" | "ts-node" | "nodemon" | "astro" | "turbo" | "vitest"
        | "jest" => Some("js"),
        // JVM / Kotlin / Maven / Gradle
        "java" | "javaw" | "kotlin" | "kotlinc" | "mvn" | "mvnw" | "gradle" | "gradlew" => {
            Some("jvm")
        }
        // Python
        "python" | "python3" | "python3.14" | "uvicorn" | "gunicorn" | "fastapi" | "flask"
        | "pytest" | "celery" | "streamlit" | "gradio" | "jupyter" => Some("python"),
        // Go
        "go" | "air" | "dlv" => Some("go"),
        // Rust
        "cargo" | "rustc" | "bacon" => Some("rust"),
        // C / C++
        "cmake" | "make" | "ninja" | "meson" | "gdb" | "lldb" => Some("c_cpp"),
        // PHP
        "php" | "composer" => Some("php"),
        // Databases
        "postgres" | "mysqld" | "mariadbd" | "redis-server" | "mongod" | "clickhouse-server"
        | "meilisearch" | "minio" => Some("db"),
        _ => None,
    }
}

pub fn parse_proc_stat_str(pid: i32, raw: &str) -> Option<ProcStat> {
    let raw = raw.trim();
    let lparen = raw.find('(')?;
    let rparen = raw.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let comm = raw[lparen + 1..rparen].to_string();
    let after = raw.get(rparen + 2..)?;
    let rest: Vec<&str> = after.split_whitespace().collect();
    if rest.len() < 20 {
        return None;
    }
    let state = rest[0].chars().next()?;
    let ppid = rest[1].parse::<i32>().ok()?;
    let pgrp = rest[2].parse::<i32>().ok()?;
    let session = rest[3].parse::<i32>().ok()?;
    let starttime = rest[19].parse::<u64>().ok()?;
    Some(ProcStat {
        pid,
        comm,
        state,
        ppid,
        pgrp,
        session,
        starttime,
    })
}

pub fn read_proc_stat(pid: i32) -> Option<ProcStat> {
    let path = format!("/proc/{pid}/stat");
    let raw = fs::read_to_string(path).ok()?;
    parse_proc_stat_str(pid, &raw)
}

pub fn read_proc_cmdline(pid: i32) -> Vec<String> {
    let path = format!("/proc/{pid}/cmdline");
    let Ok(data) = fs::read(path) else {
        return Vec::new();
    };
    if data.is_empty() {
        return Vec::new();
    }
    data.split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

pub fn read_proc_environ(pid: i32) -> HashMap<String, String> {
    let path = format!("/proc/{pid}/environ");
    let Ok(data) = fs::read(path) else {
        return HashMap::new();
    };
    let mut env = HashMap::new();
    for item in data.split(|&b| b == 0) {
        if item.is_empty() {
            continue;
        }
        let decoded = String::from_utf8_lossy(item);
        if let Some((k, v)) = decoded.split_once('=') {
            env.insert(k.to_string(), v.to_string());
        }
    }
    env
}

pub fn read_proc_cwd(pid: i32) -> Option<String> {
    let path = format!("/proc/{pid}/cwd");
    fs::read_link(path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

pub fn read_proc_tty(pid: i32) -> Option<String> {
    let path = format!("/proc/{pid}/fd/0");
    let target = fs::read_link(path).ok()?;
    let s = target.to_string_lossy();
    if s.starts_with("/dev/pts/") || s.starts_with("/dev/tty") {
        Some(s.into_owned())
    } else {
        None
    }
}

pub fn is_pid_alive(pid: i32, expected_starttime: Option<u64>) -> bool {
    let Some(stat) = read_proc_stat(pid) else {
        return false;
    };
    if stat.state == 'Z' {
        return false;
    }
    if let Some(exp) = expected_starttime {
        if stat.starttime != exp {
            return false;
        }
    }
    true
}

pub fn list_proc_pids() -> Vec<i32> {
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(pid) = name.parse::<i32>() {
                    pids.push(pid);
                }
            }
        }
    }
    pids
}

pub trait ProcLookup {
    fn stat(&self, pid: i32) -> Option<ProcStat>;
    fn environ(&self, pid: i32) -> HashMap<String, String>;
    fn cmdline(&self, pid: i32) -> Vec<String>;
    fn tty(&self, pid: i32) -> Option<String>;
}

struct LiveProcLookup;

impl ProcLookup for LiveProcLookup {
    fn stat(&self, pid: i32) -> Option<ProcStat> {
        read_proc_stat(pid)
    }
    fn environ(&self, pid: i32) -> HashMap<String, String> {
        read_proc_environ(pid)
    }
    fn cmdline(&self, pid: i32) -> Vec<String> {
        read_proc_cmdline(pid)
    }
    fn tty(&self, pid: i32) -> Option<String> {
        read_proc_tty(pid)
    }
}

pub fn detect_session(pid: i32) -> SessionInfo {
    detect_session_with(pid, &LiveProcLookup)
}

pub fn detect_session_with(pid: i32, lookup: &dyn ProcLookup) -> SessionInfo {
    let mut visited = HashSet::new();
    let mut cur = pid;
    let mut shell_candidate: Option<SessionInfo> = None;
    let tty = lookup.tty(pid);
    let mut agy_match: Option<SessionInfo> = None;
    let mut claude_match: Option<SessionInfo> = None;

    for _ in 0..64 {
        if cur <= 1 || visited.contains(&cur) {
            break;
        }
        visited.insert(cur);

        let Some(stat) = lookup.stat(cur) else {
            break;
        };
        let env = lookup.environ(cur);
        let comm = stat.comm.as_str();
        let cmdline = lookup.cmdline(cur);
        let cmd_str = cmdline.join(" ").to_lowercase();

        let conv_id = env
            .get("ANTIGRAVITY_CONVERSATION_ID")
            .or_else(|| env.get("CONVERSATION_ID"))
            .filter(|s| !s.is_empty());

        if conv_id.is_some() || cmd_str.contains("antigravity") || comm == "agy" {
            let label_id: String = match conv_id {
                Some(id) => id.chars().take(8).collect(),
                None => cur.to_string(),
            };
            let is_ephemeral =
                cur == pid && matches!(comm, "devctl" | "devctl.py" | "python3");
            let anchor_pid = if is_ephemeral && stat.ppid > 1 {
                stat.ppid
            } else {
                cur
            };
            agy_match = Some(SessionInfo {
                session_type: "agy".to_string(),
                id: Some(conv_id.cloned().unwrap_or_else(|| cur.to_string())),
                pid: Some(anchor_pid),
                label: format!("agy:{label_id}"),
                dead_type: None,
            });
        }

        let claude_id = env.get("CLAUDE_SESSION_ID").filter(|s| !s.is_empty());
        if claude_id.is_some() || comm == "claude" {
            let label_id: String = match claude_id {
                Some(id) => id.chars().take(8).collect(),
                None => cur.to_string(),
            };
            let is_ephemeral =
                cur == pid && matches!(comm, "devctl" | "devctl.py" | "python3");
            let anchor_pid = if is_ephemeral && stat.ppid > 1 {
                stat.ppid
            } else {
                cur
            };
            claude_match = Some(SessionInfo {
                session_type: "claude".to_string(),
                id: Some(claude_id.cloned().unwrap_or_else(|| cur.to_string())),
                pid: Some(anchor_pid),
                label: format!("claude:{label_id}"),
                dead_type: None,
            });
        }

        if shell_candidate.is_none() {
            let tmux_pane = env.get("TMUX_PANE").filter(|s| !s.is_empty()).cloned();
            if is_shell_comm(comm) || tmux_pane.is_some() {
                let ident = tmux_pane
                    .or_else(|| tty.clone())
                    .unwrap_or_else(|| cur.to_string());
                shell_candidate = Some(SessionInfo {
                    session_type: "shell".to_string(),
                    id: Some(ident.clone()),
                    pid: Some(cur),
                    label: format!("shell:{ident}"),
                    dead_type: None,
                });
            }
        }

        let ppid = stat.ppid;
        if ppid <= 1 || ppid == cur {
            break;
        }
        cur = ppid;
    }

    if let Some(m) = agy_match {
        return m;
    }
    if let Some(m) = claude_match {
        return m;
    }
    if let Some(s) = shell_candidate {
        return s;
    }
    if let Some(t) = tty {
        return SessionInfo {
            session_type: "shell".to_string(),
            id: Some(t.clone()),
            pid: Some(pid),
            label: format!("shell:{t}"),
            dead_type: None,
        };
    }
    SessionInfo::orphan()
}

pub fn resolve_project(cwd: Option<&str>) -> ProjectInfo {
    let Some(cwd_str) = cwd.filter(|s| !s.is_empty()) else {
        return ProjectInfo {
            name: "unknown".to_string(),
            root: String::new(),
        };
    };
    let raw_path = Path::new(cwd_str);
    let path = fs::canonicalize(raw_path).unwrap_or_else(|_| raw_path.to_path_buf());

    let mut cur = path.as_path();
    loop {
        if cur.join(".git").exists() {
            let name = cur
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| cur.to_string_lossy().into_owned());
            return ProjectInfo {
                name,
                root: cur.to_string_lossy().into_owned(),
            };
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }

    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    ProjectInfo {
        name,
        root: path.to_string_lossy().into_owned(),
    }
}

fn basename(s: &str) -> &str {
    Path::new(s)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(s)
}

pub fn classify_dev_process(comm: &str, cmdline: &[String]) -> Option<&'static str> {
    if IGNORED_COMMS.contains(&comm) || is_shell_comm(comm) {
        return None;
    }
    if cmdline.iter().take(2).any(|arg| basename(arg).contains("devctl")) {
        return None;
    }
    let exe_name = cmdline.first().map(|s| basename(s)).unwrap_or(comm);
    for candidate in [exe_name, comm] {
        if let Some(eco) = dev_binary_ecosystem(candidate) {
            return Some(eco);
        }
        if candidate.starts_with("python") {
            return Some("python");
        }
    }
    None
}

pub fn derive_name(cmdline: &[String], fallback: &str) -> String {
    if cmdline.is_empty() {
        return fallback.to_string();
    }
    let joined = cmdline.join(" ");
    if joined.contains("http.server") {
        return "http.server".to_string();
    }
    let base = basename(&cmdline[0]);
    if base.starts_with("python") && cmdline.len() >= 3 && cmdline[1] == "-m" {
        return cmdline[2].clone();
    }
    if matches!(base, "npm" | "pnpm" | "yarn" | "bun") && cmdline.len() >= 2 {
        return format!("{}:{}", base, cmdline[cmdline.len() - 1]);
    }
    if cmdline.len() >= 2 && matches!(base, "node" | "python" | "python3") {
        return basename(&cmdline[1]).to_string();
    }
    if base.is_empty() {
        fallback.to_string()
    } else {
        base.to_string()
    }
}

fn parse_valid_port(digits: &str) -> Option<u16> {
    if !(2..=5).contains(&digits.len()) {
        return None;
    }
    let port = digits.parse::<u32>().ok()?;
    if (1..=65535).contains(&port) {
        Some(port as u16)
    } else {
        None
    }
}

fn leading_port_digits_word(s: &str) -> Option<u16> {
    let end = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    if let Some(next) = s[end..].chars().next() {
        if next.is_ascii_alphanumeric() || next == '_' {
            return None;
        }
    }
    parse_valid_port(&s[..end])
}

fn extract_port_after_prefixes(s: &str, prefixes: &[&str]) -> Option<u16> {
    for prefix in prefixes {
        let mut start = 0;
        while let Some(idx) = s[start..].find(prefix) {
            let abs = start + idx + prefix.len();
            if let Some(port) = leading_port_digits_word(&s[abs..]) {
                return Some(port);
            }
            start = start + idx + 1;
        }
    }
    None
}

fn last_port_after_prefixes(s: &str, prefixes: &[&str]) -> Option<u16> {
    let mut best: Option<(usize, u16)> = None;
    for prefix in prefixes {
        let mut start = 0;
        while let Some(idx) = s[start..].find(prefix) {
            let abs = start + idx + prefix.len();
            if let Some(port) = leading_port_digits_word(&s[abs..]) {
                if best.map_or(true, |(pos, _)| abs >= pos) {
                    best = Some((abs, port));
                }
            }
            start = start + idx + 1;
        }
    }
    best.map(|(_, p)| p)
}

pub fn extract_port(
    cmdline: &[String],
    env: Option<&HashMap<String, String>>,
    log_path: Option<&str>,
) -> Option<u16> {
    let cmd_str = cmdline.join(" ");

    // 1. (--port|-p)[=\s](\d{2,5})\b
    if let Some(p) = extract_port_after_prefixes(&cmd_str, &["--port=", "--port ", "-p=", "-p "]) {
        return Some(p);
    }
    // 2. -p(\d{2,5})\b
    for tok in cmdline {
        if let Some(rest) = tok.strip_prefix("-p") {
            if let Some(p) = leading_port_digits_word(rest) {
                return Some(p);
            }
        }
    }
    // 3. -Dserver.port=(\d{2,5})\b
    if let Some(p) = extract_port_after_prefixes(&cmd_str, &["-Dserver.port="]) {
        return Some(p);
    }
    // 4. (0.0.0.0|127.0.0.1|localhost|*):(\d{2,5})\b
    if let Some(p) = extract_port_after_prefixes(
        &cmd_str,
        &["0.0.0.0:", "127.0.0.1:", "localhost:", "*:"],
    ) {
        return Some(p);
    }
    // 5. \bhttp\.server\s+(\d{2,5})\b
    if let Some(p) = extract_port_after_prefixes(&cmd_str, &["http.server "]) {
        return Some(p);
    }

    // Environment PORT
    if let Some(env_map) = env {
        if let Some(val) = env_map.get("PORT") {
            if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(port) = val.parse::<u32>() {
                    if (1..=65535).contains(&port) {
                        return Some(port as u16);
                    }
                }
            }
        }
    }

    // Log tail (last 4096 bytes)
    if let Some(lp) = log_path {
        if let Ok(mut f) = File::open(lp) {
            if let Ok(meta) = f.metadata() {
                let size = meta.len();
                if size > 4096 {
                    let _ = f.seek(SeekFrom::Start(size - 4096));
                }
                let mut buf = Vec::new();
                if f.read_to_end(&mut buf).is_ok() {
                    let tail = String::from_utf8_lossy(&buf);
                    let tail_lower = tail.to_lowercase();
                    // Check listening/started/running/serving ... (port|:)\s*(\d{2,5})
                    let mut last_match: Option<u16> = None;
                    for line in tail_lower.lines() {
                        let has_kw = ["listening", "started", "running", "serving"]
                            .iter()
                            .any(|kw| line.contains(kw));
                        if has_kw {
                            if let Some(p) = last_port_after_prefixes(line, &["port ", "port:", ":"])
                            {
                                last_match = Some(p);
                            }
                        }
                    }
                    if last_match.is_some() {
                        return last_match;
                    }
                    if let Some(p) = last_port_after_prefixes(
                        &tail_lower,
                        &["0.0.0.0:", "127.0.0.1:", "localhost:"],
                    ) {
                        return Some(p);
                    }
                }
            }
        }
    }

    None
}

pub fn is_dev_server_command(cmd_line: &str) -> bool {
    let tokens: Vec<&str> = cmd_line.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }

    for i in 0..tokens.len() {
        let t = basename(tokens[i]);
        let next = tokens.get(i + 1).copied().map(basename);
        let next2 = tokens.get(i + 2).copied().map(basename);

        // (npm|pnpm|yarn|bun) (run )?(dev|start|serve|preview|watch)
        if matches!(t, "npm" | "pnpm" | "yarn" | "bun") {
            let sub = if next == Some("run") { next2 } else { next };
            if matches!(sub, Some("dev" | "start" | "serve" | "preview" | "watch")) {
                return true;
            }
        }
        // (vite|nodemon) or (next|nuxt|astro) dev or tsx watch
        if matches!(t, "vite" | "nodemon" | "uvicorn" | "gunicorn" | "redis-server" | "mongod" | "postgres") {
            return true;
        }
        if matches!(t, "next" | "nuxt" | "astro" | "fastapi") && next == Some("dev") {
            return true;
        }
        if t == "tsx" && next == Some("watch") {
            return true;
        }
        if t == "flask" && next == Some("run") {
            return true;
        }
        if (t == "python" || t == "python3") && next == Some("-m") {
            if matches!(
                next2,
                Some("http.server" | "uvicorn" | "flask" | "gunicorn" | "streamlit")
            ) {
                return true;
            }
        }
        if t == "manage.py" && next == Some("runserver") {
            return true;
        }
        if t == "cargo" && matches!(next, Some("run" | "watch")) {
            return true;
        }
        if t == "go" && next == Some("run") {
            return true;
        }
        if matches!(t, "mvn" | "mvnw") {
            if tokens[i + 1..].iter().any(|arg| arg.contains("spring-boot:run") || arg.contains("quarkus:dev")) {
                return true;
            }
        }
        if matches!(t, "gradle" | "gradlew") {
            if tokens[i + 1..].iter().any(|arg| arg.contains("bootRun")) {
                return true;
            }
        }
        if t == "php" && (next == Some("-S") || (next == Some("artisan") && next2 == Some("serve"))) {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockProc {
        stats: HashMap<i32, ProcStat>,
        envs: HashMap<i32, HashMap<String, String>>,
        cmds: HashMap<i32, Vec<String>>,
        ttys: HashMap<i32, String>,
    }

    impl MockProc {
        fn new() -> Self {
            Self {
                stats: HashMap::new(),
                envs: HashMap::new(),
                cmds: HashMap::new(),
                ttys: HashMap::new(),
            }
        }
    }

    impl ProcLookup for MockProc {
        fn stat(&self, pid: i32) -> Option<ProcStat> {
            self.stats.get(&pid).cloned()
        }
        fn environ(&self, pid: i32) -> HashMap<String, String> {
            self.envs.get(&pid).cloned().unwrap_or_default()
        }
        fn cmdline(&self, pid: i32) -> Vec<String> {
            self.cmds.get(&pid).cloned().unwrap_or_default()
        }
        fn tty(&self, pid: i32) -> Option<String> {
            self.ttys.get(&pid).cloned()
        }
    }

    #[test]
    fn test_read_proc_stat_self() {
        let pid = std::process::id() as i32;
        let stat = read_proc_stat(pid).expect("stat for self");
        assert_eq!(stat.pid, pid);
        assert!(stat.ppid > 0);
        assert!(stat.starttime > 0);
    }

    #[test]
    fn test_read_proc_stat_missing_pid() {
        assert!(read_proc_stat(999_999_999).is_none());
    }

    #[test]
    fn test_read_proc_stat_comm_with_parens_and_spaces() {
        let fake = "1234 (my (weird) proc) S 100 1234 100 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 55555 0 0\n";
        let stat = parse_proc_stat_str(1234, fake).expect("parsed fake stat");
        assert_eq!(stat.comm, "my (weird) proc");
        assert_eq!(stat.state, 'S');
        assert_eq!(stat.ppid, 100);
        assert_eq!(stat.starttime, 55555);
    }

    #[test]
    fn test_read_proc_cmdline_and_environ_self() {
        let pid = std::process::id() as i32;
        let cmdline = read_proc_cmdline(pid);
        assert!(!cmdline.is_empty());
        let env = read_proc_environ(pid);
        assert!(env.contains_key("PATH"));
    }

    #[test]
    fn test_resolve_project_with_git() {
        let tmp = std::env::temp_dir().join(format!("devctl_proj_git_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let root = tmp.join("my-repo");
        let sub = root.join("src").join("app");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();

        let proj = resolve_project(Some(sub.to_str().unwrap()));
        assert_eq!(proj.name, "my-repo");
        assert_eq!(proj.root, fs::canonicalize(&root).unwrap().to_string_lossy());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_resolve_project_without_git() {
        let tmp = std::env::temp_dir().join(format!("devctl_proj_nogit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let sub = tmp.join("plain-dir");
        fs::create_dir_all(&sub).unwrap();

        let proj = resolve_project(Some(sub.to_str().unwrap()));
        assert_eq!(proj.name, "plain-dir");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_detect_session_agy_claude_shell_orphan_and_cycle() {
        // Cycle guard: 10 -> 20 -> 10
        let mut mock = MockProc::new();
        mock.stats.insert(10, ProcStat { pid: 10, comm: "node".into(), state: 'S', ppid: 20, pgrp: 10, session: 10, starttime: 1 });
        mock.stats.insert(20, ProcStat { pid: 20, comm: "node".into(), state: 'S', ppid: 10, pgrp: 10, session: 10, starttime: 2 });
        let sess = detect_session_with(10, &mock);
        assert_eq!(sess.session_type, "orphan");

        // Agy via env
        let mut mock_agy = MockProc::new();
        mock_agy.stats.insert(10, ProcStat { pid: 10, comm: "node".into(), state: 'S', ppid: 1, pgrp: 10, session: 10, starttime: 1 });
        mock_agy.envs.insert(10, HashMap::from([("ANTIGRAVITY_CONVERSATION_ID".into(), "abcdef12-3456".into())]));
        let sess = detect_session_with(10, &mock_agy);
        assert_eq!(sess.session_type, "agy");
        assert_eq!(sess.label, "agy:abcdef12");

        // Claude via env
        let mut mock_claude = MockProc::new();
        mock_claude.stats.insert(10, ProcStat { pid: 10, comm: "node".into(), state: 'S', ppid: 1, pgrp: 10, session: 10, starttime: 1 });
        mock_claude.envs.insert(10, HashMap::from([("CLAUDE_SESSION_ID".into(), "11223344-5566".into())]));
        let sess = detect_session_with(10, &mock_claude);
        assert_eq!(sess.session_type, "claude");
        assert_eq!(sess.label, "claude:11223344");
    }

    #[test]
    fn test_extract_port_variants() {
        assert_eq!(extract_port(&["vite".into(), "--port".into(), "5173".into()], None, None), Some(5173));
        assert_eq!(extract_port(&["uvicorn".into(), "app:app".into(), "--port=8000".into()], None, None), Some(8000));
        assert_eq!(extract_port(&["python3".into(), "-m".into(), "http.server".into(), "18923".into()], None, None), Some(18923));
        let env = HashMap::from([("PORT".into(), "3001".into())]);
        assert_eq!(extract_port(&["node".into(), "server.js".into()], Some(&env), None), Some(3001));
    }

    #[test]
    fn test_extract_port_from_log_tail() {
        let log_path = std::env::temp_dir().join(format!("devctl_log_port_{}.log", std::process::id()));
        fs::write(&log_path, "Booting...\nServing HTTP on 0.0.0.0 port 9090 (http://0.0.0.0:9090/) ...\n").unwrap();
        let port = extract_port(&["python3".into(), "srv.py".into()], None, log_path.to_str());
        assert_eq!(port, Some(9090));
        let _ = fs::remove_file(&log_path);
    }

    #[test]
    fn test_classify_dev_process() {
        assert_eq!(classify_dev_process("node", &["node".into(), "vite".into()]), Some("js"));
        assert_eq!(classify_dev_process("java", &["java".into(), "-jar".into(), "app.jar".into()]), Some("jvm"));
        assert_eq!(classify_dev_process("python3", &["python3".into(), "-m".into(), "http.server".into()]), Some("python"));
        assert_eq!(classify_dev_process("cargo", &["cargo".into(), "run".into()]), Some("rust"));
        assert_eq!(classify_dev_process("postgres", &["postgres".into()]), Some("db"));
        assert_eq!(classify_dev_process("bash", &["bash".into()]), None);
        assert_eq!(classify_dev_process("python3", &["python3".into(), "/home/.local/bin/devctl".into(), "status".into()]), None);
    }
}
