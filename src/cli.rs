use crate::hooks::{cmd_hook_pre_tool, cmd_hook_session_start};
use crate::procfs::{
    derive_name, detect_session, extract_port, is_pid_alive, read_proc_cmdline, read_proc_stat,
    resolve_project,
};
use crate::registry::{
    ensure_data_dirs, gen_hex_id, get_data_dir, get_logs_dir, home_dir, load_registry_unlocked,
    now_epoch_secs, save_registry_unlocked, RegistryEntry, RegistryLock,
};
use crate::scan::{scan, session_with_liveness, ProcessView};
use serde_json::json;
use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

fn print_help() {
    println!(
        "usage: devctl <subcommand> [options]

Cross-session dev process orchestrator

subcommands:
  status [--compact] [--json] [--all]     Show managed and discovered dev processes
  run [--name NAME] [--port PORT] [--cwd DIR] [--fg] -- <cmd...>
                                          Launch and register a dev process
  stop <target> [--force] [--project NAME]
                                          Stop a running process (id, pid, name, or 'all')
  clean [--orphans] [--dry-run]           Clean dead entries (and optionally orphans)
  logs <target> [-n LINES] [-f]           View logs for a managed process
  doctor                                  Check devctl health and integrations
  hook-session-start                      Agy SessionStart hook
  hook-pre-tool                           Agy PreToolUse hook"
    );
}

fn cmd_status(args: &[String]) -> i32 {
    let mut compact = false;
    let mut json_out = false;
    let mut all = false;

    for arg in args {
        match arg.as_str() {
            "--compact" => compact = true,
            "--json" => json_out = true,
            "--all" => all = true,
            "-h" | "--help" => {
                println!("usage: devctl status [--compact] [--json] [--all]");
                return 0;
            }
            other => {
                eprintln!("devctl status: unknown option: {other}");
                return 2;
            }
        }
    }

    let procs = scan(all);

    if json_out {
        let summary = json!({
            "total": procs.len(),
            "running": procs.iter().filter(|p| p.alive).count(),
            "managed": procs.iter().filter(|p| p.managed).count(),
            "unmanaged": procs.iter().filter(|p| !p.managed).count(),
            "orphans": procs.iter().filter(|p| p.alive && p.session.session_type == "orphan").count(),
        });
        let out = json!({
            "processes": procs,
            "summary": summary,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return 0;
    }

    if compact {
        let alive_procs: Vec<&ProcessView> = procs.iter().filter(|p| p.alive).collect();
        if alive_procs.is_empty() {
            return 0;
        }
        let parts: Vec<String> = alive_procs
            .iter()
            .map(|p| {
                let port_s = p.port.map(|pt| format!(":{pt}")).unwrap_or_default();
                let sess_s = if p.session.label.is_empty() {
                    "orphan"
                } else {
                    &p.session.label
                };
                format!("{}({}{}, {})", p.name, p.id, port_s, sess_s)
            })
            .collect();
        println!(
            "[devctl] {} active: {}",
            alive_procs.len(),
            parts.join(", ")
        );
        return 0;
    }

    if procs.is_empty() {
        println!("No dev processes running.");
        return 0;
    }

    let header = format!(
        "{:<10} {:<7} {:<18} {:<6} {:<16} {:<18} {:<8} COMMAND",
        "ID", "PID", "NAME", "PORT", "PROJECT", "SESSION", "STATUS"
    );
    println!("{header}");
    println!("{}", "-".repeat(header.len()));
    for p in &procs {
        let port_s = p
            .port
            .map(|pt| pt.to_string())
            .unwrap_or_else(|| "-".to_string());
        let proj_s = if p.project.name.is_empty() {
            "-".to_string()
        } else {
            truncate_chars(&p.project.name, 15)
        };
        let sess_s = if p.session.label.is_empty() {
            "-".to_string()
        } else {
            truncate_chars(&p.session.label, 17)
        };
        let cmd_s = truncate_chars(&p.cmdline, 60);
        println!(
            "{:<10} {:<7} {:<18} {:<6} {:<16} {:<18} {:<8} {}",
            p.id,
            p.pid,
            truncate_chars(&p.name, 17),
            port_s,
            proj_s,
            sess_s,
            p.status,
            cmd_s
        );
    }
    0
}

fn cmd_run(args: &[String]) -> i32 {
    let mut name_opt: Option<String> = None;
    let mut port_opt: Option<u16> = None;
    let mut cwd_opt: Option<String> = None;
    let mut fg = false;
    let mut cmd: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                cmd.extend(args[i + 1..].iter().cloned());
                break;
            }
            "--name" => {
                if i + 1 >= args.len() {
                    eprintln!("devctl run: --name requires a value");
                    return 2;
                }
                name_opt = Some(args[i + 1].clone());
                i += 2;
            }
            "--port" => {
                if i + 1 >= args.len() {
                    eprintln!("devctl run: --port requires a value");
                    return 2;
                }
                match args[i + 1].parse::<u16>() {
                    Ok(p) if p >= 1 => port_opt = Some(p),
                    _ => {
                        eprintln!("devctl run: invalid port: {}", args[i + 1]);
                        return 2;
                    }
                }
                i += 2;
            }
            "--cwd" => {
                if i + 1 >= args.len() {
                    eprintln!("devctl run: --cwd requires a value");
                    return 2;
                }
                cwd_opt = Some(args[i + 1].clone());
                i += 2;
            }
            "--fg" => {
                fg = true;
                i += 1;
            }
            "-h" | "--help" => {
                println!("usage: devctl run [--name NAME] [--port PORT] [--cwd DIR] [--fg] -- <cmd...>");
                return 0;
            }
            other if other.starts_with('-') => {
                eprintln!("devctl run: unknown option: {other}");
                return 2;
            }
            _ => {
                cmd.extend(args[i..].iter().cloned());
                break;
            }
        }
    }

    if cmd.is_empty() {
        eprintln!("devctl run: missing command after --");
        return 2;
    }

    let cwd_path = match cwd_opt {
        Some(c) => {
            let p = Path::new(&c);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                env::current_dir().unwrap_or_default().join(p)
            }
        }
        None => env::current_dir().unwrap_or_else(|_| Path::new(".").to_path_buf()),
    };
    if !cwd_path.is_dir() {
        eprintln!("devctl run: cwd does not exist: {}", cwd_path.display());
        return 1;
    }
    let cwd = cwd_path.to_string_lossy().into_owned();

    if let Err(e) = ensure_data_dirs() {
        eprintln!("devctl run: failed to create data dir: {e}");
        return 1;
    }

    let proc_id = gen_hex_id();
    let name = name_opt.unwrap_or_else(|| derive_name(&cmd, "dev"));
    let env_map: HashMap<String, String> = env::vars().collect();
    let port = port_opt.or_else(|| extract_port(&cmd, Some(&env_map), None));
    let project = resolve_project(Some(&cwd));
    let session = detect_session(std::process::id() as i32);
    let log_path = get_logs_dir()
        .join(format!("{proc_id}.log"))
        .to_string_lossy()
        .into_owned();

    if fg {
        let mut log_f = match OpenOptions::new().create(true).append(true).open(&log_path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("devctl run: failed to open log file: {e}");
                return 1;
            }
        };

        let Ok((reader, writer)) = io::pipe() else {
            eprintln!("devctl run: failed to create pipe");
            return 1;
        };
        let Ok(writer2) = writer.try_clone() else {
            eprintln!("devctl run: failed to clone pipe");
            return 1;
        };

        let mut child = match Command::new(&cmd[0])
            .args(&cmd[1..])
            .current_dir(&cwd)
            .stdout(Stdio::from(writer))
            .stderr(Stdio::from(writer2))
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("devctl run: failed to spawn {}: {e}", cmd[0]);
                return 1;
            }
        };

        let pid = child.id() as i32;
        let stat = read_proc_stat(pid);
        let entry = RegistryEntry {
            id: proc_id.clone(),
            name,
            pid,
            pgid: Some(stat.as_ref().map(|s| s.pgrp).unwrap_or(pid)),
            starttime: stat.as_ref().map(|s| s.starttime),
            command: cmd.clone(),
            cmdline: cmd.join(" "),
            cwd,
            project: Some(project),
            port,
            log_path: Some(log_path),
            started_at: Some(now_epoch_secs()),
            stopped_at: None,
            session: Some(session),
            status: "running".to_string(),
        };
        if let Ok(_lock) = RegistryLock::acquire() {
            let mut reg = load_registry_unlocked();
            reg.processes.insert(proc_id.clone(), entry);
            let _ = save_registry_unlocked(&reg);
        }

        let mut buf_reader = BufReader::new(reader);
        let mut line = String::new();
        loop {
            line.clear();
            match buf_reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let _ = io::stdout().write_all(line.as_bytes());
                    let _ = io::stdout().flush();
                    let _ = log_f.write_all(line.as_bytes());
                    let _ = log_f.flush();
                }
                Err(_) => break,
            }
        }

        let rc = child.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
        if let Ok(_lock) = RegistryLock::acquire() {
            let mut reg = load_registry_unlocked();
            if let Some(e) = reg.processes.get_mut(&proc_id) {
                e.status = "stopped".to_string();
                e.stopped_at = Some(now_epoch_secs());
            }
            let _ = save_registry_unlocked(&reg);
        }
        return rc;
    }

    // Background mode
    let log_f = match OpenOptions::new().create(true).append(true).open(&log_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("devctl run: failed to open log file: {e}");
            return 1;
        }
    };
    let log_f_err = match log_f.try_clone() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("devctl run: failed to clone log fd: {e}");
            return 1;
        }
    };

    let mut command = Command::new(&cmd[0]);
    command
        .args(&cmd[1..])
        .current_dir(&cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_f))
        .stderr(Stdio::from(log_f_err));

    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("devctl run: failed to spawn {}: {e}", cmd[0]);
            return 1;
        }
    };

    let pid = child.id() as i32;
    thread::sleep(Duration::from_millis(50));
    let stat = read_proc_stat(pid);

    let entry = RegistryEntry {
        id: proc_id.clone(),
        name: name.clone(),
        pid,
        pgid: Some(stat.as_ref().map(|s| s.pgrp).unwrap_or(pid)),
        starttime: stat.as_ref().map(|s| s.starttime),
        command: cmd.clone(),
        cmdline: cmd.join(" "),
        cwd,
        project: Some(project),
        port,
        log_path: Some(log_path.clone()),
        started_at: Some(now_epoch_secs()),
        stopped_at: None,
        session: Some(session),
        status: "running".to_string(),
    };

    if let Ok(_lock) = RegistryLock::acquire() {
        let mut reg = load_registry_unlocked();
        reg.processes.insert(proc_id.clone(), entry);
        if let Err(e) = save_registry_unlocked(&reg) {
            eprintln!("devctl run: failed to save registry: {e}");
            return 1;
        }
    }

    let port_info = port.map(|p| format!(" port={p}")).unwrap_or_default();
    println!("Started {name} (id={proc_id} pid={pid}{port_info}) -> {log_path}");
    0
}

fn send_signal(pid: i32, pgid: Option<i32>, sig: i32) -> bool {
    let rc = if pgid == Some(pid) {
        unsafe { libc::killpg(pid, sig) }
    } else {
        unsafe { libc::kill(pid, sig) }
    };
    if rc == 0 {
        return true;
    }
    unsafe { libc::kill(pid, sig) == 0 }
}

fn terminate_pid(pid: i32, pgid: Option<i32>, force: bool, starttime: Option<u64>) -> bool {
    if !is_pid_alive(pid, starttime) {
        return false;
    }
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    if !send_signal(pid, pgid, sig) {
        return false;
    }
    if force {
        return true;
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !is_pid_alive(pid, starttime) {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }

    let _ = send_signal(pid, pgid, libc::SIGKILL);
    true
}

fn cmd_stop(args: &[String]) -> i32 {
    let mut target_opt: Option<String> = None;
    let mut force = false;
    let mut project_filter: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--force" => {
                force = true;
                i += 1;
            }
            "--project" => {
                if i + 1 >= args.len() {
                    eprintln!("devctl stop: --project requires a value");
                    return 2;
                }
                project_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "-h" | "--help" => {
                println!("usage: devctl stop <id|pid|name|all> [--force] [--project NAME]");
                return 0;
            }
            other if other.starts_with('-') => {
                eprintln!("devctl stop: unknown option: {other}");
                return 2;
            }
            val => {
                if target_opt.is_none() {
                    target_opt = Some(val.to_string());
                }
                i += 1;
            }
        }
    }

    let Some(target) = target_opt else {
        eprintln!("devctl stop: missing target");
        return 2;
    };

    let procs = scan(false);
    let target_pid = target.parse::<i32>().ok();

    let matched: Vec<ProcessView> = procs
        .into_iter()
        .filter(|p| {
            if let Some(ref pf) = project_filter {
                if &p.project.name != pf {
                    return false;
                }
            }
            if target == "all" {
                p.managed || project_filter.is_some()
            } else {
                p.id == target || p.name == target || target_pid == Some(p.pid)
            }
        })
        .collect();

    if matched.is_empty() {
        eprintln!("No matching running process for '{target}'.");
        return 1;
    }

    if let Ok(_lock) = RegistryLock::acquire() {
        let mut reg = load_registry_unlocked();
        for p in &matched {
            let starttime = reg.processes.get(&p.id).and_then(|e| e.starttime);
            terminate_pid(p.pid, Some(p.pgid), force, starttime);
            if let Some(entry) = reg.processes.get_mut(&p.id) {
                entry.status = "stopped".to_string();
                entry.stopped_at = Some(now_epoch_secs());
            }
            println!("Stopped {} (id={} pid={})", p.name, p.id, p.pid);
        }
        let _ = save_registry_unlocked(&reg);
    }
    0
}

fn cmd_clean(args: &[String]) -> i32 {
    let mut orphans = false;
    let mut dry_run = false;

    for arg in args {
        match arg.as_str() {
            "--orphans" => orphans = true,
            "--dry-run" => dry_run = true,
            "-h" | "--help" => {
                println!("usage: devctl clean [--orphans] [--dry-run]");
                return 0;
            }
            other => {
                eprintln!("devctl clean: unknown option: {other}");
                return 2;
            }
        }
    }

    let Ok(_lock) = RegistryLock::acquire() else {
        eprintln!("devctl clean: failed to acquire lock");
        return 1;
    };
    let mut reg = load_registry_unlocked();
    let mut to_remove: Vec<String> = Vec::new();
    let mut to_kill: Vec<(String, RegistryEntry)> = Vec::new();

    for (entry_id, entry) in &reg.processes {
        let alive = is_pid_alive(entry.pid, entry.starttime);
        if !alive {
            to_remove.push(entry_id.clone());
        } else if orphans {
            let sess = session_with_liveness(entry.session.as_ref());
            if sess.session_type == "orphan" {
                to_kill.push((entry_id.clone(), entry.clone()));
                to_remove.push(entry_id.clone());
            }
        }
    }

    if dry_run {
        println!(
            "[dry-run] Would stop {} orphan(s) and remove {} registry entry(s).",
            to_kill.len(),
            to_remove.len()
        );
        for eid in &to_remove {
            if let Some(e) = reg.processes.get(eid) {
                println!("  - {} ({} pid={})", eid, e.name, e.pid);
            }
        }
        return 0;
    }

    for (eid, entry) in &to_kill {
        terminate_pid(entry.pid, entry.pgid, false, entry.starttime);
        println!("Stopped orphan {} (id={} pid={})", entry.name, eid, entry.pid);
    }

    let removed_count = to_remove.len();
    for eid in &to_remove {
        reg.processes.remove(eid);
    }
    let _ = save_registry_unlocked(&reg);
    println!("Cleaned {removed_count} entry(s).");
    0
}

fn cmd_logs(args: &[String]) -> i32 {
    let mut target_opt: Option<String> = None;
    let mut lines_count: usize = 50;
    let mut follow = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-n" | "--lines" => {
                if i + 1 >= args.len() {
                    eprintln!("devctl logs: -n/--lines requires a value");
                    return 2;
                }
                match args[i + 1].parse::<usize>() {
                    Ok(n) => lines_count = n,
                    Err(_) => {
                        eprintln!("devctl logs: invalid line count: {}", args[i + 1]);
                        return 2;
                    }
                }
                i += 2;
            }
            "-f" | "--follow" => {
                follow = true;
                i += 1;
            }
            "-h" | "--help" => {
                println!("usage: devctl logs <id|pid|name> [-n LINES] [-f]");
                return 0;
            }
            other if other.starts_with('-') => {
                eprintln!("devctl logs: unknown option: {other}");
                return 2;
            }
            val => {
                if target_opt.is_none() {
                    target_opt = Some(val.to_string());
                }
                i += 1;
            }
        }
    }

    let Some(target) = target_opt else {
        eprintln!("devctl logs: missing target");
        return 2;
    };

    let reg = {
        let _lock = RegistryLock::acquire();
        load_registry_unlocked()
    };

    let target_pid = target.parse::<i32>().ok();
    let target_entry = reg.processes.iter().find_map(|(eid, entry)| {
        if eid == &target || entry.name == target || target_pid == Some(entry.pid) {
            Some(entry)
        } else {
            None
        }
    });

    let Some(entry) = target_entry else {
        eprintln!("No managed process found for '{target}'.");
        return 1;
    };

    let log_path_str = entry.log_path.as_deref().unwrap_or("");
    let log_path = Path::new(log_path_str);
    if log_path_str.is_empty() || !log_path.exists() {
        eprintln!("Log file does not exist: {log_path_str}");
        return 1;
    }

    let Ok(content) = fs::read_to_string(log_path) else {
        eprintln!("Failed to read log file: {log_path_str}");
        return 1;
    };
    let all_lines: Vec<&str> = content.lines().collect();
    let start = all_lines.len().saturating_sub(lines_count);
    for line in &all_lines[start..] {
        println!("{line}");
    }

    if follow {
        if let Ok(mut f) = File::open(log_path) {
            let _ = f.seek(SeekFrom::End(0));
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match f.read_to_end(&mut buf) {
                    Ok(0) => thread::sleep(Duration::from_millis(200)),
                    Ok(_) => {
                        let _ = io::stdout().write_all(&buf);
                        let _ = io::stdout().flush();
                    }
                    Err(_) => break,
                }
            }
        }
    }
    0
}

fn cmd_doctor() -> i32 {
    let home = home_dir();
    let mut checks: Vec<(&str, bool, String)> = Vec::new();

    checks.push((
        "Rust binary",
        true,
        format!("devctl {} (native)", env!("CARGO_PKG_VERSION")),
    ));

    let bin_path = home.join(".local").join("bin").join("devctl");
    let bin_exists = fs::symlink_metadata(&bin_path).is_ok() || bin_path.exists();
    checks.push((
        "~/.local/bin/devctl",
        bin_exists,
        bin_path.to_string_lossy().into_owned(),
    ));

    let local_bin = home.join(".local").join("bin");
    let in_path = env::var_os("PATH")
        .map(|p| env::split_paths(&p).any(|entry| entry == local_bin))
        .unwrap_or(false);
    checks.push((
        "~/.local/bin in PATH",
        in_path,
        if in_path { "ok" } else { "missing from PATH" }.to_string(),
    ));

    let _ = ensure_data_dirs();
    let data_dir = get_data_dir();
    let writable = fs::metadata(&data_dir)
        .map(|m| (m.mode() & 0o200) != 0)
        .unwrap_or(false);
    checks.push((
        "Data dir writable",
        writable,
        data_dir.to_string_lossy().into_owned(),
    ));

    let self_pid = std::process::id() as i32;
    let proc_ok = read_proc_stat(self_pid).is_some() && !read_proc_cmdline(self_pid).is_empty();
    checks.push((
        "/proc/<pid> readable",
        proc_ok,
        if proc_ok {
            "stat/cmdline/environ ok"
        } else {
            "failed"
        }
        .to_string(),
    ));

    let integrations = [
        ("Agy GEMINI.md", home.join(".gemini/config/GEMINI.md")),
        ("Agy hooks.json", home.join(".gemini/config/hooks.json")),
        ("Claude CLAUDE.md", home.join(".claude/CLAUDE.md")),
        ("Claude settings.json", home.join(".claude/settings.json")),
        ("Shell ~/.bashrc", home.join(".bashrc")),
    ];
    for (label, path) in integrations {
        let exists = path.exists();
        let has_devctl = exists
            && fs::read_to_string(&path)
                .map(|c| c.contains("devctl"))
                .unwrap_or(false);
        let detail = if has_devctl {
            "wired"
        } else if exists {
            "exists (unwired)"
        } else {
            "missing"
        };
        checks.push((label, exists && has_devctl, detail.to_string()));
    }

    let reg = {
        let _lock = RegistryLock::acquire();
        load_registry_unlocked()
    };
    let total_reg = reg.processes.len();
    let dead_reg = reg
        .processes
        .values()
        .filter(|e| !is_pid_alive(e.pid, e.starttime))
        .count();
    checks.push((
        "Registry entries",
        true,
        format!("{total_reg} total, {dead_reg} dead"),
    ));

    let mut all_ok = true;
    for (name, ok, detail) in checks {
        let mark = if ok { "OK" } else { "WARN" };
        if !ok {
            all_ok = false;
        }
        println!("[{mark:<4}] {name:<26} {detail}");
    }
    if all_ok { 0 } else { 1 }
}

pub fn dispatch(args: &[String]) -> i32 {
    if args.is_empty() {
        print_help();
        return 2;
    }
    match args[0].as_str() {
        "-h" | "--help" => {
            print_help();
            0
        }
        "-V" | "--version" => {
            println!("devctl {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "status" => cmd_status(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "stop" => cmd_stop(&args[1..]),
        "clean" => cmd_clean(&args[1..]),
        "logs" => cmd_logs(&args[1..]),
        "doctor" => cmd_doctor(),
        "hook-session-start" => cmd_hook_session_start(),
        "hook-pre-tool" => cmd_hook_pre_tool(),
        other => {
            eprintln!("devctl: unknown subcommand '{other}'");
            print_help();
            2
        }
    }
}
