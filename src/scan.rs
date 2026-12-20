use crate::procfs::{
    classify_dev_process, derive_name, detect_session, extract_port, is_pid_alive, list_proc_pids,
    read_proc_cmdline, read_proc_cwd, read_proc_environ, read_proc_stat, resolve_project, ProcStat,
};
use crate::registry::{load_registry_unlocked, ProjectInfo, RegistryLock, SessionInfo};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize)]
pub struct ProcessView {
    pub id: String,
    pub managed: bool,
    pub pid: i32,
    pub pgid: i32,
    pub name: String,
    pub command: Vec<String>,
    pub cmdline: String,
    pub cwd: String,
    pub project: ProjectInfo,
    pub port: Option<u16>,
    pub session: SessionInfo,
    pub alive: bool,
    pub status: String,
    pub started_at: Option<f64>,
    pub log_path: Option<String>,
    pub wrappers: Vec<String>,
}

pub fn session_with_liveness(session: Option<&SessionInfo>) -> SessionInfo {
    let Some(sess) = session else {
        return SessionInfo::orphan();
    };
    if sess.session_type == "orphan" {
        return sess.clone();
    }
    let Some(s_pid) = sess.pid else {
        return sess.clone();
    };
    if is_pid_alive(s_pid, None) {
        return sess.clone();
    }
    let mut dead_copy = sess.clone();
    dead_copy.dead_type = Some(sess.session_type.clone());
    dead_copy.session_type = "orphan".to_string();
    dead_copy.label = format!("orphan (dead {})", sess.session_type);
    dead_copy
}

struct DiscoveredProc {
    ppid: i32,
    comm: String,
    cmdline: Vec<String>,
}

fn has_managed_ancestor(
    pid: i32,
    all_stats: &HashMap<i32, ProcStat>,
    managed_pids: &HashSet<i32>,
) -> bool {
    let mut visited = HashSet::new();
    let mut cur = all_stats.get(&pid).map(|s| s.ppid).unwrap_or(0);
    while cur > 1 && !visited.contains(&cur) {
        if managed_pids.contains(&cur) {
            return true;
        }
        visited.insert(cur);
        cur = all_stats.get(&cur).map(|s| s.ppid).unwrap_or(0);
    }
    false
}

pub fn scan(include_dead: bool) -> Vec<ProcessView> {
    let reg = {
        let _lock = RegistryLock::acquire();
        load_registry_unlocked()
    };

    let mut results = Vec::new();
    let mut managed_pids = HashSet::new();

    // 1. Process managed entries
    for (entry_id, entry) in &reg.processes {
        let pid = entry.pid;
        let alive = is_pid_alive(pid, entry.starttime);
        if alive {
            managed_pids.insert(pid);
        } else if !include_dead {
            continue;
        }

        let cmdline = if alive {
            read_proc_cmdline(pid)
        } else {
            entry.command.clone()
        };
        let env = if alive {
            read_proc_environ(pid)
        } else {
            HashMap::new()
        };
        let port = entry
            .port
            .or_else(|| extract_port(&cmdline, Some(&env), entry.log_path.as_deref()));

        let session = if alive {
            session_with_liveness(entry.session.as_ref())
        } else {
            entry.session.clone().unwrap_or_else(|| SessionInfo {
                session_type: "orphan".to_string(),
                id: None,
                pid: None,
                label: "stopped".to_string(),
                dead_type: None,
            })
        };

        let name = if entry.name.is_empty() {
            derive_name(&cmdline, "dev")
        } else {
            entry.name.clone()
        };
        let cmdline_str = if !cmdline.is_empty() {
            cmdline.join(" ")
        } else {
            entry.cmdline.clone()
        };
        let project = entry
            .project
            .clone()
            .unwrap_or_else(|| resolve_project(Some(&entry.cwd)));

        results.push(ProcessView {
            id: entry_id.clone(),
            managed: true,
            pid,
            pgid: entry.pgid.unwrap_or(pid),
            name,
            command: cmdline,
            cmdline: cmdline_str,
            cwd: entry.cwd.clone(),
            project,
            port,
            session,
            alive,
            status: if alive { "running" } else { "stopped" }.to_string(),
            started_at: entry.started_at,
            log_path: entry.log_path.clone(),
            wrappers: Vec::new(),
        });
    }

    // 2. Discover live /proc dev processes
    let mut raw_discovered: HashMap<i32, DiscoveredProc> = HashMap::new();
    let mut all_stats: HashMap<i32, ProcStat> = HashMap::new();

    for pid in list_proc_pids() {
        let Some(stat) = read_proc_stat(pid) else {
            continue;
        };
        if stat.state == 'Z' {
            continue;
        }
        let ppid = stat.ppid;
        let comm = stat.comm.clone();
        all_stats.insert(pid, stat);

        if managed_pids.contains(&pid) {
            continue;
        }
        let cmdline = read_proc_cmdline(pid);
        if cmdline.is_empty() {
            continue;
        }
        if classify_dev_process(&comm, &cmdline).is_none() {
            continue;
        }
        raw_discovered.insert(
            pid,
            DiscoveredProc {
                ppid,
                comm,
                cmdline,
            },
        );
    }

    let unmanaged: HashMap<i32, DiscoveredProc> = raw_discovered
        .into_iter()
        .filter(|(pid, _)| !has_managed_ancestor(*pid, &all_stats, &managed_pids))
        .collect();

    let parent_pids_in_unmanaged: HashSet<i32> = unmanaged
        .values()
        .filter(|info| unmanaged.contains_key(&info.ppid))
        .map(|info| info.ppid)
        .collect();

    for (&pid, info) in &unmanaged {
        if parent_pids_in_unmanaged.contains(&pid) {
            continue;
        }
        let mut wrappers = Vec::new();
        let mut cur_ppid = info.ppid;
        let mut visited = HashSet::from([pid]);
        while let Some(parent_info) = unmanaged.get(&cur_ppid) {
            if visited.contains(&cur_ppid) {
                break;
            }
            visited.insert(cur_ppid);
            wrappers.push(parent_info.cmdline.join(" "));
            cur_ppid = parent_info.ppid;
        }
        wrappers.reverse();

        let env = read_proc_environ(pid);
        let cwd = read_proc_cwd(pid);
        let port = extract_port(&info.cmdline, Some(&env), None);
        let session = detect_session(pid);
        let pgid = all_stats.get(&pid).map(|s| s.pgrp).unwrap_or(pid);

        results.push(ProcessView {
            id: format!("pid:{pid}"),
            managed: false,
            pid,
            pgid,
            name: derive_name(&info.cmdline, &info.comm),
            command: info.cmdline.clone(),
            cmdline: info.cmdline.join(" "),
            cwd: cwd.clone().unwrap_or_default(),
            project: resolve_project(cwd.as_deref()),
            port,
            session,
            alive: true,
            status: "running".to_string(),
            started_at: None,
            log_path: None,
            wrappers,
        });
    }

    results.sort_by(|a, b| {
        (!a.alive)
            .cmp(&(!b.alive))
            .then_with(|| (!a.managed).cmp(&(!b.managed)))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    results
}
