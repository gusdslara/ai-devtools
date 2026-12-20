#!/data/data/com.termux/files/usr/bin/env python3
"""devctl — Cross-session dev process orchestrator for Termux."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Paths & Constants
# ---------------------------------------------------------------------------

def get_data_dir() -> Path:
    """Return the devctl data directory, respecting DEVCTL_DATA_DIR."""
    override = os.environ.get("DEVCTL_DATA_DIR")
    if override:
        return Path(override)
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "devctl"


def get_registry_path() -> Path:
    return get_data_dir() / "registry.json"


def get_lock_path() -> Path:
    return get_data_dir() / "registry.lock"


def get_logs_dir() -> Path:
    return get_data_dir() / "logs"


DEV_BINARIES: dict[str, str] = {
    # JS / TS
    "node": "js",
    "npm": "js",
    "npx": "js",
    "pnpm": "js",
    "yarn": "js",
    "bun": "js",
    "deno": "js",
    "vite": "js",
    "next": "js",
    "nuxt": "js",
    "webpack": "js",
    "esbuild": "js",
    "tsx": "js",
    "ts-node": "js",
    "nodemon": "js",
    "astro": "js",
    "turbo": "js",
    "vitest": "js",
    "jest": "js",
    # JVM / Kotlin / Maven / Gradle
    "java": "jvm",
    "javaw": "jvm",
    "kotlin": "jvm",
    "kotlinc": "jvm",
    "mvn": "jvm",
    "mvnw": "jvm",
    "gradle": "jvm",
    "gradlew": "jvm",
    # Python
    "python": "python",
    "python3": "python",
    "python3.14": "python",
    "uvicorn": "python",
    "gunicorn": "python",
    "fastapi": "python",
    "flask": "python",
    "pytest": "python",
    "celery": "python",
    "streamlit": "python",
    "gradio": "python",
    "jupyter": "python",
    # Go
    "go": "go",
    "air": "go",
    "dlv": "go",
    # Rust
    "cargo": "rust",
    "rustc": "rust",
    "bacon": "rust",
    # C / C++
    "cmake": "c_cpp",
    "make": "c_cpp",
    "ninja": "c_cpp",
    "meson": "c_cpp",
    "gdb": "c_cpp",
    "lldb": "c_cpp",
    # PHP
    "php": "php",
    "composer": "php",
    # Databases
    "postgres": "db",
    "mysqld": "db",
    "mariadbd": "db",
    "redis-server": "db",
    "mongod": "db",
    "clickhouse-server": "db",
    "meilisearch": "db",
    "minio": "db",
}

SHELL_COMMS = {"bash", "zsh", "fish", "sh", "dash", "ash", "tmux", "tmux: server", "tmux: client"}
IGNORED_COMMS = {"devctl", "devctl.py", "agy", "claude", "sshd", "logcat", "init"}

DEV_SERVER_CMD_PATTERNS = [
    re.compile(r"\b(npm|pnpm|yarn|bun)\s+(run\s+)?(dev|start|serve|preview|watch)\b"),
    re.compile(r"\b(vite|next\s+dev|nuxt\s+dev|astro\s+dev|nodemon|tsx\s+watch)\b"),
    re.compile(r"\bpython3?\s+-m\s+(http\.server|uvicorn|flask|gunicorn|streamlit)\b"),
    re.compile(r"\b(uvicorn|gunicorn|flask\s+run|fastapi\s+dev)\b"),
    re.compile(r"\bmanage\.py\s+runserver\b"),
    re.compile(r"\bcargo\s+(run|watch)\b"),
    re.compile(r"\bgo\s+run\b"),
    re.compile(r"\b(mvn|mvnw)\s+.*(spring-boot:run|quarkus:dev)\b"),
    re.compile(r"\b(gradle|gradlew)\s+.*bootRun\b"),
    re.compile(r"\bphp\s+(-S|artisan\s+serve)\b"),
    re.compile(r"\b(redis-server|mongod|postgres)\b"),
]

# ---------------------------------------------------------------------------
# Pure-Python /proc/<pid> Parser
# ---------------------------------------------------------------------------

def read_proc_stat(pid: int) -> dict[str, Any] | None:
    """Parse /proc/<pid>/stat safely, returning None on missing/unreadable pid."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace").strip()
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        return None

    lparen = raw.find("(")
    rparen = raw.rfind(")")
    if lparen == -1 or rparen == -1 or rparen <= lparen:
        return None

    comm = raw[lparen + 1 : rparen]
    rest = raw[rparen + 2 :].split()
    if len(rest) < 20:
        return None

    try:
        return {
            "pid": pid,
            "comm": comm,
            "state": rest[0],
            "ppid": int(rest[1]),
            "pgrp": int(rest[2]),
            "session": int(rest[3]),
            "starttime": int(rest[19]),
        }
    except (ValueError, IndexError):
        return None


def read_proc_cmdline(pid: int) -> list[str]:
    """Read /proc/<pid>/cmdline as a list of arguments."""
    try:
        data = Path(f"/proc/{pid}/cmdline").read_bytes()
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        return []
    if not data:
        return []
    parts = data.split(b"\x00")
    if parts and parts[-1] == b"":
        parts = parts[:-1]
    return [p.decode("utf-8", errors="replace") for p in parts if p]


def read_proc_environ(pid: int) -> dict[str, str]:
    """Read /proc/<pid>/environ into a dict."""
    try:
        data = Path(f"/proc/{pid}/environ").read_bytes()
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        return {}
    env: dict[str, str] = {}
    for item in data.split(b"\x00"):
        if not item:
            continue
        decoded = item.decode("utf-8", errors="replace")
        if "=" in decoded:
            k, v = decoded.split("=", 1)
            env[k] = v
    return env


def read_proc_cwd(pid: int) -> str | None:
    """Resolve /proc/<pid>/cwd symlink."""
    try:
        return os.readlink(f"/proc/{pid}/cwd")
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        return None


def read_proc_tty(pid: int) -> str | None:
    """Resolve /proc/<pid>/fd/0 if it points to a tty/pts."""
    try:
        target = os.readlink(f"/proc/{pid}/fd/0")
        if target.startswith("/dev/pts/") or target.startswith("/dev/tty"):
            return target
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        pass
    return None


def is_pid_alive(pid: int, expected_starttime: int | None = None) -> bool:
    """Check if PID is alive (non-zombie) and optionally matches starttime."""
    stat = read_proc_stat(pid)
    if not stat:
        return False
    if stat["state"] == "Z":
        return False
    if expected_starttime is not None and stat["starttime"] != expected_starttime:
        return False
    return True


def list_proc_pids() -> list[int]:
    """List numeric PIDs visible in /proc."""
    pids: list[int] = []
    try:
        for entry in os.scandir("/proc"):
            if entry.name.isdigit():
                pids.append(int(entry.name))
    except OSError:
        pass
    return pids


# ---------------------------------------------------------------------------
# Session & Project Detection
# ---------------------------------------------------------------------------

def detect_session(pid: int) -> dict[str, Any]:
    """Walk ancestors of pid (with cycle guard) to identify agy/claude/shell/orphan."""
    visited: set[int] = set()
    cur = pid
    shell_candidate: dict[str, Any] | None = None
    tty = read_proc_tty(pid)

    # First pass: check agy / claude markers along the ancestor chain.
    # Remember the highest ancestor with the marker if possible so we don't
    # anchor session.pid to an ephemeral child like `devctl` itself.
    agy_match: dict[str, Any] | None = None
    claude_match: dict[str, Any] | None = None

    for _ in range(64):
        if cur <= 1 or cur in visited:
            break
        visited.add(cur)

        stat = read_proc_stat(cur)
        if not stat:
            break
        env = read_proc_environ(cur)
        comm = stat["comm"]
        cmdline = read_proc_cmdline(cur)
        cmd_str = " ".join(cmdline).lower()

        conv_id = env.get("ANTIGRAVITY_CONVERSATION_ID") or env.get("CONVERSATION_ID")
        if conv_id or "antigravity" in cmd_str or comm == "agy":
            label_id = conv_id[:8] if conv_id else str(cur)
            # Prefer a non-ephemeral ancestor (skip cur == pid when cur is devctl)
            anchor_pid = cur if cur != pid or comm not in ("devctl", "devctl.py", "python3") else stat["ppid"]
            if anchor_pid <= 1:
                anchor_pid = cur
            agy_match = {
                "type": "agy",
                "id": conv_id or str(cur),
                "pid": anchor_pid,
                "label": f"agy:{label_id}",
            }

        claude_id = env.get("CLAUDE_SESSION_ID")
        if claude_id or comm == "claude":
            label_id = claude_id[:8] if claude_id else str(cur)
            anchor_pid = cur if cur != pid or comm not in ("devctl", "devctl.py", "python3") else stat["ppid"]
            if anchor_pid <= 1:
                anchor_pid = cur
            claude_match = {
                "type": "claude",
                "id": claude_id or str(cur),
                "pid": anchor_pid,
                "label": f"claude:{label_id}",
            }

        if shell_candidate is None:
            tmux_pane = env.get("TMUX_PANE")
            if comm in SHELL_COMMS or tmux_pane:
                ident = tmux_pane or tty or str(cur)
                shell_candidate = {
                    "type": "shell",
                    "id": ident,
                    "pid": cur,
                    "label": f"shell:{ident}",
                }

        ppid = stat["ppid"]
        if ppid <= 1 or ppid == cur:
            break
        cur = ppid

    if agy_match:
        return agy_match
    if claude_match:
        return claude_match
    if shell_candidate:
        return shell_candidate
    if tty:
        return {"type": "shell", "id": tty, "pid": pid, "label": f"shell:{tty}"}
    return {"type": "orphan", "id": None, "pid": None, "label": "orphan"}


def resolve_project(cwd: str | Path | None) -> dict[str, str]:
    """Walk up from cwd to find .git root and project name."""
    if not cwd:
        return {"name": "unknown", "root": ""}
    path = Path(cwd)
    try:
        path = path.resolve()
    except OSError:
        pass

    cur = path
    while True:
        if (cur / ".git").exists():
            return {"name": cur.name or str(cur), "root": str(cur)}
        if cur.parent == cur:
            break
        cur = cur.parent

    return {"name": path.name or str(path), "root": str(path)}


# ---------------------------------------------------------------------------
# Registry Storage (Locked + Atomic)
# ---------------------------------------------------------------------------

def ensure_data_dirs() -> None:
    get_data_dir().mkdir(parents=True, exist_ok=True)
    get_logs_dir().mkdir(parents=True, exist_ok=True)


@contextmanager
def registry_lock():
    """Acquire exclusive advisory flock on registry.lock."""
    ensure_data_dirs()
    lock_path = get_lock_path()
    with open(lock_path, "a+", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def load_registry_unlocked() -> dict[str, Any]:
    """Read registry.json without acquiring lock (caller must hold lock or read-only)."""
    reg_path = get_registry_path()
    if not reg_path.exists():
        return {"version": 1, "processes": {}}
    try:
        data = json.loads(reg_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("processes"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"version": 1, "processes": {}}


def save_registry_unlocked(data: dict[str, Any]) -> None:
    """Atomically write registry.json via temp file + os.replace."""
    ensure_data_dirs()
    reg_path = get_registry_path()
    tmp_path = reg_path.with_name(f"registry.json.tmp.{os.getpid()}")
    tmp_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, reg_path)


# ---------------------------------------------------------------------------
# Port & Process Classification Helpers
# ---------------------------------------------------------------------------

PORT_CMD_REGEXES = [
    re.compile(r"(?:--port|-p)[=\s](\d{2,5})\b"),
    re.compile(r"(?:-p)(\d{2,5})\b"),
    re.compile(r"-Dserver\.port=(\d{2,5})\b"),
    re.compile(r"(?:0\.0\.0\.0|127\.0\.0\.1|localhost|\*):(\d{2,5})\b"),
    re.compile(r"\bhttp\.server\s+(\d{2,5})\b"),
]

PORT_LOG_REGEXES = [
    re.compile(r"(?:listening|started|running|serving).*?(?:port|:)\s*(\d{2,5})\b", re.IGNORECASE),
    re.compile(r"(?:https?://)?(?:0\.0\.0\.0|127\.0\.0\.1|localhost):(\d{2,5})\b"),
]


def extract_port(cmdline: list[str], env: dict[str, str] | None = None, log_path: str | None = None) -> int | None:
    """Extract listening port from cmdline, environment, or log tail."""
    cmd_str = " ".join(cmdline)
    for rx in PORT_CMD_REGEXES:
        m = rx.search(cmd_str)
        if m:
            port = int(m.group(1))
            if 1 <= port <= 65535:
                return port

    if env and "PORT" in env and env["PORT"].isdigit():
        port = int(env["PORT"])
        if 1 <= port <= 65535:
            return port

    if log_path:
        lp = Path(log_path)
        if lp.exists():
            try:
                size = lp.stat().st_size
                with open(lp, "rb") as f:
                    if size > 4096:
                        f.seek(size - 4096)
                    tail = f.read().decode("utf-8", errors="replace")
                for rx in PORT_LOG_REGEXES:
                    matches = rx.findall(tail)
                    if matches:
                        port = int(matches[-1])
                        if 1 <= port <= 65535:
                            return port
            except OSError:
                pass
    return None


def classify_dev_process(comm: str, cmdline: list[str]) -> str | None:
    """Return ecosystem name if process is a dev process, else None."""
    if comm in IGNORED_COMMS or comm in SHELL_COMMS:
        return None
    if any("devctl" in os.path.basename(arg) for arg in cmdline[:2]):
        return None

    exe_name = os.path.basename(cmdline[0]) if cmdline else comm
    for candidate in (exe_name, comm):
        if candidate in DEV_BINARIES:
            return DEV_BINARIES[candidate]
        # Handle versioned python binaries like python3.12
        if candidate.startswith("python"):
            return "python"
    return None


def derive_name(cmdline: list[str], fallback: str = "dev") -> str:
    """Derive a human-friendly short name from cmdline."""
    if not cmdline:
        return fallback
    joined = " ".join(cmdline)
    if "http.server" in joined:
        return "http.server"
    base = os.path.basename(cmdline[0])
    if base.startswith("python") and len(cmdline) >= 3 and cmdline[1] == "-m":
        return cmdline[2]
    if base in ("npm", "pnpm", "yarn", "bun") and len(cmdline) >= 2:
        return f"{base}:{cmdline[-1]}"
    if len(cmdline) >= 2 and base in ("node", "python", "python3"):
        return os.path.basename(cmdline[1])
    return base or fallback


# ---------------------------------------------------------------------------
# Hybrid scan()
# ---------------------------------------------------------------------------

def _session_with_liveness(session: dict[str, Any] | None) -> dict[str, Any]:
    """Check if a registered session's anchor PID is still alive."""
    if not session:
        return {"type": "orphan", "id": None, "pid": None, "label": "orphan"}
    s_type = session.get("type", "orphan")
    s_pid = session.get("pid")
    if s_type == "orphan" or not s_pid:
        return dict(session)
    if is_pid_alive(int(s_pid)):
        return dict(session)
    dead_copy = dict(session)
    dead_copy["type"] = "orphan"
    dead_copy["dead_type"] = s_type
    dead_copy["label"] = f"orphan (dead {s_type})"
    return dead_copy


def scan(include_dead: bool = False) -> list[dict[str, Any]]:
    """Merge registry.json with live /proc dev process discovery."""
    with registry_lock():
        reg = load_registry_unlocked()
    managed_entries: dict[str, dict[str, Any]] = reg.get("processes", {})

    results: list[dict[str, Any]] = []
    managed_pids: set[int] = set()

    # 1. Process managed entries
    for entry_id, entry in managed_entries.items():
        pid = int(entry["pid"])
        starttime = entry.get("starttime")
        alive = is_pid_alive(pid, expected_starttime=starttime)
        if alive:
            managed_pids.add(pid)
        elif not include_dead:
            continue

        cmdline = read_proc_cmdline(pid) if alive else entry.get("command", [])
        env = read_proc_environ(pid) if alive else {}
        port = entry.get("port") or extract_port(cmdline, env, entry.get("log_path"))
        session = _session_with_liveness(entry.get("session")) if alive else entry.get("session", {"type": "orphan", "label": "stopped"})

        results.append({
            "id": entry_id,
            "managed": True,
            "pid": pid,
            "pgid": entry.get("pgid", pid),
            "name": entry.get("name") or derive_name(cmdline),
            "command": cmdline,
            "cmdline": " ".join(cmdline) if cmdline else entry.get("cmdline", ""),
            "cwd": entry.get("cwd", ""),
            "project": entry.get("project") or resolve_project(entry.get("cwd")),
            "port": port,
            "session": session,
            "alive": alive,
            "status": "running" if alive else "stopped",
            "started_at": entry.get("started_at"),
            "log_path": entry.get("log_path"),
            "wrappers": [],
        })

    # 2. Discover live /proc dev processes
    raw_discovered: dict[int, dict[str, Any]] = {}
    all_stats: dict[int, dict[str, Any]] = {}

    for pid in list_proc_pids():
        stat = read_proc_stat(pid)
        if not stat or stat["state"] == "Z":
            continue
        all_stats[pid] = stat
        if pid in managed_pids:
            continue
        cmdline = read_proc_cmdline(pid)
        if not cmdline:
            continue
        ecosystem = classify_dev_process(stat["comm"], cmdline)
        if not ecosystem:
            continue
        raw_discovered[pid] = {
            "pid": pid,
            "ppid": stat["ppid"],
            "comm": stat["comm"],
            "ecosystem": ecosystem,
            "cmdline": cmdline,
        }

    # Filter out children of managed processes
    def has_managed_ancestor(pid: int) -> bool:
        visited: set[int] = set()
        cur = all_stats.get(pid, {}).get("ppid", 0)
        while cur > 1 and cur not in visited:
            if cur in managed_pids:
                return True
            visited.add(cur)
            cur = all_stats.get(cur, {}).get("ppid", 0)
        return False

    unmanaged: dict[int, dict[str, Any]] = {
        pid: info for pid, info in raw_discovered.items() if not has_managed_ancestor(pid)
    }

    # Collapse wrapper chains: if a discovered process has a child also in unmanaged,
    # attach wrapper info to the leaf child instead of emitting duplicate rows.
    parent_pids_in_unmanaged = {info["ppid"] for info in unmanaged.values() if info["ppid"] in unmanaged}

    for pid, info in unmanaged.items():
        if pid in parent_pids_in_unmanaged:
            continue
        wrappers: list[str] = []
        cur_ppid = info["ppid"]
        visited: set[int] = {pid}
        while cur_ppid in unmanaged and cur_ppid not in visited:
            visited.add(cur_ppid)
            wrappers.append(" ".join(unmanaged[cur_ppid]["cmdline"]))
            cur_ppid = unmanaged[cur_ppid]["ppid"]

        cmdline = info["cmdline"]
        env = read_proc_environ(pid)
        cwd = read_proc_cwd(pid)
        port = extract_port(cmdline, env)
        session = detect_session(pid)

        results.append({
            "id": f"pid:{pid}",
            "managed": False,
            "pid": pid,
            "pgid": all_stats[pid]["pgrp"],
            "name": derive_name(cmdline, info["comm"]),
            "command": cmdline,
            "cmdline": " ".join(cmdline),
            "cwd": cwd or "",
            "project": resolve_project(cwd),
            "port": port,
            "session": session,
            "alive": True,
            "status": "running",
            "started_at": None,
            "log_path": None,
            "wrappers": list(reversed(wrappers)),
        })

    results.sort(key=lambda r: (not r["alive"], not r["managed"], r["pid"]))
    return results


# ---------------------------------------------------------------------------
# Subcommand Implementations
# ---------------------------------------------------------------------------

def cmd_status(args: argparse.Namespace) -> int:
    procs = scan(include_dead=args.all)

    if args.json:
        summary = {
            "total": len(procs),
            "running": sum(1 for p in procs if p["alive"]),
            "managed": sum(1 for p in procs if p["managed"]),
            "unmanaged": sum(1 for p in procs if not p["managed"]),
            "orphans": sum(1 for p in procs if p["alive"] and p["session"].get("type") == "orphan"),
        }
        print(json.dumps({"processes": procs, "summary": summary}, indent=2))
        return 0

    if args.compact:
        alive_procs = [p for p in procs if p["alive"]]
        if not alive_procs:
            return 0
        parts = []
        for p in alive_procs:
            port_s = f":{p['port']}" if p.get("port") else ""
            sess_s = p["session"].get("label", "orphan")
            parts.append(f"{p['name']}({p['id']}{port_s}, {sess_s})")
        print(f"[devctl] {len(alive_procs)} active: " + ", ".join(parts))
        return 0

    if not procs:
        print("No dev processes running.")
        return 0

    header = f"{'ID':<10} {'PID':<7} {'NAME':<18} {'PORT':<6} {'PROJECT':<16} {'SESSION':<18} {'STATUS':<8} COMMAND"
    print(header)
    print("-" * len(header))
    for p in procs:
        port_s = str(p["port"]) if p.get("port") else "-"
        proj_s = (p["project"].get("name") or "-")[:15]
        sess_s = (p["session"].get("label") or "-")[:17]
        cmd_s = p["cmdline"][:60]
        print(f"{p['id']:<10} {p['pid']:<7} {p['name'][:17]:<18} {port_s:<6} {proj_s:<16} {sess_s:<18} {p['status']:<8} {cmd_s}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("devctl run: missing command after --", file=sys.stderr)
        return 2

    cwd = os.path.abspath(args.cwd) if args.cwd else os.getcwd()
    if not os.path.isdir(cwd):
        print(f"devctl run: cwd does not exist: {cwd}", file=sys.stderr)
        return 1

    ensure_data_dirs()
    proc_id = secrets.token_hex(4)
    name = args.name or derive_name(cmd)
    port = args.port or extract_port(cmd, dict(os.environ))
    project = resolve_project(cwd)
    session = detect_session(os.getpid())
    log_path = str(get_logs_dir() / f"{proc_id}.log")

    if args.fg:
        with open(log_path, "a", encoding="utf-8") as log_f:
            proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            stat = read_proc_stat(proc.pid)
            entry = {
                "id": proc_id,
                "name": name,
                "pid": proc.pid,
                "pgid": stat["pgrp"] if stat else proc.pid,
                "starttime": stat["starttime"] if stat else None,
                "command": cmd,
                "cmdline": " ".join(cmd),
                "cwd": cwd,
                "project": project,
                "port": port,
                "log_path": log_path,
                "started_at": time.time(),
                "session": session,
                "status": "running",
            }
            with registry_lock():
                reg = load_registry_unlocked()
                reg["processes"][proc_id] = entry
                save_registry_unlocked(reg)

            try:
                assert proc.stdout is not None
                for line in proc.stdout:
                    sys.stdout.write(line)
                    sys.stdout.flush()
                    log_f.write(line)
                    log_f.flush()
            except KeyboardInterrupt:
                proc.terminate()
            rc = proc.wait()
            with registry_lock():
                reg = load_registry_unlocked()
                if proc_id in reg["processes"]:
                    reg["processes"][proc_id]["status"] = "stopped"
                    reg["processes"][proc_id]["stopped_at"] = time.time()
                    save_registry_unlocked(reg)
            return rc

    # Background mode
    with open(log_path, "a", encoding="utf-8") as log_f:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

    # Brief wait so /proc/<pid>/stat is populated
    time.sleep(0.05)
    stat = read_proc_stat(proc.pid)
    entry = {
        "id": proc_id,
        "name": name,
        "pid": proc.pid,
        "pgid": stat["pgrp"] if stat else proc.pid,
        "starttime": stat["starttime"] if stat else None,
        "command": cmd,
        "cmdline": " ".join(cmd),
        "cwd": cwd,
        "project": project,
        "port": port,
        "log_path": log_path,
        "started_at": time.time(),
        "session": session,
        "status": "running",
    }

    with registry_lock():
        reg = load_registry_unlocked()
        reg["processes"][proc_id] = entry
        save_registry_unlocked(reg)

    port_info = f" port={port}" if port else ""
    print(f"Started {name} (id={proc_id} pid={proc.pid}{port_info}) -> {log_path}")
    return 0


def _terminate_pid(pid: int, pgid: int | None, force: bool, starttime: int | None = None) -> bool:
    """Terminate a process (and its process group if it's a group leader)."""
    if not is_pid_alive(pid, expected_starttime=starttime):
        return False

    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        if pgid and pgid == pid:
            os.killpg(pgid, sig)
        else:
            os.kill(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            os.kill(pid, sig)
        except OSError:
            return False

    if force:
        return True

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if not is_pid_alive(pid, expected_starttime=starttime):
            return True
        time.sleep(0.1)

    # Escalate to SIGKILL if SIGTERM didn't finish in time
    try:
        if pgid and pgid == pid:
            os.killpg(pgid, signal.SIGKILL)
        else:
            os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    return True


def cmd_stop(args: argparse.Namespace) -> int:
    target = args.target
    procs = scan(include_dead=False)

    matched: list[dict[str, Any]] = []
    for p in procs:
        if args.project and p["project"].get("name") != args.project:
            continue
        if target == "all":
            if p["managed"] or args.project:
                matched.append(p)
        elif target == p["id"] or target == p["name"] or (target.isdigit() and int(target) == p["pid"]):
            matched.append(p)

    if not matched:
        print(f"No matching running process for '{target}'.", file=sys.stderr)
        return 1

    with registry_lock():
        reg = load_registry_unlocked()
        for p in matched:
            reg_entry = reg["processes"].get(p["id"], {})
            starttime = reg_entry.get("starttime")
            _terminate_pid(p["pid"], p.get("pgid"), args.force, starttime=starttime)
            if p["id"] in reg["processes"]:
                reg["processes"][p["id"]]["status"] = "stopped"
                reg["processes"][p["id"]]["stopped_at"] = time.time()
            print(f"Stopped {p['name']} (id={p['id']} pid={p['pid']})")
        save_registry_unlocked(reg)
    return 0


def cmd_clean(args: argparse.Namespace) -> int:
    with registry_lock():
        reg = load_registry_unlocked()
        processes = reg.get("processes", {})
        to_remove: list[str] = []
        to_kill: list[tuple[str, dict[str, Any]]] = []

        for entry_id, entry in processes.items():
            pid = int(entry["pid"])
            alive = is_pid_alive(pid, expected_starttime=entry.get("starttime"))
            if not alive:
                to_remove.append(entry_id)
            elif args.orphans:
                sess = _session_with_liveness(entry.get("session"))
                if sess.get("type") == "orphan":
                    to_kill.append((entry_id, entry))
                    to_remove.append(entry_id)

        if args.dry_run:
            print(f"[dry-run] Would stop {len(to_kill)} orphan(s) and remove {len(to_remove)} registry entry(s).")
            for eid in to_remove:
                e = processes[eid]
                print(f"  - {eid} ({e.get('name')} pid={e.get('pid')})")
            return 0

        for eid, entry in to_kill:
            _terminate_pid(int(entry["pid"]), entry.get("pgid"), force=False, starttime=entry.get("starttime"))
            print(f"Stopped orphan {entry.get('name')} (id={eid} pid={entry.get('pid')})")

        for eid in to_remove:
            processes.pop(eid, None)

        save_registry_unlocked(reg)
        print(f"Cleaned {len(to_remove)} entry(s).")
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    with registry_lock():
        reg = load_registry_unlocked()
    processes = reg.get("processes", {})

    target_entry: dict[str, Any] | None = None
    for eid, entry in processes.items():
        if args.target in (eid, entry.get("name")) or (args.target.isdigit() and int(args.target) == entry.get("pid")):
            target_entry = entry
            break

    if not target_entry:
        print(f"No managed process found for '{args.target}'.", file=sys.stderr)
        return 1

    log_path = Path(target_entry.get("log_path", ""))
    if not log_path.exists():
        print(f"Log file does not exist: {log_path}", file=sys.stderr)
        return 1

    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in lines[-args.lines :]:
        print(line)

    if args.follow:
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(0, os.SEEK_END)
                while True:
                    chunk = f.read()
                    if chunk:
                        sys.stdout.write(chunk)
                        sys.stdout.flush()
                    else:
                        time.sleep(0.2)
        except KeyboardInterrupt:
            pass
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    home = Path.home()
    checks: list[tuple[str, bool, str]] = []

    checks.append(("Python >= 3.11", sys.version_info >= (3, 11), sys.version.split()[0]))

    symlink_path = home / ".local" / "bin" / "devctl"
    checks.append(("~/.local/bin/devctl symlink", symlink_path.is_symlink() or symlink_path.exists(), str(symlink_path)))

    in_path = str(home / ".local" / "bin") in os.environ.get("PATH", "").split(os.pathsep)
    checks.append(("~/.local/bin in PATH", in_path, "ok" if in_path else "missing from PATH"))

    ensure_data_dirs()
    checks.append(("Data dir writable", os.access(get_data_dir(), os.W_OK), str(get_data_dir())))

    proc_ok = read_proc_stat(os.getpid()) is not None and bool(read_proc_cmdline(os.getpid()))
    checks.append(("/proc/<pid> readable", proc_ok, "stat/cmdline/environ ok" if proc_ok else "failed"))

    integrations = [
        ("Agy GEMINI.md", home / ".gemini" / "config" / "GEMINI.md"),
        ("Agy hooks.json", home / ".gemini" / "config" / "hooks.json"),
        ("Claude CLAUDE.md", home / ".claude" / "CLAUDE.md"),
        ("Claude settings.json", home / ".claude" / "settings.json"),
        ("Shell ~/.bashrc", home / ".bashrc"),
    ]
    for label, path in integrations:
        exists = path.exists()
        has_devctl = False
        if exists:
            try:
                has_devctl = "devctl" in path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
        checks.append((label, exists and has_devctl, "wired" if has_devctl else ("exists (unwired)" if exists else "missing")))

    with registry_lock():
        reg = load_registry_unlocked()
    total_reg = len(reg.get("processes", {}))
    dead_reg = sum(1 for e in reg.get("processes", {}).values() if not is_pid_alive(int(e["pid"]), e.get("starttime")))
    checks.append(("Registry entries", True, f"{total_reg} total, {dead_reg} dead"))

    all_ok = True
    for name, ok, detail in checks:
        mark = "OK" if ok else "WARN"
        if not ok:
            all_ok = False
        print(f"[{mark:<4}] {name:<26} {detail}")
    return 0 if all_ok else 1


def cmd_hook_session_start(args: argparse.Namespace) -> int:
    try:
        procs = [p for p in scan(include_dead=False) if p["alive"]]
        if not procs:
            print("{}")
            return 0

        lines = ["Active devctl-tracked processes across sessions:"]
        for p in procs:
            port_s = f" :{p['port']}" if p.get("port") else ""
            proj_s = p["project"].get("name", "unknown")
            sess_s = p["session"].get("label", "orphan")
            lines.append(f"- {p['name']} (id={p['id']}, pid={p['pid']}{port_s}, project={proj_s}, session={sess_s}): {p['cmdline']}")
        lines.append("Use `devctl status`, `devctl logs <id>`, or `devctl stop <id>` instead of starting duplicate servers.")

        payload = {"injectSteps": [{"systemMessage": {"systemMessage": "\n".join(lines)}}]}
        print(json.dumps(payload))
    except Exception:
        print("{}")
    return 0


def cmd_hook_pre_tool(args: argparse.Namespace) -> int:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print(json.dumps({"decision": "allow"}))
            return 0
        payload = json.loads(raw)

        cmd_line = ""
        if isinstance(payload, dict):
            tool_call = payload.get("toolCall") or payload.get("tool_call") or {}
            tc_args = tool_call.get("args") or {}
            cmd_line = tc_args.get("CommandLine") or tc_args.get("command") or ""
            if not cmd_line:
                tool_input = payload.get("tool_input") or {}
                cmd_line = tool_input.get("command") or tool_input.get("CommandLine") or ""

        if not cmd_line or "devctl" in cmd_line.split()[:2]:
            print(json.dumps({"decision": "allow"}))
            return 0

        is_dev_cmd = any(rx.search(cmd_line) for rx in DEV_SERVER_CMD_PATTERNS)
        if not is_dev_cmd:
            print(json.dumps({"decision": "allow"}))
            return 0

        procs = [p for p in scan(include_dead=False) if p["alive"]]
        if not procs:
            print(json.dumps({"decision": "allow"}))
            return 0

        # Check if a running process matches by port, project, or command keyword
        cmd_lower = cmd_line.lower()
        cur_proj = resolve_project(os.getcwd()).get("name")
        matches: list[dict[str, Any]] = []
        for p in procs:
            if p.get("port") and str(p["port"]) in cmd_line:
                matches.append(p)
            elif p["project"].get("name") == cur_proj and cur_proj not in ("", "unknown", "home"):
                matches.append(p)
            elif p["name"].lower() in cmd_lower:
                matches.append(p)

        if matches:
            m = matches[0]
            port_s = f" on port {m['port']}" if m.get("port") else ""
            reason = (
                f"devctl detected an already-running process: {m['name']} "
                f"(id={m['id']}, pid={m['pid']}{port_s}, session={m['session'].get('label')}). "
                f"Consider `devctl status` / `devctl logs {m['id']}` or wrapping with `devctl run -- ...`."
            )
            print(json.dumps({"decision": "ask", "reason": reason}))
            return 0

        print(json.dumps({"decision": "allow"}))
    except Exception:
        print(json.dumps({"decision": "allow"}))
    return 0


# ---------------------------------------------------------------------------
# CLI Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="devctl", description="Cross-session dev process orchestrator")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_status = sub.add_parser("status", help="Show managed and discovered dev processes")
    p_status.add_argument("--compact", action="store_true", help="Single-line summary")
    p_status.add_argument("--json", action="store_true", help="JSON output")
    p_status.add_argument("--all", action="store_true", help="Include stopped/dead registry entries")
    p_status.set_defaults(func=cmd_status)

    p_run = sub.add_parser("run", help="Launch and register a dev process")
    p_run.add_argument("--name", help="Process name")
    p_run.add_argument("--port", type=int, help="Port number")
    p_run.add_argument("--cwd", help="Working directory")
    p_run.add_argument("--fg", action="store_true", help="Run in foreground")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (after --)")
    p_run.set_defaults(func=cmd_run)

    p_stop = sub.add_parser("stop", help="Stop a running process")
    p_stop.add_argument("target", help="Process id, pid, name, or 'all'")
    p_stop.add_argument("--force", action="store_true", help="Send SIGKILL immediately")
    p_stop.add_argument("--project", help="Filter by project name")
    p_stop.set_defaults(func=cmd_stop)

    p_clean = sub.add_parser("clean", help="Clean dead entries (and optionally orphans)")
    p_clean.add_argument("--orphans", action="store_true", help="Stop and remove orphan processes")
    p_clean.add_argument("--dry-run", action="store_true", help="Preview without modifying")
    p_clean.set_defaults(func=cmd_clean)

    p_logs = sub.add_parser("logs", help="View logs for a managed process")
    p_logs.add_argument("target", help="Process id, pid, or name")
    p_logs.add_argument("-n", "--lines", type=int, default=50, help="Number of lines")
    p_logs.add_argument("-f", "--follow", action="store_true", help="Follow log output")
    p_logs.set_defaults(func=cmd_logs)

    p_doctor = sub.add_parser("doctor", help="Check devctl health and integrations")
    p_doctor.set_defaults(func=cmd_doctor)

    p_hs = sub.add_parser("hook-session-start", help="Agy SessionStart hook")
    p_hs.set_defaults(func=cmd_hook_session_start)

    p_hp = sub.add_parser("hook-pre-tool", help="Agy PreToolUse hook")
    p_hp.set_defaults(func=cmd_hook_pre_tool)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
