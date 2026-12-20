# ai-devtools (`devctl`)

Cross-session dev process orchestrator for **Agy**, **Claude Code**, and **Termux / Linux** shells.

Tracks running dev servers, watch builds, and JVM/backend processes (`npm run dev`, `vite`, `ng serve`, `sv`, `java -jar`, `mvn`, `gradle`, `cargo`, `go`, `uvicorn`, `php artisan serve`, `postgres`, etc.) across all sessions so you never lose track of which session started a process or leave forgotten servers/compilations running.

## Features
- **Zero external dependencies** (pure Python 3.11+).
- **Session ownership tracking**: Walks `/proc/<pid>` ancestors to tag processes with `agy:<pid>`, `claude:<pid>`, `tmux:%pane` / `shell:<pid>`, or `orphan`.
- **Hybrid tracking**: Combines explicit `devctl run` managed processes (with persistent logs and atomic `fcntl.flock` registry) with live `/proc` auto-discovery.
- **Cross-session hooks**:
  - `devctl hook-session-start` for Agy & Claude `SessionStart` context injection.
  - `devctl hook-pre-tool` for `PreToolUse` duplicate dev-server/build warnings.
- **Termux-ready**: Works without `proot` or `/proc/net/tcp` access by parsing command lines and startup log banners for ports.

## Quick Start

```bash
# Link into ~/.local/bin
mkdir -p ~/.local/bin
ln -sf "$(pwd)/devctl.py" ~/.local/bin/devctl

# Check what is running across all sessions
devctl status
devctl status --compact
devctl status --json

# Run a managed background dev server
devctl run --name api --port 8080 -- java -jar target/app.jar

# View logs, stop, or clean orphaned/dead entries
devctl logs api
devctl stop api
devctl clean --orphans

# Verify setup
devctl doctor
```

## Running Tests

```bash
python3 -m unittest -v
```
