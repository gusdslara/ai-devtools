# ai-devtools (`devctl`)

Cross-session dev process orchestrator for **Agy**, **Claude Code**, and **Termux / Linux** shells — written in **Rust** for minimal RAM/CPU overhead and sub-millisecond startup.

Tracks running dev servers, watch builds, and JVM/backend processes (`npm run dev`, `vite`, `ng serve`, `sv`, `java -jar`, `mvn`, `gradle`, `cargo`, `go`, `uvicorn`, `php artisan serve`, `postgres`, etc.) across all sessions so you never lose track of which session started a process or leave forgotten servers/compilations running.

## Features
- **Native Rust binary**: Zero runtime dependencies, LTO + size-optimized release build.
- **Session ownership tracking**: Walks `/proc/<pid>` ancestors to tag processes with `agy:<id>`, `claude:<id>`, `shell:<ident>`, or `orphan`.
- **Hybrid tracking**: Combines explicit `devctl run` managed processes (with persistent logs and atomic `flock` registry) with live `/proc` auto-discovery and wrapper-chain collapsing.
- **Cross-session hooks**:
  - `devctl hook-session-start` for Agy & Claude `SessionStart` context injection.
  - `devctl hook-pre-tool` for `PreToolUse` duplicate dev-server/build warnings.
- **Termux-ready**: Works without `proot` or `/proc/net/tcp` access by parsing command lines, environment variables, and startup log banners for ports.

## Build & Install

```bash
cargo build --release
mkdir -p ~/.local/bin
ln -sf "$(pwd)/target/release/devctl" ~/.local/bin/devctl
```

## Quick Start

```bash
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
cargo test
```
