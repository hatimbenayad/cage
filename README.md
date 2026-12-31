# cage

[![CI](https://github.com/hatimbenayad/cage/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hatimbenayad/cage/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hatimbenayad/cage?color=2563eb)](https://github.com/hatimbenayad/cage/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Sub-10ms, zero-Docker native OS sandbox for coding agents and MCP servers.**

![cage live native OS sandbox blocking network exfiltration and wrapping .mcp.json](docs/demo.png)

Developers run autonomous coding agents (Claude Code, Codex, OpenCode) and untrusted `npx`/`uvx` MCP servers every day—exposing `~/.ssh`, `~/.aws`, `~/.gnupg`, `.env`, and shell secrets to prompt-injection exfiltration. Docker is too heavy and breaks local tooling.

`cage` is a single native Rust binary that wraps any command in kernel-level OS isolation—**Linux Landlock LSM**, **macOS Seatbelt (`sandbox-exec`)**, and **Windows Job Objects + Restricted Tokens / Low Integrity Level**—with default-deny credential protection, automatic secret environment scrubbing, and `stdio`-safe `stderr` alerts.

```sh
cage --write ./src --net api.anthropic.com -- claude
```

---

## Features

- **Zero Containers, Native Speed:** Pure Rust single binary with ~1–2ms sandbox setup overhead. No Docker daemon, no VM, no `root`/`sudo`.
- **Default-Deny Sensitive Paths:** Even when `--read .` or `--write .` is granted, `cage` always blocks `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, `~/.npmrc`, and `.env*` files (opt-in via `--allow-env`).
- **Automatic Secret Env Scrubbing:** Strips `AWS_*`, `STRIPE_*`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, `SSH_AUTH_SOCK`, `*_SECRET`, `*_TOKEN`, `*_API_KEY`, `*_PASSWORD`, and more by default unless explicitly passed via `--pass-env <VAR>`.
- **Domain-Level Egress Allowlist Proxy & Kernel Proxy-Pinning:** For `--net api.anthropic.com,*.openai.com`, `cage` spins up an ephemeral localhost HTTP/HTTPS `CONNECT` proxy (end-to-end TLS passthrough, DNS rebinding / cloud metadata `169.254.169.254` defense, real-time `[cage: BLOCKED]` alerts), pinned at the kernel layer on Linux (Landlock ABI v4+ `NetPort`) and macOS (Seatbelt `remote tcp "localhost:<port>"`).
- **`stdio`-Safe MCP Isolation:** `stdout` is passed through untouched so JSON-RPC MCP streams are never corrupted. All policy, audit, and `[cage: BLOCKED]` alerts go strictly to `stderr` (respecting `NO_COLOR`).
- **Ergonomic Presets & Declarative Config:** Built-in `--preset` profiles (`claude`, `codex`, `mcp-stdio`, `strict`) and `cage init` for versioned `cage.toml` policies.

---

## Quickstart

### 1. Install Prebuilt Binary (No Rust Toolchain Needed)

**macOS (Apple Silicon):**
```sh
curl -fsSL https://github.com/hatimbenayad/cage/releases/latest/download/cage-v0.1.0-aarch64-apple-darwin.tar.gz | tar -xz
sudo mv cage /usr/local/bin/cage
```

**Linux (x86_64):**
```sh
curl -fsSL https://github.com/hatimbenayad/cage/releases/latest/download/cage-v0.1.0-x86_64-unknown-linux-gnu.tar.gz | tar -xz
sudo mv cage /usr/local/bin/cage
```

**Windows (PowerShell x64):**
```powershell
irm https://github.com/hatimbenayad/cage/releases/latest/download/cage-v0.1.0-x86_64-pc-windows-msvc.zip -OutFile cage.zip
Expand-Archive cage.zip -DestinationPath "$env:LOCALAPPDATA\cage" -Force
```

### OS Isolation & Adversarial Escape Verification Matrix

Verified continuously in CI across **Linux**, **macOS**, and **Windows** via [`tests/adversarial_escapes.rs`](tests/adversarial_escapes.rs):

| Escape Vector Tested in CI | Linux (Landlock LSM) | macOS (Seatbelt SBPL) | Windows (Restricted Token + Job Object) |
| :--- | :---: | :---: | :---: |
| Secret env harvesting (`AWS_*`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `DATABASE_URL`, etc.) | ✅ Blocked & audited | ✅ Blocked & audited | ✅ Blocked & audited |
| Read-only workspace write escape (`strict` / `mcp-stdio`) | ✅ Kernel denied | ✅ Kernel denied | ✅ Kernel Low-IL No-Write-Up |
| Unauthorized outbound exfiltration (`POST` to unallowlisted domain) | ✅ Proxy 403 + NetPort pin | ✅ Proxy 403 + Seatbelt pin | ✅ Proxy 403 + real-time alert |
| Tampering with `--audit-log` JSONL file from child | ✅ Blocked | ✅ Blocked | ✅ Blocked (Low IL) |
| Reading outside files (`~/.ssh`), symlinks escaping workspace, & `.env*` | ✅ Kernel denied | ✅ Kernel denied | ⚠️ Policy denies grants/launch (read-blocking requires AppContainer) |
| Process fork/descendant containment & cleanup on exit | ✅ `PR_SET_NO_NEW_PRIVS` | ✅ Same-sandbox signal | ✅ Win32 Job Object (`ACTIVE_PROCESS` + `KILL_ON_JOB_CLOSE`) |

### Auto-Wrap Existing MCP Configs (`cage wrap-mcp`)

Wrap every `stdio` server in `.mcp.json`, `.cursor/mcp.json`, or `claude_desktop_config.json` in one command (skips remote HTTP servers and is 100% idempotent):

```sh
# Preview changes without touching the file
cage wrap-mcp .mcp.json

# Wrap all stdio MCP servers in place with --preset mcp-stdio
cage wrap-mcp .mcp.json --write

# Revert cleanly back to unwrapped commands
cage wrap-mcp .mcp.json --unwrap --write
```

### Build from source

```sh
cargo build --release
```

### Check host OS capabilities

```sh
cage doctor
```

### Wrap a coding agent

```sh
# Built-in preset (RW workspace, api.anthropic.com, ANTHROPIC_API_KEY passthrough, credentials denied)
cage --preset claude -- claude

# Explicit policy
cage --write ./src --read ./docs --net api.anthropic.com --pass-env ANTHROPIC_API_KEY -- claude
```

### Wrap an untrusted `stdio` MCP server

```sh
# Read-only workspace, no network, all shell secrets scrubbed, pristine JSON-RPC stdout
cage --preset mcp-stdio -- npx -y @modelcontextprotocol/server-filesystem .
```

### Inspect resolved policy before running (`--dry-run`)

```sh
cage --preset claude --dry-run -- claude
```

### Generate a declarative `cage.toml`

```sh
cage init
cage --config ./cage.toml -- uvx mcp-server-git
```

> **Security note:** `cage` intentionally never auto-loads `./cage.toml` from the current directory without `--config`, preventing untrusted repositories from silently weakening your sandbox policy.

---

## CLI Reference

```text
cage [OPTIONS] -- <CMD> [ARGS...]
cage wrap-mcp <CONFIG_JSON> [--preset mcp-stdio] [--net <POLICY>] [--write] [--unwrap]
cage init [--force]
cage doctor
```

| Flag | Description |
| --- | --- |
| `--read <PATH>` | Grant read-only filesystem access (repeatable). |
| `--write <PATH>` | Grant read+write filesystem access (repeatable; defaults to `.` if no `--read`/`--write` is set). |
| `--deny <PATH>` | Explicitly block a path (repeatable; merged with built-in sensitive denylist). |
| `--allow-env` | Opt-in to allow reading `.env*` files inside allowed paths. |
| `--pass-env <VAR>` | Pass a specific sensitive environment variable through the env scrubber (repeatable). |
| `--net <POLICY>` | Network policy: `none` (default), `localhost`, `all`, or comma-separated hosts (`api.anthropic.com,api.openai.com`). |
| `--preset <NAME>` | Built-in profile: `claude`, `codex`, `mcp-stdio`, or `strict`. |
| `--config <FILE>` | Load declarative policy from a `cage.toml` file. |
| `--dry-run` | Print resolved OS policy to `stderr` without executing the command. |
| `--audit` | Log policy summary, sandbox setup latency, and exit status to `stderr`. |
| `--audit-log <FILE>` | Append tamper-protected structured JSONL audit events (`run_start`, `egress_allowed`, `egress_blocked`, `run_end`) to `<FILE>`. |

### Built-in Presets

| Preset | Filesystem | Network | Env Passthrough | Max Processes |
| --- | --- | --- | --- | :---: |
| `claude` | RW `.` + `~/.claude*` | `api.anthropic.com` | `ANTHROPIC_API_KEY` | 64 |
| `codex` | RW `.` + `~/.codex` | `api.openai.com` | `OPENAI_API_KEY` | 64 |
| `mcp-stdio` | RO `.` | `none` | *(none)* | 32 |
| `strict` | RO `.` | `none` | *(none)* | 16 |

---

## Native OS Isolation Matrix

| Platform | Backend | Filesystem & Privilege Enforcement | Process / Network Enforcement |
| --- | --- | --- | --- |
| **Linux** | `linux-landlock` | Landlock LSM (`ABI v1–v5`) in `pre_exec` + `PR_SET_NO_NEW_PRIVS` + automatic sibling directory decomposition to exclude nested `.env*` / `--deny` targets | Landlock `ABI v4+` blocks all TCP (`--net none`) or pins outbound TCP strictly to `cage`'s in-process egress allowlist proxy port (`--net host1,host2`) |
| **macOS** | `macos-seatbelt` | Deterministic Seatbelt SBPL via `/usr/bin/sandbox-exec`: `(deny default)`, explicit subpath grants, last-match denylist & `.env*` regex overrides | `(deny network*)`, localhost loopback rules, or kernel proxy-pinning `(remote tcp "localhost:<proxy_port>")` forcing all egress through `cage`'s allowlist proxy |
| **Windows** | `windows-job-token` | `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` + **Low Mandatory Integrity Level (`S-1-16-4096`)** kernel No-Write-Up for read-only policies + `CREATE_UNICODE_ENVIRONMENT` scrubbing | Win32 Job Object (`KILL_ON_JOB_CLOSE`, `ACTIVE_PROCESS` cap, full `UILIMIT_*` clipboard/desktop/handle isolation) + in-process HTTP/HTTPS egress allowlist & sinkhole proxy |

See [`SPEC.md`](./SPEC.md) for full architecture details, security boundaries, and policy precedence rules.

---

## Development & GitFlow

- `main`: reserved strictly for tagged releases.
- `develop`: default integration branch.
- Feature branches: branch from `develop` (`feat/<name>`) using [Conventional Commits](https://www.conventionalcommits.org/).

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — see [LICENSE](./LICENSE).
