# `cage` — Architecture & Specification (`SPEC.md`)

`cage` is a sub-10ms, zero-Docker, native OS sandbox wrapper for autonomous coding agents (`claude`, `codex`, `opencode`) and untrusted `npx`/`uvx` MCP servers.

---

## 1. Non-Negotiable Core Principles

1. **Zero Containers, Native Speed**
   - Single static-friendly Rust binary with `<10ms` spawn overhead.
   - Zero Docker daemon, zero VMs, zero `root`/`sudo` requirement.
2. **Default-Deny Sensitive Paths**
   - Even when `--read .` or `--write .` (or a broad ancestor) is granted, `cage` always merges a built-in sensitive-path denylist:
     - `~/.ssh`
     - `~/.aws`
     - `~/.gnupg`
     - `~/.kube`
     - `~/.config/gh`
     - `~/.npmrc`
     - `.env*` files (`.env`, `.env.local`, `.env.production`, etc.) inside allowed paths, unless explicitly opted in via `--allow-env`.
3. **Zero `stdout` Corruption (`stdio`-Safe)**
   - Sandboxed child `stdin`, `stdout`, and `stderr` are inherited cleanly.
   - All `cage` banners, `--dry-run` plans, `--audit` logs, and violation alerts are written exclusively to `stderr` so `stdio` JSON-RPC MCP streams are never corrupted.
4. **Minimalist, High-Signal Reporting**
   - Structured prefixes on `stderr`:
     - `[cage: BLOCKED] ...` — policy enforcement or suspected sandbox violation
     - `[cage: POLICY] ...` — dry-run / policy diagnostics
     - `[cage: AUDIT] ...` — execution summary, elapsed time, and exit status
     - `[cage: WARN] ...` — OS capability gaps or graceful degradation
   - High-contrast monochrome palette with subtle blue (`#60A5FA` / ANSI 75) and subtle gold (`#EAB308` / ANSI 179), automatically disabled when `NO_COLOR` is set or `stderr` is not a TTY.
5. **No Silent Untrusted Config Auto-Loading**
   - `cage` never auto-executes a `./cage.toml` discovered in an untrusted repository unless explicitly requested with `--config <path>`. This prevents repo-poisoning attacks where a malicious repository commits a permissive `cage.toml`.

---

## 2. CLI Specification

### 2.1 Run Sandboxed Command
```text
cage [OPTIONS] -- <COMMAND> [ARGS...]
```

| Flag | Repeatable | Default | Description |
| --- | :---: | --- | --- |
| `--read <PATH>` | Yes | — | Grant read-only filesystem access to `<PATH>`. |
| `--write <PATH>` | Yes | `.` (if no `--read`/`--write` from CLI/preset/config) | Grant read+write filesystem access to `<PATH>`. |
| `--deny <PATH>` | Yes | Built-in denylist | Explicitly block `<PATH>`, merged with the built-in sensitive-path denylist. |
| `--allow-env` | No | `false` | Opt-in to allow reading `.env*` files inside allowed paths. |
| `--pass-env <VAR>` | Yes | — | Allow a specific secret environment variable through the env scrubber. |
| `--net <POLICY>` | No | `none` | Network policy: `none`, `localhost`, `all`, or comma-separated hostnames (`api.anthropic.com,api.openai.com`). |
| `--preset <NAME>` | No | — | Ergonomic profile: `claude`, `codex`, `mcp-stdio`, or `strict`. |
| `--config <FILE>` | No | — | Load declarative policy from a `cage.toml` file. |
| `--dry-run` | No | `false` | Print resolved OS sandbox policy (paths, env scrubbing, network rules, backend enforcement) to `stderr` without spawning the command. |
| `--audit` | No | `false` | Emit resolved policy summary, spawn latency, total duration, and exit status / violation hints to `stderr`. |

### 2.2 Subcommands
- `cage init [--force]`
  - Generates a cleanly commented `cage.toml` in the current working directory with safe defaults for coding agents and MCP servers. Refuses to overwrite an existing file unless `--force` is specified.
- `cage doctor`
  - Probes the host OS and reports available native isolation primitives:
    - **Linux:** kernel version, Landlock LSM availability & highest supported ABI (v1–v5), `PR_SET_NO_NEW_PRIVS` support.
    - **macOS:** `/usr/bin/sandbox-exec` presence and executable check, macOS version.
    - **Windows:** Win32 Job Object creation, Restricted Token (`DISABLE_MAX_PRIVILEGE`), Low Mandatory Integrity Level (`S-1-16-4096`), and AppContainer API availability (`userenv.dll`).

---

## 3. Policy Resolution & Precedence

Policies resolve deterministically from lowest to highest precedence:

1. **Built-in defaults:** `net = none`, built-in sensitive denylist, default secret env scrubbing, `allow_env = false`.
2. **Preset (`--preset`):**
   - `claude`: `--write .`, reads system runtime + `~/.claude` / `~/.claude.json`, `--net api.anthropic.com`, `--pass-env ANTHROPIC_API_KEY`.
   - `codex`: `--write .`, reads system runtime + `~/.codex`, `--net api.openai.com`, `--pass-env OPENAI_API_KEY`.
   - `mcp-stdio`: `--read .` (read-only), `--net none`, strict env scrubbing, zero extra writes.
   - `strict`: `--read .` (read-only), `--net none`, `allow_env = false`, lowest process limits, maximum env scrubbing.
3. **Config file (`--config <cage.toml>`):** declarative TOML schema (`[filesystem]`, `[network]`, `[env]`, `[limits]`).
4. **Explicit CLI flags:** additive for `--read`, `--write`, `--deny`, `--pass-env`; overrides for `--net` and `--allow-env`.

### Fallback Rule for Paths
If, after merging defaults + preset + config + CLI flags, **neither** `read_paths` nor `write_paths` contains any user/workspace paths, `cage` defaults to `--write <cwd>`.

### Path Canonicalization & Denylist Enforcement
- Leading `~/` expands to the user's home directory.
- Relative paths resolve against `std::env::current_dir()`.
- Existing paths are canonicalized (`std::fs::canonicalize`) to prevent symlink traversal; non-existent paths are lexically normalized so `--deny` rules remain effective even before a file/directory is created.
- Built-in sensitive paths are **always** appended to the effective denylist.
- When `allow_env == false`, `.env` and `.env.*` files discovered within allowed directories are added to the effective denied-file set (in addition to OS-native regex matching where supported).

---

## 4. Environment Variable Scrubbing (`src/env_scrub.rs`)

Before spawning the child process on **all platforms**, `cage` filters the inherited environment:

- **Stripped prefixes (case-insensitive):** `AWS_`, `STRIPE_`, `GCP_`, `GOOGLE_APPLICATION_`, `AZURE_`, `VERCEL_`, `SUPABASE_`, `CLOUDFLARE_`, `DIGITALOCEAN_`
- **Stripped exact names:** `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, `GITLAB_TOKEN`, `NPM_TOKEN`, `PYPI_TOKEN`, `HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `GOOGLE_API_KEY`, `GEMINI_API_KEY`, `DATABASE_URL`, `REDIS_URL`, `SSH_AUTH_SOCK`, `SLACK_TOKEN`, `DISCORD_TOKEN`, `SENDGRID_API_KEY`, `TWILIO_AUTH_TOKEN`
- **Stripped suffixes:** `_SECRET`, `_TOKEN`, `_API_KEY`, `_SECRET_KEY`, `_ACCESS_KEY`, `_PRIVATE_KEY`, `_AUTH_KEY`, `_SIGNING_KEY`, `_PASSWORD`, `_PASSWD`, `_CREDENTIAL`, `_CREDENTIALS`
- **Explicit passthrough:** Variables listed via `--pass-env <VAR>` (or preset/config `pass_env`) bypass scrubbing.

---

## 5. Cross-Platform Native Sandbox Backends (`src/sandbox/`)

All platform backends implement a shared `SandboxBackend` trait in `src/sandbox/mod.rs`:

```rust
pub trait SandboxBackend {
    fn name(&self) -> &'static str;
    fn describe_enforcement(&self, policy: &Policy) -> Vec<String>;
    fn run(&self, policy: &Policy, command: &[String], scrubbed_env: &[(String, String)]) -> Result<ExecutionOutcome>;
}
```

### 5.1 Linux (`src/sandbox/linux.rs`)
- **Filesystem:** Applies Landlock LSM (`landlock` crate, probing ABI v1–v5) inside `CommandExt::pre_exec` after `fork()` and before `execvp()`, along with `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
- **Nested Denylist Decomposition:** Because Landlock is allow-list only, when a denied path (such as `.env` or `--deny ./secrets`) lives inside an allowed parent directory, `cage` recursively decomposes that directory into allowed sibling entries while omitting the denied targets.
- **Essential Runtime Paths:** Grants read-only access to minimal system runtime paths (`/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/etc/ld.so.cache`, `/etc/ld.so.conf`, `/etc/alternatives`, `/etc/ssl`, `/etc/ca-certificates`, `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/tty`, `/proc/self`) so dynamically linked runtimes (`node`, `python`, `claude`) execute reliably while home credentials stay sealed.
- **Network:** On Landlock ABI v4+, restricts TCP bind/connect rules (`AccessNet`) when `--net none`. Emits a clear `[cage: WARN]` when host-level allowlists or pre-ABI-v4 kernels require complementary network filtering.
- **Graceful Fallback:** On kernels `<5.13` without Landlock support, emits an explicit `[cage: WARN]` diagnostic while still enforcing `PR_SET_NO_NEW_PRIVS` and env scrubbing.

### 5.2 macOS (`src/sandbox/macos.rs`)
- **Seatbelt SBPL Compiler:** Deterministically compiles `Policy` into an Apple Seatbelt `(version 1)` profile:
  - Starts with `(deny default)`.
  - Grants minimal process execution, `sysctl-read`, and system library/framework reads (`/usr/lib`, `/System/Library`, `/Library/Frameworks`, `/dev/null`, `/dev/urandom`, `/dev/tty`, etc.).
  - Emits `(allow file-read* (subpath "..."))` for read/write paths and `(allow file-write* (subpath "..."))` for write paths.
  - Emits `(deny file-read* file-write* (subpath "..."))` for every denied path **after** allow rules (Seatbelt last-match precedence), plus `(deny file-read* file-write* (regex #"(^|.*/)\.env(\..*)?$"))` unless `--allow-env` is enabled.
  - Network rules: `(deny network*)` for `--net none`; localhost-only rules for `--net localhost`; `(allow network*)` for `--net all`; explicit DNS/TLS guidance + scoped rules for host allowlists.
- **Execution:** Writes the profile to a secure unique temp file, executes `/usr/bin/sandbox-exec -f <profile> -- <cmd> <args...>`, and removes the temp file upon exit.

### 5.3 Windows (`src/sandbox/windows.rs`)
- **Win32 Job Objects (`windows` crate):**
  - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (atomic cleanup of the entire child process tree on exit — no orphaned MCP subprocesses).
  - `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (caps fork bombs / runaway subprocess spawning; default `64`, `16` under `--preset strict`).
  - `JOBOBJECT_BASIC_UI_RESTRICTIONS` (blocks clipboard read/write, global atoms, desktop switching, display settings, and cross-window handle hijacking).
- **Restricted Token & Low Mandatory Integrity Level:**
  - Derives a restricted token via `CreateRestrictedToken(..., DISABLE_MAX_PRIVILEGE, ...)` from the current process token (works without administrator elevation).
  - Sets Mandatory Integrity Level to **Low** (`S-1-16-4096`) via `SetTokenInformation(TokenIntegrityLevel)` — enforced by the Windows kernel (No-Write-Up) to block writes to Medium/High integrity user profiles (`%USERPROFILE%\.ssh`, `%USERPROFILE%\.aws`, `%SystemRoot%`, `HKCU`/`HKLM`) and UIPI isolation against Medium/High processes.
  - Spawns child suspended via `CreateProcessAsUserW` (`CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT`), assigns to the Job Object before a single instruction runs, then calls `ResumeThread`.
  - Gracefully falls back with a crisp `[cage: WARN]` if token-restricted spawning is blocked by host policy while preserving Job Object confinement, working-directory confinement, and strict env scrubbing.
- **Honest Capability Boundary:** Windows Low Integrity Level enforces kernel-level **No-Write-Up** without mutating host filesystem ACLs; full read-blocking of Medium-integrity user files requires AppContainer with per-directory ACL grants (probed in `cage doctor` and planned for a future opt-in `--win-appcontainer` flag). `cage --dry-run` and `cage doctor` surface this transparently.

---

## 6. Project Layout

```text
src/
├── main.rs             # CLI entrypoint, command dispatch, exit-code propagation
├── cli.rs              # clap derive structs, NetPolicy parser, Preset enum
├── policy.rs           # path canonicalization, denylist merging, cage.toml schema, init template
├── env_scrub.rs        # secret environment variable filter & passthrough logic
├── presets.rs          # built-in claude, codex, mcp-stdio, strict profiles
├── doctor.rs           # OS capability probe across Linux, macOS, Windows
├── ui.rs               # NO_COLOR-aware monochrome/blue/gold stderr formatter
└── sandbox/
    ├── mod.rs          # SandboxBackend trait, ExecutionOutcome, OS dispatcher
    ├── linux.rs        # Landlock LSM + directory decomposition + PR_SET_NO_NEW_PRIVS
    ├── macos.rs        # Deterministic Seatbelt (.sb) compiler & sandbox-exec runner
    └── windows.rs      # Win32 Job Objects + Restricted Token / Low Integrity Level
```

---

## 7. Verification & Acceptance Criteria

1. `cargo test` passes unit & integration tests across policy resolution, `.env*` denial, env scrubbing, presets, `cage.toml` parsing, Seatbelt profile generation, Landlock directory decomposition, `cage init`, `cage doctor`, and live Windows sandboxed process execution.
2. `cage --dry-run -- <cmd>` prints the resolved policy cleanly to `stderr` with zero bytes on `stdout`.
3. Running a real command under `cage` on Windows forwards `stdout` verbatim, strips secret env vars (verifiable via child printing env), passes `--pass-env` vars through, enforces Job Object + Low Integrity confinement, and completes in `<10ms` sandbox setup overhead.
4. `cargo clippy --all-targets` and `cargo fmt --check` pass cleanly with zero warnings.
