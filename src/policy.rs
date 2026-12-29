use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::cli::{NetPolicy, Preset, RunArgs};
use crate::presets::resolve_preset;

/// Built-in sensitive paths relative to the user's home directory that are
/// ALWAYS denied, even when `--read` or `--write` grants access to a parent.
const SENSITIVE_HOME_RELATIVE: &[&[&str]] = &[
    &[".ssh"],
    &[".aws"],
    &[".gnupg"],
    &[".kube"],
    &[".config", "gh"],
    &[".npmrc"],
];

const ENV_WALK_MAX_DEPTH: usize = 4;
const ENV_WALK_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
];

/// Declarative `cage.toml` schema.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CageConfig {
    pub preset: Option<String>,
    #[serde(default)]
    pub filesystem: FilesystemConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub env: EnvConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub audit: AuditConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    pub log: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemConfig {
    #[serde(default)]
    pub read: Vec<PathBuf>,
    #[serde(default)]
    pub write: Vec<PathBuf>,
    #[serde(default)]
    pub deny: Vec<PathBuf>,
    pub allow_env: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub policy: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvConfig {
    #[serde(default)]
    pub pass: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    pub max_processes: Option<u32>,
}

/// Fully resolved, canonicalized sandbox policy ready for OS backends.
#[derive(Debug, Clone)]
pub struct Policy {
    pub cwd: PathBuf,
    pub preset_name: Option<String>,
    pub preset_description: Option<String>,
    pub config_source: Option<PathBuf>,
    /// Read-only paths (canonicalized/normalized, excluding paths already in `write_paths`).
    pub read_paths: Vec<PathBuf>,
    /// Read+write paths (canonicalized/normalized).
    pub write_paths: Vec<PathBuf>,
    /// Effective denied paths (built-in sensitive paths + user `--deny` + discovered `.env*`).
    pub deny_paths: Vec<PathBuf>,
    /// Explicitly requested `--read`/`--write` paths that were rejected because they fall inside `deny_paths`.
    pub blocked_grants: Vec<PathBuf>,
    /// `.env*` files discovered inside granted directories when `allow_env == false`.
    pub discovered_env_files: Vec<PathBuf>,
    pub allow_env: bool,
    pub net: NetPolicy,
    pub pass_env: Vec<String>,
    pub max_processes: u32,
    pub audit: bool,
    pub audit_log: Option<PathBuf>,
}

impl Policy {
    /// Resolve policy from CLI arguments, optional `cage.toml`, and optional preset.
    pub fn from_args(args: &RunArgs) -> Result<Self> {
        let cwd =
            std::env::current_dir().context("failed to determine current working directory")?;
        let home = user_home_dir();
        Self::resolve(args, &cwd, home.as_deref())
    }

    /// Deterministic policy resolver taking explicit `cwd` and `home` for testing.
    pub fn resolve(args: &RunArgs, cwd: &Path, home: Option<&Path>) -> Result<Self> {
        let cwd = resolve_path(cwd, cwd, home);

        let (config, config_base_dir, config_source) = match &args.config {
            Some(path) => {
                let resolved_cfg = resolve_path(path, &cwd, home);
                let content = fs::read_to_string(&resolved_cfg).with_context(|| {
                    format!("failed to read config file '{}'", resolved_cfg.display())
                })?;
                let parsed: CageConfig = toml::from_str(&content).with_context(|| {
                    format!("failed to parse TOML config '{}'", resolved_cfg.display())
                })?;
                let base_dir = resolved_cfg
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| cwd.clone());
                (Some(parsed), base_dir, Some(resolved_cfg))
            }
            None => (None, cwd.clone(), None),
        };

        // Determine effective preset (CLI overrides config).
        let effective_preset: Option<Preset> = match args.preset {
            Some(p) => Some(p),
            None => match config.as_ref().and_then(|c| c.preset.as_deref()) {
                Some(name) => Some(name.parse::<Preset>().map_err(anyhow::Error::msg)?),
                None => None,
            },
        };

        let mut read_set: BTreeSet<PathBuf> = BTreeSet::new();
        let mut write_set: BTreeSet<PathBuf> = BTreeSet::new();
        let mut deny_set: BTreeSet<PathBuf> = BTreeSet::new();
        let mut pass_env_set: BTreeSet<String> = BTreeSet::new();
        let mut net = NetPolicy::None;
        let mut allow_env = false;
        let mut max_processes: u32 = 64;
        let mut audit_log: Option<PathBuf> = None;
        let mut preset_name: Option<String> = None;
        let mut preset_description: Option<String> = None;

        // 1. Apply preset layer.
        if let Some(preset) = effective_preset {
            let spec = resolve_preset(preset, &cwd, home);
            preset_name = Some(spec.name.to_string());
            preset_description = Some(spec.description.to_string());
            for p in spec.read_paths {
                read_set.insert(resolve_path(&p, &cwd, home));
            }
            for p in spec.write_paths {
                write_set.insert(resolve_path(&p, &cwd, home));
            }
            for p in spec.deny_paths {
                deny_set.insert(resolve_path(&p, &cwd, home));
            }
            net = spec.net;
            allow_env = spec.allow_env;
            max_processes = spec.max_processes;
            for var in spec.pass_env {
                pass_env_set.insert(var);
            }
        }

        // 2. Apply cage.toml config layer.
        if let Some(cfg) = &config {
            for p in &cfg.filesystem.read {
                read_set.insert(resolve_path(p, &config_base_dir, home));
            }
            for p in &cfg.filesystem.write {
                write_set.insert(resolve_path(p, &config_base_dir, home));
            }
            for p in &cfg.filesystem.deny {
                deny_set.insert(resolve_path(p, &config_base_dir, home));
            }
            if let Some(ae) = cfg.filesystem.allow_env {
                allow_env = ae;
            }
            if let Some(net_str) = &cfg.network.policy {
                net = net_str.parse::<NetPolicy>().map_err(anyhow::Error::msg)?;
            }
            for var in &cfg.env.pass {
                if !var.trim().is_empty() {
                    pass_env_set.insert(var.trim().to_string());
                }
            }
            if let Some(mp) = cfg.limits.max_processes {
                if mp == 0 {
                    bail!("limits.max_processes must be greater than 0");
                }
                max_processes = mp;
            }
            if let Some(log_path) = &cfg.audit.log {
                audit_log = Some(resolve_path(log_path, &config_base_dir, home));
            }
        }

        // 3. Apply explicit CLI flags (highest precedence).
        for p in &args.read {
            read_set.insert(resolve_path(p, &cwd, home));
        }
        for p in &args.write {
            write_set.insert(resolve_path(p, &cwd, home));
        }
        for p in &args.deny {
            deny_set.insert(resolve_path(p, &cwd, home));
        }
        if args.allow_env {
            allow_env = true;
        }
        if let Some(cli_net) = &args.net {
            net = cli_net.clone();
        }
        for var in &args.pass_env {
            if !var.trim().is_empty() {
                pass_env_set.insert(var.trim().to_string());
            }
        }
        if let Some(cli_log) = &args.audit_log {
            audit_log = Some(resolve_path(cli_log, &cwd, home));
        }

        // Default filesystem grant: if no read/write paths were specified anywhere,
        // default to `--write <cwd>` per specification.
        if read_set.is_empty() && write_set.is_empty() {
            write_set.insert(cwd.clone());
        }

        // Always merge built-in sensitive paths into the denylist.
        for sensitive in builtin_sensitive_paths(home) {
            deny_set.insert(resolve_path(&sensitive, &cwd, home));
        }

        // Protect the audit log file from tampering by the sandboxed child process.
        if let Some(log_path) = &audit_log {
            deny_set.insert(log_path.clone());
        }

        // Discover `.env*` files inside allowed paths unless `--allow-env` is active.
        let mut discovered_env_files = Vec::new();
        if !allow_env {
            let mut env_found: BTreeSet<PathBuf> = BTreeSet::new();
            for p in read_set.iter().chain(write_set.iter()) {
                discover_env_files(p, 0, &mut env_found);
            }
            for env_path in env_found {
                deny_set.insert(env_path.clone());
                discovered_env_files.push(env_path);
            }
        }

        // Enforce deny-wins invariant: strip any granted path that is equal to
        // or nested inside a denied path, recording rejected grants for violation alerts.
        let deny_paths: Vec<PathBuf> = deny_set.into_iter().collect();
        let mut blocked_grants_set: BTreeSet<PathBuf> = BTreeSet::new();
        for p in write_set.iter().chain(read_set.iter()) {
            if is_under_any(p, &deny_paths) {
                blocked_grants_set.insert(p.clone());
            }
        }
        write_set.retain(|p| !is_under_any(p, &deny_paths));
        read_set.retain(|p| !is_under_any(p, &deny_paths) && !write_set.contains(p));

        Ok(Self {
            cwd,
            preset_name,
            preset_description,
            config_source,
            read_paths: read_set.into_iter().collect(),
            write_paths: write_set.into_iter().collect(),
            deny_paths,
            blocked_grants: blocked_grants_set.into_iter().collect(),
            discovered_env_files,
            allow_env,
            net,
            pass_env: pass_env_set.into_iter().collect(),
            max_processes,
            audit: args.audit,
            audit_log,
        })
    }

    /// Returns true if `path` is matched by the effective denylist (or `.env*` rule).
    pub fn is_path_denied(&self, path: &Path) -> bool {
        if !self.allow_env {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if is_env_file_name(name) {
                    return true;
                }
            }
        }
        is_under_any(path, &self.deny_paths)
    }
}

/// Returns the user's home directory using standard OS environment variables.
pub fn user_home_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        if let Some(up) = std::env::var_os("USERPROFILE") {
            if !up.is_empty() {
                return Some(PathBuf::from(up));
            }
        }
        if let (Some(drive), Some(path)) =
            (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH"))
        {
            let mut combined = drive;
            combined.push(path);
            if !combined.is_empty() {
                return Some(PathBuf::from(combined));
            }
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

/// Built-in default-deny sensitive paths under the user's home directory.
pub fn builtin_sensitive_paths(home: Option<&Path>) -> Vec<PathBuf> {
    let Some(home_dir) = home else {
        return Vec::new();
    };
    SENSITIVE_HOME_RELATIVE
        .iter()
        .map(|segments| {
            let mut path = home_dir.to_path_buf();
            for seg in *segments {
                path.push(seg);
            }
            path
        })
        .collect()
}

/// Returns true if a filename matches `.env*` (case-insensitive).
pub fn is_env_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".env" || lower.starts_with(".env.") || lower == ".envrc"
}

/// Expands `~`, resolves against `cwd`, canonicalizes existing paths (or longest
/// existing ancestor), and normalizes lexical components.
pub fn resolve_path(raw: &Path, cwd: &Path, home: Option<&Path>) -> PathBuf {
    let expanded = expand_tilde(raw, home);
    let abs = if expanded.is_absolute() {
        expanded
    } else {
        cwd.join(expanded)
    };

    if let Ok(canon) = fs::canonicalize(&abs) {
        return strip_win_verbatim_prefix(canon);
    }

    // Walk up until we find an existing ancestor to canonicalize, then append
    // the normalized suffix so non-existent targets (e.g. ~/.aws) stay clean.
    let normalized = lexical_normalize(&abs);
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = normalized.as_path();

    while !cursor.exists() {
        if let Some(name) = cursor.file_name() {
            suffix.push(name.to_os_string());
        } else {
            break;
        }
        match cursor.parent() {
            Some(parent) if parent != cursor => cursor = parent,
            _ => break,
        }
    }

    let mut base = match fs::canonicalize(cursor) {
        Ok(canon) => strip_win_verbatim_prefix(canon),
        Err(_) => cursor.to_path_buf(),
    };
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    base
}

fn expand_tilde(path: &Path, home: Option<&Path>) -> PathBuf {
    let Some(home_dir) = home else {
        return path.to_path_buf();
    };
    let s = path.to_string_lossy();
    if s == "~" {
        return home_dir.to_path_buf();
    }
    if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
        return home_dir.join(rest);
    }
    path.to_path_buf()
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn strip_win_verbatim_prefix(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(stripped);
    }
    path
}

#[cfg(not(target_os = "windows"))]
fn strip_win_verbatim_prefix(path: PathBuf) -> PathBuf {
    path
}

fn is_under_any(candidate: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path_starts_with(candidate, root))
}

fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let c = candidate.to_string_lossy().to_ascii_lowercase();
        let r = root.to_string_lossy().to_ascii_lowercase();
        let r_trimmed = r.trim_end_matches(['\\', '/']);
        if c == r_trimmed {
            return true;
        }
        c.starts_with(r_trimmed)
            && c.as_bytes()
                .get(r_trimmed.len())
                .map(|b| *b == b'\\' || *b == b'/')
                .unwrap_or(false)
    }
    #[cfg(not(target_os = "windows"))]
    {
        candidate.starts_with(root)
    }
}

fn discover_env_files(path: &Path, depth: usize, found: &mut BTreeSet<PathBuf>) {
    if depth > ENV_WALK_MAX_DEPTH {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if is_env_file_name(name) {
                found.insert(path.to_path_buf());
            }
        }
        return;
    }
    if !meta.is_dir() {
        return;
    }

    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let child_path = entry.path();
        let Some(name) = child_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_file() && is_env_file_name(name) {
            let resolved = fs::canonicalize(&child_path)
                .map(strip_win_verbatim_prefix)
                .unwrap_or(child_path);
            found.insert(resolved);
        } else if ft.is_dir() && !ENV_WALK_SKIP_DIRS.contains(&name) {
            discover_env_files(&child_path, depth + 1, found);
        }
    }
}

/// Template written by `cage init`.
pub const CAGE_TOML_TEMPLATE: &str = r#"# cage.toml — Declarative Native OS Sandbox Policy
# Usage: cage --config ./cage.toml -- <command> [args...]
#
# Security note: cage never auto-loads ./cage.toml implicitly to prevent
# untrusted repositories from weakening your sandbox. Pass --config explicitly.

# Optional base preset: "claude" | "codex" | "mcp-stdio" | "strict"
preset = "mcp-stdio"

[filesystem]
# Read-only directories or files (relative paths resolve from this file's directory)
read = ["."]

# Read+write directories or files (leave empty for read-only MCP servers;
# set to ["."] or ["./src"] for autonomous coding agents)
write = []

# Additional denied paths (merged with built-in sensitive denylist:
# ~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.config/gh, ~/.npmrc, and .env*)
deny = ["./secrets"]

# Opt-in to allow reading .env* files inside granted paths (default: false)
allow_env = false

[network]
# Options: "none" | "localhost" | "all" | "api.anthropic.com,api.openai.com"
policy = "none"

[env]
# Sensitive variables (AWS_*, *_TOKEN, *_SECRET, *_API_KEY, etc.) are scrubbed
# by default. List exact variable names here to pass them through explicitly:
# pass = ["ANTHROPIC_API_KEY"]
pass = []

[limits]
# Maximum active child processes (enforced via Windows Job Objects / OS limits)
max_processes = 32

[audit]
# Optional tamper-protected JSONL audit trail (auto-denied to the sandboxed child):
# log = "./cage-audit.jsonl"
"#;

/// Creates `cage.toml` in `cwd`. Refuses to overwrite unless `force` is true.
pub fn write_init_config(cwd: &Path, force: bool) -> Result<PathBuf> {
    let target = cwd.join("cage.toml");
    if target.exists() && !force {
        bail!(
            "'{}' already exists (re-run with `cage init --force` to overwrite)",
            target.display()
        );
    }
    fs::write(&target, CAGE_TOML_TEMPLATE)
        .with_context(|| format!("failed to write '{}'", target.display()))?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn default_policy_grants_cwd_write_and_blocks_sensitive_paths_and_env_files() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("project");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(work.join("src")).unwrap();
        fs::write(work.join(".env"), "SECRET=1").unwrap();
        fs::write(work.join("src").join(".env.local"), "SECRET=2").unwrap();

        let args = RunArgs::default();
        let policy = Policy::resolve(&args, &work, Some(&home)).unwrap();

        assert_eq!(policy.net, NetPolicy::None);
        assert!(!policy.allow_env);
        assert_eq!(policy.write_paths.len(), 1);
        assert!(policy.read_paths.is_empty());

        let ssh_resolved = resolve_path(&home.join(".ssh"), &work, Some(&home));
        let aws_resolved = resolve_path(&home.join(".aws"), &work, Some(&home));
        assert!(policy.deny_paths.contains(&ssh_resolved));
        assert!(policy.deny_paths.contains(&aws_resolved));
        assert_eq!(policy.discovered_env_files.len(), 2);
        assert!(policy.is_path_denied(&work.join(".env")));
        assert!(policy.is_path_denied(&work.join("src").join(".env.local")));
    }

    #[test]
    fn allow_env_opts_in_to_dotenv_files() {
        let tmp = TempDir::new().unwrap();
        let work = tmp.path().join("project");
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join(".env"), "FOO=bar").unwrap();

        let args = RunArgs {
            allow_env: true,
            ..RunArgs::default()
        };
        let policy = Policy::resolve(&args, &work, None).unwrap();

        assert!(policy.allow_env);
        assert!(policy.discovered_env_files.is_empty());
        assert!(!policy.is_path_denied(&work.join(".env")));
    }

    #[test]
    fn deny_wins_over_explicit_read_or_write() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("project");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(&work).unwrap();

        let args = RunArgs {
            read: vec![home.join(".ssh")],
            write: vec![work.clone()],
            ..RunArgs::default()
        };
        let policy = Policy::resolve(&args, &work, Some(&home)).unwrap();
        let ssh_resolved = resolve_path(&home.join(".ssh"), &work, Some(&home));
        assert!(!policy.read_paths.contains(&ssh_resolved));
        assert!(policy.deny_paths.contains(&ssh_resolved));
    }

    #[test]
    fn loads_config_and_allows_cli_overrides() {
        let tmp = TempDir::new().unwrap();
        let work = tmp.path().join("project");
        fs::create_dir_all(work.join("docs")).unwrap();
        let cfg_path = write_init_config(&work, false).unwrap();

        let args = RunArgs {
            config: Some(cfg_path),
            write: vec![PathBuf::from("./docs")],
            net: Some(NetPolicy::Localhost),
            pass_env: vec!["ANTHROPIC_API_KEY".to_string()],
            ..RunArgs::default()
        };

        let policy = Policy::resolve(&args, &work, None).unwrap();
        assert_eq!(policy.preset_name.as_deref(), Some("mcp-stdio"));
        assert_eq!(policy.net, NetPolicy::Localhost);
        assert!(policy.pass_env.contains(&"ANTHROPIC_API_KEY".to_string()));
        assert_eq!(policy.max_processes, 32);
        let docs_resolved = resolve_path(&work.join("docs"), &work, None);
        assert!(policy.write_paths.contains(&docs_resolved));
    }

    #[test]
    fn init_refuses_overwrite_without_force() {
        let tmp = TempDir::new().unwrap();
        write_init_config(tmp.path(), false).unwrap();
        assert!(write_init_config(tmp.path(), false).is_err());
        write_init_config(tmp.path(), true).unwrap();
    }
}
