use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::NetPolicy;
use crate::policy::{is_env_file_name, Policy};
#[cfg(target_os = "linux")]
use crate::sandbox::{ExecutionOutcome, SandboxBackend};

#[cfg(target_os = "linux")]
use anyhow::{bail, Context, Result};
#[cfg(target_os = "linux")]
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::time::Instant;

/// Minimal read-only system runtime paths required for dynamically linked binaries
/// (`node`, `python`, `claude`, `sh`) to execute under Landlock without exposing user home.
#[cfg(target_os = "linux")]
pub const LINUX_SYSTEM_RO_PATHS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
    "/dev/tty",
    "/proc/self",
];

/// Minimal write paths needed for standard POSIX device nodes.
#[cfg(target_os = "linux")]
pub const LINUX_SYSTEM_RW_PATHS: &[&str] = &["/dev/null", "/dev/zero", "/dev/tty"];

const DECOMPOSE_MAX_DEPTH: usize = 6;

/// Because Linux Landlock is strictly allow-list based (no negative deny rule inside
/// a granted parent directory), any granted directory that contains a denied subpath
/// (such as `.env` or `--deny ./secrets`) is recursively decomposed into its safe
/// sibling entries, omitting the denied target(s).
pub fn decompose_allowed_paths(
    allowed_roots: &[PathBuf],
    denied_paths: &[PathBuf],
    block_env_files: bool,
) -> Vec<PathBuf> {
    let mut out: BTreeSet<PathBuf> = BTreeSet::new();
    for root in allowed_roots {
        decompose_single(root, denied_paths, block_env_files, 0, &mut out);
    }
    out.into_iter().collect()
}

fn decompose_single(
    current: &Path,
    denied_paths: &[PathBuf],
    block_env_files: bool,
    depth: usize,
    out: &mut BTreeSet<PathBuf>,
) {
    if is_denied(current, denied_paths, block_env_files) {
        return;
    }

    let has_nested_deny = denied_paths
        .iter()
        .any(|d| d != current && d.starts_with(current));

    if !has_nested_deny {
        out.insert(current.to_path_buf());
        return;
    }

    if depth >= DECOMPOSE_MAX_DEPTH {
        // Refuse to grant a directory that still hides a denied path beyond max depth.
        return;
    }

    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    for entry in entries.flatten() {
        // Never emit symlinks as Landlock PathBeneath rules: opening a symlink
        // target would grant kernel access to files outside the allowed root!
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let child = entry.path();
        if is_denied(&child, denied_paths, block_env_files) {
            continue;
        }
        let child_has_nested = denied_paths
            .iter()
            .any(|d| d != &child && d.starts_with(&child));
        if child_has_nested {
            decompose_single(&child, denied_paths, block_env_files, depth + 1, out);
        } else {
            out.insert(child);
        }
    }
}

fn is_denied(path: &Path, denied_paths: &[PathBuf], block_env_files: bool) -> bool {
    if block_env_files {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if is_env_file_name(name) {
                return true;
            }
        }
    }
    denied_paths.iter().any(|d| path.starts_with(d))
}

#[allow(dead_code)]
pub fn describe_linux_enforcement(policy: &Policy) -> Vec<String> {
    let mut lines = vec![
        "PR_SET_NO_NEW_PRIVS enforced via prctl() before execvp".to_string(),
        format!(
            "Landlock LSM allow-list ruleset (RW={}, RO={}, denied exclusions={})",
            policy.write_paths.len(),
            policy.read_paths.len(),
            policy.deny_paths.len()
        ),
        "Nested denied paths / .env* files excluded via Landlock sibling directory decomposition"
            .to_string(),
    ];
    match &policy.net {
        NetPolicy::None => {
            lines.push(
                "Landlock ABI v4+ AccessNet blocks TCP bind/connect (fallback warning on ABI < v4)"
                    .to_string(),
            );
        }
        NetPolicy::Localhost => {
            lines.push("Network policy 'localhost': requires complementary netns/firewall for strict loopback-only enforcement".to_string());
        }
        NetPolicy::All => {
            lines.push("Network policy 'all': outbound and inbound network permitted".to_string());
        }
        NetPolicy::Hosts(hosts) => {
            lines.push(format!(
                "In-process egress allowlist proxy for [{}] + Landlock ABI v4+ NetPort pinning outbound TCP strictly to proxy port",
                hosts.join(", ")
            ));
        }
    }
    lines
}

#[cfg(target_os = "linux")]
pub struct LinuxLandlockBackend;

#[cfg(target_os = "linux")]
impl SandboxBackend for LinuxLandlockBackend {
    fn name(&self) -> &'static str {
        "linux-landlock"
    }

    fn describe_enforcement(&self, policy: &Policy) -> Vec<String> {
        describe_linux_enforcement(policy)
    }

    fn run(
        &self,
        policy: &Policy,
        command: &[String],
        scrubbed_env: &[(String, String)],
        proxy_port: Option<u16>,
    ) -> Result<ExecutionOutcome> {
        use landlock::{
            path_beneath_rules, Access, AccessFs, AccessNet, NetPort, Ruleset, RulesetAttr,
            RulesetCreatedAttr, RulesetStatus, ABI,
        };

        if command.is_empty() {
            bail!("empty command");
        }

        let spawn_start = Instant::now();
        let mut warnings = Vec::new();

        // Probe highest supported Landlock ABI before fork().
        let detected_abi = probe_highest_abi();
        let effective_ro =
            decompose_allowed_paths(&policy.read_paths, &policy.deny_paths, !policy.allow_env);
        let effective_rw =
            decompose_allowed_paths(&policy.write_paths, &policy.deny_paths, !policy.allow_env);

        let mut prepared_ruleset = None;

        if let Some(abi) = detected_abi {
            let mut builder = Ruleset::default()
                .handle_access(AccessFs::from_all(abi))
                .context("failed to configure Landlock filesystem access mask")?;

            let has_net_abi = matches!(abi, ABI::V4 | ABI::V5);
            let mut pin_proxy_port: Option<u16> = None;

            match &policy.net {
                NetPolicy::None => {
                    if has_net_abi {
                        builder = builder
                            .handle_access(AccessNet::from_all(abi))
                            .context("failed to configure Landlock network access mask")?;
                    } else {
                        warnings.push(
                            "kernel Landlock ABI < v4 does not support TCP network filtering (--net none requires Linux >= 6.7 for kernel-level TCP blocking)".to_string(),
                        );
                    }
                }
                NetPolicy::Hosts(_) => {
                    if let Some(port) = proxy_port {
                        if has_net_abi {
                            builder = builder
                                .handle_access(AccessNet::from_all(abi))
                                .context("failed to configure Landlock network proxy-pin mask")?;
                            pin_proxy_port = Some(port);
                        } else {
                            warnings.push(
                                "egress allowlist proxy is active via HTTP(S)_PROXY, but kernel Landlock ABI < v4 cannot pin raw TCP sockets to the proxy port (requires Linux >= 6.7)".to_string(),
                            );
                        }
                    }
                }
                NetPolicy::Localhost => {
                    warnings.push(
                        "Landlock does not natively distinguish loopback vs remote IPs for --net localhost".to_string(),
                    );
                }
                NetPolicy::All => {}
            }

            let mut created = builder
                .create()
                .context("failed to create Landlock ruleset")?;

            // Pin outbound TCP strictly to cage's ephemeral localhost allowlist proxy port.
            if let Some(port) = pin_proxy_port {
                created = created
                    .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                    .context("failed to add Landlock NetPort rule for egress proxy")?;
            }

            // Essential read-only system runtime paths.
            let sys_ro: Vec<PathBuf> = LINUX_SYSTEM_RO_PATHS
                .iter()
                .map(PathBuf::from)
                .filter(|p| p.exists())
                .collect();
            created = created
                .add_rules(path_beneath_rules(&sys_ro, AccessFs::from_read(abi)))
                .context("failed to add Linux system read-only Landlock rules")?;

            // Essential POSIX device write paths.
            let sys_rw: Vec<PathBuf> = LINUX_SYSTEM_RW_PATHS
                .iter()
                .map(PathBuf::from)
                .filter(|p| p.exists())
                .collect();
            created = created
                .add_rules(path_beneath_rules(&sys_rw, AccessFs::from_all(abi)))
                .context("failed to add Linux system device Landlock rules")?;

            // User read-only rules (with denied subpaths already decomposed out).
            let existing_ro: Vec<PathBuf> =
                effective_ro.into_iter().filter(|p| p.exists()).collect();
            if !existing_ro.is_empty() {
                created = created
                    .add_rules(path_beneath_rules(&existing_ro, AccessFs::from_read(abi)))
                    .context("failed to add Landlock read-only rules")?;
            }

            // User read+write rules (with denied subpaths already decomposed out).
            let existing_rw: Vec<PathBuf> =
                effective_rw.into_iter().filter(|p| p.exists()).collect();
            if !existing_rw.is_empty() {
                created = created
                    .add_rules(path_beneath_rules(&existing_rw, AccessFs::from_all(abi)))
                    .context("failed to add Landlock read-write rules")?;
            }

            prepared_ruleset = Some(created);
        } else {
            warnings.push(
                "Landlock LSM unavailable on this Linux kernel (< 5.13 or disabled); falling back to PR_SET_NO_NEW_PRIVS + environment scrubbing only".to_string(),
            );
        }

        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..]);
        cmd.current_dir(&policy.cwd);
        cmd.env_clear();
        for (k, v) in scrubbed_env {
            cmd.env(k, v);
        }

        // Apply PR_SET_NO_NEW_PRIVS + Landlock in pre_exec right before execvp.
        // All heap allocations and open() syscalls already completed above.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(ruleset) = prepared_ruleset.take() {
                    let status = ruleset.restrict_self().map_err(|e| {
                        std::io::Error::new(std::io::ErrorKind::PermissionDenied, e)
                    })?;
                    if matches!(status.ruleset, RulesetStatus::NotEnforced) {
                        // Already warned in parent when ABI probe failed.
                    }
                }
                Ok(())
            });
        }

        let sandbox_setup = spawn_start.elapsed();
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn '{}'", command[0]))?;
        let spawn_overhead = spawn_start.elapsed();

        let status = child
            .wait()
            .with_context(|| format!("failed waiting on '{}'", command[0]))?;

        let (exit_code, violation_hint) = if let Some(code) = status.code() {
            let hint = if code == 126 {
                Some(
                    "command execution denied (EACCES — possible Landlock policy violation)"
                        .to_string(),
                )
            } else {
                None
            };
            (code, hint)
        } else if let Some(sig) = status.signal() {
            let hint = Some(format!(
                "child terminated by signal {sig} (possible sandbox policy enforcement)"
            ));
            (128 + sig, hint)
        } else {
            (1, None)
        };

        Ok(ExecutionOutcome {
            exit_code,
            sandbox_setup,
            spawn_overhead,
            warnings,
            violation_hint,
        })
    }
}

#[cfg(target_os = "linux")]
fn probe_highest_abi() -> Option<landlock::ABI> {
    use landlock::{Access, AccessFs, Ruleset, RulesetAttr, ABI};

    for abi in [ABI::V5, ABI::V4, ABI::V3, ABI::V2, ABI::V1] {
        let ok = Ruleset::default()
            .handle_access(AccessFs::from_all(abi))
            .and_then(|r| r.create())
            .is_ok();
        if ok {
            return Some(abi);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn decomposes_allowed_directory_around_dotenv_and_denied_subdir() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("secrets")).unwrap();
        fs::write(root.join(".env"), "KEY=123").unwrap();
        fs::write(root.join("src").join("main.rs"), "fn main() {}").unwrap();
        fs::write(root.join("src").join(".env.local"), "TOKEN=abc").unwrap();
        fs::write(root.join("secrets").join("prod.key"), "private").unwrap();

        let denied = vec![
            root.join(".env"),
            root.join("src").join(".env.local"),
            root.join("secrets"),
        ];

        let effective = decompose_allowed_paths(&[root.to_path_buf()], &denied, true);

        assert!(effective.contains(&root.join("src").join("main.rs")));
        assert!(!effective.contains(&root.to_path_buf()));
        assert!(!effective.contains(&root.join(".env")));
        assert!(!effective.contains(&root.join("src").join(".env.local")));
        assert!(!effective.contains(&root.join("secrets")));
    }

    #[test]
    fn keeps_clean_directory_intact_without_decomposition() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src").join("lib.rs"), "").unwrap();

        let effective = decompose_allowed_paths(&[root.to_path_buf()], &[], true);
        assert_eq!(effective, vec![root.to_path_buf()]);
    }
}
