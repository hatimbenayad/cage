use std::path::Path;

use crate::cli::NetPolicy;
use crate::policy::Policy;
#[cfg(target_os = "macos")]
use crate::sandbox::{ExecutionOutcome, SandboxBackend};

#[cfg(target_os = "macos")]
use anyhow::{bail, Context, Result};
#[cfg(target_os = "macos")]
use std::fs;
#[cfg(target_os = "macos")]
use std::os::unix::process::ExitStatusExt;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Escape a filesystem path for inclusion inside a Seatbelt SBPL double-quoted string.
fn sbpl_escape(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\0' => {}
            other => out.push(other),
        }
    }
    out
}

fn sbpl_path_matcher(path: &Path) -> String {
    let escaped = sbpl_escape(path);
    if path.is_file() {
        format!("(literal \"{escaped}\")")
    } else {
        format!("(subpath \"{escaped}\")")
    }
}

/// Deterministically compiles a resolved `Policy` into an Apple Seatbelt (`.sb`) profile.
///
/// Rule ordering follows Seatbelt's last-match precedence:
/// 1. `(deny default)` baseline
/// 2. Minimal runtime + system library read allowances
/// 3. Explicit user `read_paths` and `write_paths`
/// 4. Network policy (`none` | `localhost` | `all` | host allowlist)
/// 5. Explicit `deny_paths` and `.env*` regex overrides LAST so deny always wins.
pub fn compile_seatbelt_profile(policy: &Policy, proxy_port: Option<u16>) -> String {
    let mut sb = String::with_capacity(2048);

    sb.push_str("(version 1)\n");
    sb.push_str("(deny default)\n\n");

    sb.push_str(";; Minimal process & runtime essentials\n");
    sb.push_str("(allow process-exec)\n");
    sb.push_str("(allow process-fork)\n");
    sb.push_str("(allow process-info* (target same-sandbox))\n");
    sb.push_str("(allow signal (target same-sandbox))\n");
    sb.push_str("(allow sysctl-read)\n");
    sb.push_str("(allow mach-lookup)\n");
    sb.push_str("(allow file-read-metadata)\n");
    sb.push_str("(allow file-map-executable)\n\n");

    sb.push_str(";; System libraries, binaries, dyld caches, and POSIX device nodes\n");
    sb.push_str("(allow file-read*\n");
    for sys_dir in [
        "/usr/lib",
        "/usr/bin",
        "/usr/sbin",
        "/usr/share",
        "/bin",
        "/sbin",
        "/System/Library",
        "/System/Cryptexes",
        "/System/Volumes/Preboot/Cryptexes",
        "/Library/Frameworks",
        "/Library/Apple",
        "/opt/homebrew",
        "/usr/local",
        "/private/var/db",
        "/private/etc",
    ] {
        sb.push_str(&format!("  (subpath \"{sys_dir}\")\n"));
    }
    for literal in [
        "/",
        "/etc",
        "/tmp",
        "/var",
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
        "/dev/tty",
        "/dev/dtracehelper",
    ] {
        sb.push_str(&format!("  (literal \"{literal}\")\n"));
    }
    sb.push_str(")\n");

    sb.push_str("(allow file-write*\n");
    for dev in ["/dev/null", "/dev/zero", "/dev/tty", "/dev/dtracehelper"] {
        sb.push_str(&format!("  (literal \"{dev}\")\n"));
    }
    sb.push_str(")\n\n");

    if !policy.read_paths.is_empty() {
        sb.push_str(";; Allowed read-only paths\n");
        sb.push_str("(allow file-read*\n");
        for path in &policy.read_paths {
            sb.push_str(&format!("  {}\n", sbpl_path_matcher(path)));
        }
        sb.push_str(")\n\n");
    }

    if !policy.write_paths.is_empty() {
        sb.push_str(";; Allowed read+write paths\n");
        sb.push_str("(allow file-read* file-write*\n");
        for path in &policy.write_paths {
            sb.push_str(&format!("  {}\n", sbpl_path_matcher(path)));
        }
        sb.push_str(")\n\n");
    }

    sb.push_str(";; Network policy\n");
    match &policy.net {
        NetPolicy::None => {
            sb.push_str("(deny network*)\n\n");
        }
        NetPolicy::Localhost => {
            sb.push_str("(deny network*)\n");
            sb.push_str("(allow network* (local ip \"localhost:*\"))\n");
            sb.push_str("(allow network-outbound (remote ip \"localhost:*\"))\n");
            sb.push_str("(allow network-inbound (local ip \"localhost:*\"))\n\n");
        }
        NetPolicy::All => {
            sb.push_str("(allow network*)\n\n");
        }
        NetPolicy::Hosts(hosts) => {
            sb.push_str(&format!(";; Host allowlist: {}\n", hosts.join(", ")));
            sb.push_str("(deny network*)\n");
            if let Some(port) = proxy_port {
                sb.push_str(&format!(
                    "(allow network-outbound (remote tcp \"localhost:{port}\"))\n\n"
                ));
            } else {
                sb.push_str("(allow network-outbound (remote unix-socket))\n");
                sb.push_str("(allow network-outbound (remote udp \"*:53\"))\n");
                sb.push_str("(allow network-outbound (remote tcp \"*:443\"))\n\n");
            }
        }
    }

    // Denylist rules MUST come last in Seatbelt SBPL so they override broad parent grants.
    sb.push_str(";; Sensitive path & explicit denylist overrides (last-match wins)\n");
    for denied in &policy.deny_paths {
        let escaped = sbpl_escape(denied);
        sb.push_str(&format!(
            "(deny file-read* file-write* (subpath \"{escaped}\") (literal \"{escaped}\"))\n"
        ));
    }

    if !policy.allow_env {
        sb.push_str(";; Default-deny .env* files across all paths\n");
        sb.push_str("(deny file-read* file-write* (regex #\"(^|.*/)\\.env(\\..*)?$\"))\n");
        sb.push_str("(deny file-read* file-write* (regex #\"(^|.*/)\\.envrc$\"))\n");
    }

    sb
}

#[allow(dead_code)]
pub fn describe_macos_enforcement(policy: &Policy) -> Vec<String> {
    let mut lines = vec![
        "Apple Seatbelt via `/usr/bin/sandbox-exec -f <profile>` with `(deny default)`".to_string(),
        format!(
            "Explicit SBPL path rules: RW={}, RO={}, last-match DENY={}",
            policy.write_paths.len(),
            policy.read_paths.len(),
            policy.deny_paths.len()
        ),
    ];
    if !policy.allow_env {
        lines.push(
            "SBPL regex override denies all `.env`, `.env.*`, and `.envrc` files".to_string(),
        );
    }
    match &policy.net {
        NetPolicy::None => lines.push("SBPL `(deny network*)` blocks all sockets".to_string()),
        NetPolicy::Localhost => {
            lines.push("SBPL restricts network traffic to localhost loopback only".to_string())
        }
        NetPolicy::All => lines.push("SBPL `(allow network*)` permits network access".to_string()),
        NetPolicy::Hosts(hosts) => lines.push(format!(
            "In-process egress allowlist proxy for [{}] + Seatbelt kernel proxy-pinning `(deny network*)` + `(allow network-outbound (remote tcp \"localhost:<proxy_port>\"))`",
            hosts.join(", ")
        )),
    }
    lines
}

#[cfg(target_os = "macos")]
pub struct MacosSeatbeltBackend;

#[cfg(target_os = "macos")]
struct TempProfileGuard(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for TempProfileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(target_os = "macos")]
impl SandboxBackend for MacosSeatbeltBackend {
    fn name(&self) -> &'static str {
        "macos-seatbelt"
    }

    fn describe_enforcement(&self, policy: &Policy) -> Vec<String> {
        describe_macos_enforcement(policy)
    }

    fn run(
        &self,
        policy: &Policy,
        command: &[String],
        scrubbed_env: &[(String, String)],
        proxy_port: Option<u16>,
    ) -> Result<ExecutionOutcome> {
        if command.is_empty() {
            bail!("empty command");
        }

        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if !sandbox_exec.exists() {
            bail!("/usr/bin/sandbox-exec not found on this macOS host");
        }

        let spawn_start = Instant::now();
        let warnings = Vec::new();

        let profile_text = compile_seatbelt_profile(policy, proxy_port);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let profile_path =
            std::env::temp_dir().join(format!("cage-{}-{nonce}.sb", std::process::id()));
        fs::write(&profile_path, profile_text).with_context(|| {
            format!(
                "failed to write temporary Seatbelt profile '{}'",
                profile_path.display()
            )
        })?;
        let _guard = TempProfileGuard(profile_path.clone());

        let mut cmd = Command::new(sandbox_exec);
        cmd.arg("-f").arg(&profile_path).arg("--");
        cmd.arg(&command[0]);
        cmd.args(&command[1..]);
        cmd.current_dir(&policy.cwd);
        cmd.env_clear();
        for (k, v) in scrubbed_env {
            cmd.env(k, v);
        }

        let sandbox_setup = spawn_start.elapsed();
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to launch sandbox-exec for '{}'", command[0]))?;
        let spawn_overhead = spawn_start.elapsed();

        let status = child
            .wait()
            .with_context(|| format!("failed waiting on sandboxed '{}'", command[0]))?;

        let (exit_code, violation_hint) = if let Some(code) = status.code() {
            let hint = if code == 71 || code == 126 {
                Some("Seatbelt denied operation or profile execution".to_string())
            } else {
                None
            };
            (code, hint)
        } else if let Some(sig) = status.signal() {
            let hint = Some(format!(
                "child terminated by signal {sig} (possible Seatbelt sandbox violation)"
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::RunArgs;
    use std::path::PathBuf;

    #[test]
    fn compiles_deterministic_seatbelt_profile_with_deny_last() {
        let cwd = PathBuf::from("/tmp/cage-project");
        let home = PathBuf::from("/Users/dev");
        let args = RunArgs {
            write: vec![PathBuf::from("/tmp/cage-project/src")],
            read: vec![PathBuf::from("/tmp/cage-project/docs")],
            deny: vec![PathBuf::from("/tmp/cage-project/src/secrets")],
            net: Some(NetPolicy::None),
            ..RunArgs::default()
        };

        let policy = Policy::resolve(&args, &cwd, Some(&home)).unwrap();
        let profile = compile_seatbelt_profile(&policy, None);

        assert!(profile.starts_with("(version 1)\n(deny default)"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(allow file-read* file-write*"));
        assert!(profile.contains(".ssh"));
        assert!(profile.contains(".aws"));
        assert!(
            profile.contains(r#"(deny file-read* file-write* (regex #"(^|.*/)\.env(\..*)?$"))"#)
        );

        // Verify deny rules appear AFTER allow rules (Seatbelt last-match wins).
        let allow_pos = profile.find("(allow file-read* file-write*").unwrap();
        let deny_pos = profile
            .find(";; Sensitive path & explicit denylist overrides")
            .unwrap();
        assert!(deny_pos > allow_pos);
    }

    #[test]
    fn allow_env_omits_dotenv_regex_denial() {
        let cwd = PathBuf::from("/tmp/cage-project");
        let args = RunArgs {
            allow_env: true,
            net: Some(NetPolicy::Localhost),
            ..RunArgs::default()
        };
        let policy = Policy::resolve(&args, &cwd, None).unwrap();
        let profile = compile_seatbelt_profile(&policy, None);

        assert!(!profile.contains(r#"\.env(\..*)?$"#));
        assert!(profile.contains(r#"(allow network-outbound (remote ip "localhost:*"))"#));
    }

    #[test]
    fn pins_host_allowlist_strictly_to_local_egress_proxy_port() {
        let cwd = PathBuf::from("/tmp/cage-project");
        let args = RunArgs {
            net: Some(NetPolicy::Hosts(vec!["api.anthropic.com".to_string()])),
            ..RunArgs::default()
        };
        let policy = Policy::resolve(&args, &cwd, None).unwrap();
        let profile = compile_seatbelt_profile(&policy, Some(49152));

        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains(r#"(allow network-outbound (remote tcp "localhost:49152"))"#));
        assert!(!profile.contains(r#"(remote udp "*:53")"#));
        assert!(!profile.contains(r#"(remote tcp "*:443")"#));
    }
}
