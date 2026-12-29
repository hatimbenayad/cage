use std::io::{self, Write};

use crate::ui::Theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeStatus {
    Available,
    #[allow(dead_code)]
    Partial,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct ProbeCheck {
    pub name: String,
    pub status: ProbeStatus,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub os_label: String,
    pub backend: &'static str,
    pub checks: Vec<ProbeCheck>,
    pub ready: bool,
}

/// Probe native OS sandboxing primitives on the current host.
pub fn run_doctor() -> DoctorReport {
    #[cfg(target_os = "linux")]
    {
        probe_linux()
    }
    #[cfg(target_os = "macos")]
    {
        probe_macos()
    }
    #[cfg(target_os = "windows")]
    {
        probe_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        DoctorReport {
            os_label: std::env::consts::OS.to_string(),
            backend: "unsupported",
            checks: vec![ProbeCheck {
                name: "Native OS sandbox".into(),
                status: ProbeStatus::Unavailable,
                detail: "Only Linux, macOS, and Windows are supported.".into(),
            }],
            ready: false,
        }
    }
}

pub fn render_doctor_report(report: &DoctorReport, theme: &Theme) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} host sandbox capability probe\n",
        theme.blue("[cage doctor]")
    ));
    out.push_str(&format!(
        "  {} {}\n",
        theme.dim("os:     "),
        report.os_label
    ));
    out.push_str(&format!(
        "  {} {}\n\n",
        theme.dim("backend:"),
        theme.bold(report.backend)
    ));

    for check in &report.checks {
        let tag = match check.status {
            ProbeStatus::Available => theme.blue("[OK]  "),
            ProbeStatus::Partial => theme.gold("[WARN]"),
            ProbeStatus::Unavailable => theme.gold("[NONE]"),
        };
        out.push_str(&format!(
            "  {} {} — {}\n",
            tag,
            theme.bold(&check.name),
            check.detail
        ));
    }

    out.push('\n');
    if report.ready {
        out.push_str(&format!(
            "  {} Native isolation primitives are ready.\n",
            theme.blue("Status:")
        ));
    } else {
        out.push_str(&format!(
            "  {} Native kernel sandboxing is degraded on this host.\n",
            theme.gold("Status:")
        ));
    }
    out
}

pub fn print_doctor_report(report: &DoctorReport) {
    let theme = Theme::for_stdout();
    let text = render_doctor_report(report, &theme);
    let mut out = io::stdout().lock();
    let _ = write!(out, "{text}");
}

#[cfg(target_os = "linux")]
fn probe_linux() -> DoctorReport {
    use landlock::{Access, AccessFs, Ruleset, RulesetAttr, ABI};

    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let abis = [
        (ABI::V5, "v5 (FS + TCP net + ioctl/scope)"),
        (ABI::V4, "v4 (FS + TCP net)"),
        (ABI::V3, "v3 (FS + truncate)"),
        (ABI::V2, "v2 (FS + refer)"),
        (ABI::V1, "v1 (FS basic)"),
    ];

    let mut highest_abi: Option<(ABI, &str)> = None;
    for (abi, desc) in abis {
        let probe = Ruleset::default()
            .handle_access(AccessFs::from_all(abi))
            .and_then(|r| r.create());
        if probe.is_ok() {
            highest_abi = Some((abi, desc));
            break;
        }
    }

    let mut checks = Vec::new();
    let ready = if let Some((abi, desc)) = highest_abi {
        let status = if matches!(abi, ABI::V4 | ABI::V5) {
            ProbeStatus::Available
        } else {
            ProbeStatus::Partial
        };
        checks.push(ProbeCheck {
            name: "Landlock LSM".into(),
            status,
            detail: format!("ABI {desc}"),
        });
        true
    } else {
        checks.push(ProbeCheck {
            name: "Landlock LSM".into(),
            status: ProbeStatus::Unavailable,
            detail: "Kernel lacks Landlock ABI v1+ (requires Linux >= 5.13 with CONFIG_SECURITY_LANDLOCK=y)".into(),
        });
        false
    };

    checks.push(ProbeCheck {
        name: "PR_SET_NO_NEW_PRIVS".into(),
        status: ProbeStatus::Available,
        detail: "Available via prctl() before execvp".into(),
    });

    checks.push(ProbeCheck {
        name: "Environment scrubbing".into(),
        status: ProbeStatus::Available,
        detail: "Active across all spawned children".into(),
    });

    DoctorReport {
        os_label: format!("Linux {kernel} ({})", std::env::consts::ARCH),
        backend: "linux-landlock",
        checks,
        ready,
    }
}

#[cfg(target_os = "macos")]
fn probe_macos() -> DoctorReport {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    let macos_ver = Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    let sb_path = Path::new("/usr/bin/sandbox-exec");
    let sb_ok = sb_path
        .metadata()
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false);

    let checks = vec![
        ProbeCheck {
            name: "Seatbelt (/usr/bin/sandbox-exec)".into(),
            status: if sb_ok {
                ProbeStatus::Available
            } else {
                ProbeStatus::Unavailable
            },
            detail: if sb_ok {
                "Executable present; enforces (deny default), path allow/deny, and (deny network*)"
                    .into()
            } else {
                "/usr/bin/sandbox-exec not found or not executable".into()
            },
        },
        ProbeCheck {
            name: "Environment scrubbing".into(),
            status: ProbeStatus::Available,
            detail: "Active across all spawned children".into(),
        },
    ];

    DoctorReport {
        os_label: format!("macOS {macos_ver} ({})", std::env::consts::ARCH),
        backend: "macos-seatbelt",
        checks,
        ready: sb_ok,
    }
}

#[cfg(target_os = "windows")]
fn probe_windows() -> DoctorReport {
    let win_checks = crate::sandbox::windows::probe_capabilities();
    let job_ok = win_checks.job_objects.is_ok();
    let token_ok = win_checks.restricted_token.is_ok();
    let low_il_ok = win_checks.low_integrity.is_ok();
    let appcontainer_ok = win_checks.appcontainer_api;

    let checks = vec![
        ProbeCheck {
            name: "Win32 Job Objects".into(),
            status: if job_ok {
                ProbeStatus::Available
            } else {
                ProbeStatus::Unavailable
            },
            detail: match &win_checks.job_objects {
                Ok(msg) => msg.clone(),
                Err(err) => format!("Unavailable: {err}"),
            },
        },
        ProbeCheck {
            name: "Restricted Token (DISABLE_MAX_PRIVILEGE)".into(),
            status: if token_ok {
                ProbeStatus::Available
            } else {
                ProbeStatus::Unavailable
            },
            detail: match &win_checks.restricted_token {
                Ok(msg) => msg.clone(),
                Err(err) => format!("Unavailable: {err}"),
            },
        },
        ProbeCheck {
            name: "Low Mandatory Integrity Level (S-1-16-4096)".into(),
            status: if low_il_ok {
                ProbeStatus::Available
            } else {
                ProbeStatus::Partial
            },
            detail: match &win_checks.low_integrity {
                Ok(msg) => msg.clone(),
                Err(err) => format!("Unavailable: {err}"),
            },
        },
        ProbeCheck {
            name: "AppContainer API (userenv.dll)".into(),
            status: if appcontainer_ok {
                ProbeStatus::Available
            } else {
                ProbeStatus::Unavailable
            },
            detail: if appcontainer_ok {
                "DeriveAppContainerSidFromAppContainerName detected (host supports AppContainer)"
                    .into()
            } else {
                "AppContainer API not detected in userenv.dll".into()
            },
        },
        ProbeCheck {
            name: "Environment scrubbing".into(),
            status: ProbeStatus::Available,
            detail: "Strips AWS_*, *_TOKEN, *_SECRET, *_API_KEY by default".into(),
        },
    ];

    DoctorReport {
        os_label: format!("Windows ({})", std::env::consts::ARCH),
        backend: "windows-job-token",
        checks,
        ready: job_ok && token_ok,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_probe_executes_and_renders() {
        let report = run_doctor();
        assert!(!report.checks.is_empty());
        let rendered = render_doctor_report(&report, &Theme::plain());
        assert!(rendered.contains("[cage doctor]"));
        assert!(rendered.contains("backend:"));
    }
}
