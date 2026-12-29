use std::io::{self, IsTerminal, Write};

use crate::env_scrub::ScrubResult;
use crate::policy::Policy;

/// High-contrast monochrome + subtle blue/gold ANSI palette, respecting `NO_COLOR`.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    color: bool,
}

impl Theme {
    pub fn for_stderr() -> Self {
        Self {
            color: colors_enabled(io::stderr().is_terminal()),
        }
    }

    pub fn for_stdout() -> Self {
        Self {
            color: colors_enabled(io::stdout().is_terminal()),
        }
    }

    #[cfg(test)]
    pub fn plain() -> Self {
        Self { color: false }
    }

    pub fn bold(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[1m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn dim(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[2m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    /// Subtle steel/sky blue for policy, status, and structural chrome.
    pub fn blue(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[38;5;75m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    /// Subtle warm gold for warnings, blocked actions, and denied entries.
    pub fn gold(&self, s: &str) -> String {
        if self.color {
            format!("\x1b[38;5;179m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn badge_blocked(&self) -> String {
        if self.color {
            "\x1b[1;38;5;179m[cage: BLOCKED]\x1b[0m".to_string()
        } else {
            "[cage: BLOCKED]".to_string()
        }
    }

    pub fn badge_warn(&self) -> String {
        if self.color {
            "\x1b[38;5;179m[cage: WARN]\x1b[0m".to_string()
        } else {
            "[cage: WARN]".to_string()
        }
    }

    pub fn badge_policy(&self) -> String {
        if self.color {
            "\x1b[38;5;75m[cage: POLICY]\x1b[0m".to_string()
        } else {
            "[cage: POLICY]".to_string()
        }
    }

    pub fn badge_audit(&self) -> String {
        if self.color {
            "\x1b[38;5;75m[cage: AUDIT]\x1b[0m".to_string()
        } else {
            "[cage: AUDIT]".to_string()
        }
    }
}

fn colors_enabled(is_tty: bool) -> bool {
    if !is_tty {
        return false;
    }
    !matches!(std::env::var_os("NO_COLOR"), Some(v) if !v.is_empty())
}

pub fn emit_blocked(message: &str) {
    let theme = Theme::for_stderr();
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "{} {}", theme.badge_blocked(), theme.bold(message));
}

pub fn emit_warn(message: &str) {
    let theme = Theme::for_stderr();
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "{} {}", theme.badge_warn(), message);
}

pub fn emit_audit(message: &str) {
    let theme = Theme::for_stderr();
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "{} {}", theme.badge_audit(), message);
}

/// Format a crisp, deterministic `--dry-run` report for `stderr`.
pub fn format_dry_run(
    theme: &Theme,
    backend_name: &str,
    policy: &Policy,
    scrub: &ScrubResult,
    enforcement_lines: &[String],
    command: &[String],
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} dry-run (command not executed)\n",
        theme.badge_policy()
    ));
    out.push_str(&format!(
        "  {} {}\n",
        theme.dim("backend:"),
        theme.bold(backend_name)
    ));
    if let Some(preset) = &policy.preset_name {
        if let Some(desc) = &policy.preset_description {
            out.push_str(&format!(
                "  {} {} {}\n",
                theme.dim("preset: "),
                preset,
                theme.dim(&format!("({desc})"))
            ));
        } else {
            out.push_str(&format!("  {} {}\n", theme.dim("preset: "), preset));
        }
    }
    if let Some(cfg) = &policy.config_source {
        out.push_str(&format!("  {} {}\n", theme.dim("config: "), cfg.display()));
    }
    if let Some(log) = &policy.audit_log {
        out.push_str(&format!(
            "  {} {} {}\n",
            theme.dim("audit:  "),
            log.display(),
            theme.dim("(tamper-protected)")
        ));
    }
    out.push_str(&format!(
        "  {} {}\n",
        theme.dim("cwd:    "),
        policy.cwd.display()
    ));
    out.push_str(&format!(
        "  {} {}\n",
        theme.dim("command:"),
        theme.bold(&command.join(" "))
    ));

    out.push_str(&format!("\n{}\n", theme.blue("Filesystem")));
    if policy.write_paths.is_empty() {
        out.push_str(&format!("  {} (none — read-only)\n", theme.dim("write:")));
    } else {
        for p in &policy.write_paths {
            out.push_str(&format!("  {} {}\n", theme.blue("RW"), p.display()));
        }
    }
    if policy.read_paths.is_empty() {
        out.push_str(&format!("  {} (none)\n", theme.dim("read: ")));
    } else {
        for p in &policy.read_paths {
            out.push_str(&format!("  {} {}\n", theme.dim("RO"), p.display()));
        }
    }
    for p in &policy.deny_paths {
        out.push_str(&format!("  {} {}\n", theme.gold("DENY"), p.display()));
    }
    out.push_str(&format!(
        "  {} {}\n",
        theme.dim(".env*:"),
        if policy.allow_env {
            theme.gold("allowed (--allow-env)")
        } else if policy.discovered_env_files.is_empty() {
            "denied (default)".to_string()
        } else {
            format!(
                "denied (default; {} matched in workspace)",
                policy.discovered_env_files.len()
            )
        }
    ));

    out.push_str(&format!("\n{}\n", theme.blue("Network & Limits")));
    out.push_str(&format!("  {} {}\n", theme.dim("policy:"), policy.net));
    out.push_str(&format!(
        "  {} {}\n",
        theme.dim("procs: "),
        policy.max_processes
    ));

    out.push_str(&format!("\n{}\n", theme.blue("Environment Scrubbing")));
    out.push_str(&format!(
        "  {} {} kept, {} stripped",
        theme.dim("vars:  "),
        scrub.kept.len(),
        scrub.stripped.len()
    ));
    if !scrub.passed_through.is_empty() {
        out.push_str(&format!(
            ", {} passed via --pass-env ({})",
            scrub.passed_through.len(),
            scrub.passed_through.join(", ")
        ));
    }
    out.push('\n');
    if !scrub.stripped.is_empty() {
        let preview: Vec<&str> = scrub.stripped.iter().map(String::as_str).take(12).collect();
        let suffix = if scrub.stripped.len() > 12 {
            format!(" (+{} more)", scrub.stripped.len() - 12)
        } else {
            String::new()
        };
        out.push_str(&format!(
            "  {} {}{}\n",
            theme.gold("scrub:"),
            preview.join(", "),
            suffix
        ));
    }

    out.push_str(&format!("\n{}\n", theme.blue("Native OS Enforcement")));
    for line in enforcement_lines {
        out.push_str(&format!("  - {line}\n"));
    }

    out
}

pub fn print_dry_run(
    backend_name: &str,
    policy: &Policy,
    scrub: &ScrubResult,
    enforcement_lines: &[String],
    command: &[String],
) {
    let theme = Theme::for_stderr();
    let rendered = format_dry_run(
        &theme,
        backend_name,
        policy,
        scrub,
        enforcement_lines,
        command,
    );
    let mut err = io::stderr().lock();
    let _ = write!(err, "{rendered}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_theme_emits_no_ansi_escapes() {
        let theme = Theme::plain();
        assert_eq!(theme.badge_blocked(), "[cage: BLOCKED]");
        assert_eq!(theme.badge_policy(), "[cage: POLICY]");
        assert_eq!(theme.badge_audit(), "[cage: AUDIT]");
        assert_eq!(theme.badge_warn(), "[cage: WARN]");
        assert!(!theme.blue("test").contains('\x1b'));
        assert!(!theme.gold("test").contains('\x1b'));
    }

    #[test]
    fn non_tty_disables_color() {
        assert!(!colors_enabled(false));
    }
}
