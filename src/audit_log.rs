use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

/// Thread-safe, append-only RFC 8259 JSONL audit trail written exclusively by the
/// unsandboxed `cage` supervisor process.
pub struct AuditLogger {
    file: Mutex<File>,
}

impl AuditLogger {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "failed to create parent directory for audit log '{}'",
                        path.display()
                    )
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("failed to open audit log '{}'", path.display()))?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    fn write_line(&self, line: &str) {
        if let Ok(mut guard) = self.file.lock() {
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_run_start(
        &self,
        backend: &str,
        preset: Option<&str>,
        net: &str,
        rw_paths: usize,
        ro_paths: usize,
        deny_paths: usize,
        env_stripped: &[String],
        command: &[String],
    ) {
        let preset_json = match preset {
            Some(p) => json_str(p),
            None => "null".to_string(),
        };
        let line = format!(
            "{{\"ts_unix_ms\":{},\"pid\":{},\"event\":\"run_start\",\"backend\":{},\"preset\":{},\"net\":{},\"rw_paths\":{},\"ro_paths\":{},\"deny_paths\":{},\"env_stripped\":{},\"command\":{}}}",
            now_unix_ms(),
            std::process::id(),
            json_str(backend),
            preset_json,
            json_str(net),
            rw_paths,
            ro_paths,
            deny_paths,
            json_str_array(env_stripped),
            json_str_array(command),
        );
        self.write_line(&line);
    }

    pub fn log_grant_blocked(&self, path: &Path) {
        let line = format!(
            "{{\"ts_unix_ms\":{},\"pid\":{},\"event\":\"grant_blocked\",\"path\":{}}}",
            now_unix_ms(),
            std::process::id(),
            json_str(&path.to_string_lossy()),
        );
        self.write_line(&line);
    }

    pub fn log_egress_allowed(&self, host: &str, port: u16, method: &str) {
        let line = format!(
            "{{\"ts_unix_ms\":{},\"pid\":{},\"event\":\"egress_allowed\",\"host\":{},\"port\":{},\"method\":{}}}",
            now_unix_ms(),
            std::process::id(),
            json_str(host),
            port,
            json_str(method),
        );
        self.write_line(&line);
    }

    pub fn log_egress_blocked(&self, host: &str, port: u16, reason: &str, policy: &str) {
        let line = format!(
            "{{\"ts_unix_ms\":{},\"pid\":{},\"event\":\"egress_blocked\",\"host\":{},\"port\":{},\"reason\":{},\"policy\":{}}}",
            now_unix_ms(),
            std::process::id(),
            json_str(host),
            port,
            json_str(reason),
            json_str(policy),
        );
        self.write_line(&line);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_run_end(
        &self,
        exit_code: i32,
        sandbox_setup_ms: f64,
        spawn_ms: f64,
        total_ms: f64,
        egress_allowed: u64,
        egress_blocked: u64,
        violation: Option<&str>,
    ) {
        let violation_json = match violation {
            Some(v) => json_str(v),
            None => "null".to_string(),
        };
        let line = format!(
            "{{\"ts_unix_ms\":{},\"pid\":{},\"event\":\"run_end\",\"exit_code\":{},\"sandbox_setup_ms\":{:.2},\"spawn_ms\":{:.2},\"total_ms\":{:.2},\"egress_allowed\":{},\"egress_blocked\":{},\"violation\":{}}}",
            now_unix_ms(),
            std::process::id(),
            exit_code,
            sandbox_setup_ms,
            spawn_ms,
            total_ms,
            egress_allowed,
            egress_blocked,
            violation_json,
        );
        self.write_line(&line);
    }
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn json_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_str(item));
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn escapes_rfc8259_json_strings_accurately() {
        assert_eq!(json_str("hello"), "\"hello\"");
        assert_eq!(
            json_str("C:\\Users\\a\"b\n\t"),
            "\"C:\\\\Users\\\\a\\\"b\\n\\t\""
        );
        assert_eq!(json_str("\x01"), "\"\\u0001\"");
    }

    #[test]
    fn appends_structured_jsonl_records() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("logs").join("audit.jsonl");
        let logger = AuditLogger::open(&log_path).unwrap();

        logger.log_run_start(
            "windows-job-token",
            Some("claude"),
            "allowlist(api.anthropic.com)",
            1,
            0,
            6,
            &["AWS_SECRET_ACCESS_KEY".to_string()],
            &["claude".to_string()],
        );
        logger.log_egress_blocked(
            "evil.example.com",
            443,
            "egress_denied",
            "allowlist(api.anthropic.com)",
        );
        logger.log_run_end(0, 1.25, 12.5, 25.0, 0, 1, None);

        let content = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("\"event\":\"run_start\""));
        assert!(lines[0].contains("\"AWS_SECRET_ACCESS_KEY\""));
        assert!(lines[1].contains("\"event\":\"egress_blocked\""));
        assert!(lines[1].contains("\"host\":\"evil.example.com\""));
        assert!(lines[2].contains("\"event\":\"run_end\""));
        assert!(lines[2].contains("\"egress_blocked\":1"));
    }
}
