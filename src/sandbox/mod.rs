use std::time::Duration;

use anyhow::Result;

use crate::policy::Policy;

#[cfg(any(target_os = "linux", test))]
pub mod linux;
#[cfg(any(target_os = "macos", test))]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

/// Result returned by a native OS sandbox backend after child completion.
#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub exit_code: i32,
    pub sandbox_setup: Duration,
    pub spawn_overhead: Duration,
    pub warnings: Vec<String>,
    pub violation_hint: Option<String>,
}

/// Cross-platform contract implemented by every native OS sandbox backend.
pub trait SandboxBackend {
    /// Human-readable backend identifier (e.g. `linux-landlock`, `macos-seatbelt`, `windows-job-token`).
    fn name(&self) -> &'static str;

    /// Describe the concrete OS-level controls that will be applied for `policy` (used by `--dry-run`).
    fn describe_enforcement(&self, policy: &Policy) -> Vec<String>;

    /// Spawn `command` inside the native OS sandbox with `scrubbed_env` and wait for exit.
    /// When `proxy_port` is `Some(port)`, Linux (Landlock v4+) and macOS (Seatbelt) pin
    /// outbound network traffic strictly to `127.0.0.1:<port>`.
    fn run(
        &self,
        policy: &Policy,
        command: &[String],
        scrubbed_env: &[(String, String)],
        proxy_port: Option<u16>,
    ) -> Result<ExecutionOutcome>;
}

/// Returns the native sandbox backend compiled for the current target OS.
pub fn native_backend() -> Box<dyn SandboxBackend> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxLandlockBackend)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacosSeatbeltBackend)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsSandboxBackend)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Box::new(UnsupportedBackend)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
struct UnsupportedBackend;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl SandboxBackend for UnsupportedBackend {
    fn name(&self) -> &'static str {
        "unsupported"
    }

    fn describe_enforcement(&self, _policy: &Policy) -> Vec<String> {
        vec!["No native sandbox backend implemented for this operating system.".to_string()]
    }

    fn run(
        &self,
        _policy: &Policy,
        _command: &[String],
        _scrubbed_env: &[(String, String)],
        _proxy_port: Option<u16>,
    ) -> Result<ExecutionOutcome> {
        anyhow::bail!(
            "unsupported operating system '{}': cage requires Linux, macOS, or Windows",
            std::env::consts::OS
        )
    }
}
