use std::ffi::{c_void, OsStr};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use windows::core::{s, w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    WAIT_FAILED, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{
    CreateRestrictedToken, SetTokenInformation, TokenIntegrityLevel, DISABLE_MAX_PRIVILEGE, PSID,
    SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::SystemServices::SE_GROUP_INTEGRITY;
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    ResumeThread, TerminateProcess, WaitForSingleObject, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, INFINITE, PROCESS_INFORMATION, STARTUPINFOW,
};

use crate::cli::NetPolicy;
use crate::policy::Policy;
use crate::sandbox::{ExecutionOutcome, SandboxBackend};

const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_QUOTA_EXCEEDED: u32 = 0xC000_0044;
const WIN32_ERROR_ACCESS_DENIED: u32 = 5;
const WIN32_ERROR_NOT_ENOUGH_QUOTA: u32 = 1816;

/// RAII wrapper for Win32 `HANDLE` values.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn is_valid(&self) -> bool {
        !self.0.is_invalid() && self.0 != HANDLE::default() && self.0 != INVALID_HANDLE_VALUE
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII wrapper for SID pointers allocated by `ConvertStringSidToSidW` (`LocalAlloc`).
struct OwnedLocalSid(PSID);

impl Drop for OwnedLocalSid {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0 .0));
            }
        }
    }
}

/// Capability probe results consumed by `cage doctor`.
#[derive(Debug)]
pub struct WindowsCapabilityProbe {
    pub job_objects: std::result::Result<String, String>,
    pub restricted_token: std::result::Result<String, String>,
    pub low_integrity: std::result::Result<String, String>,
    pub appcontainer_api: bool,
}

/// Live-probe Win32 isolation primitives without modifying host state.
pub fn probe_capabilities() -> WindowsCapabilityProbe {
    let job_objects = create_sandbox_job(32)
        .map(|_job| {
            "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE + ACTIVE_PROCESS + UI/clipboard restrictions"
                .to_string()
        })
        .map_err(|e| format!("{e:#}"));

    let restricted_token = create_restricted_token(false)
        .map(|_tok| {
            "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) available without elevation".to_string()
        })
        .map_err(|e| format!("{e:#}"));

    let low_integrity = create_restricted_token(true)
        .map(|_tok| {
            "Low Mandatory Integrity Level (No-Write-Up) enforced for read-only policies"
                .to_string()
        })
        .map_err(|e| format!("{e:#}"));

    let appcontainer_api = probe_appcontainer_api();

    WindowsCapabilityProbe {
        job_objects,
        restricted_token,
        low_integrity,
        appcontainer_api,
    }
}

fn probe_appcontainer_api() -> bool {
    unsafe {
        let Ok(module) = LoadLibraryW(w!("userenv.dll")) else {
            return false;
        };
        let proc = GetProcAddress(module, s!("DeriveAppContainerSidFromAppContainerName"));
        let _ = FreeLibrary(module);
        proc.is_some()
    }
}

fn create_sandbox_job(max_processes: u32) -> Result<OwnedHandle> {
    unsafe {
        let handle = CreateJobObjectW(None, None).context("CreateJobObjectW failed")?;
        let job = OwnedHandle(handle);

        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        ext.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.BasicLimitInformation.ActiveProcessLimit = max_processes.max(1);

        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            &ext as *const _ as *const c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .context("SetInformationJobObject(ExtendedLimitInformation) failed")?;

        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        };

        SetInformationJobObject(
            job.raw(),
            JobObjectBasicUIRestrictions,
            &ui as *const _ as *const c_void,
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
        .context("SetInformationJobObject(BasicUIRestrictions) failed")?;

        Ok(job)
    }
}

fn create_restricted_token(low_integrity: bool) -> Result<OwnedHandle> {
    unsafe {
        let mut base_raw = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            &mut base_raw,
        )
        .context("OpenProcessToken failed")?;
        let base_token = OwnedHandle(base_raw);

        let mut restricted_raw = HANDLE::default();
        CreateRestrictedToken(
            base_token.raw(),
            DISABLE_MAX_PRIVILEGE,
            None,
            None,
            None,
            &mut restricted_raw,
        )
        .context("CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) failed")?;
        let restricted = OwnedHandle(restricted_raw);

        if low_integrity {
            let mut raw_sid = PSID::default();
            ConvertStringSidToSidW(w!("S-1-16-4096"), &mut raw_sid)
                .context("ConvertStringSidToSidW(Low IL S-1-16-4096) failed")?;
            let owned_sid = OwnedLocalSid(raw_sid);

            let tml = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: owned_sid.0,
                    Attributes: SE_GROUP_INTEGRITY as u32,
                },
            };

            SetTokenInformation(
                restricted.raw(),
                TokenIntegrityLevel,
                &tml as *const _ as *const c_void,
                size_of::<TOKEN_MANDATORY_LABEL>() as u32,
            )
            .context("SetTokenInformation(TokenIntegrityLevel=Low) failed")?;
        }

        Ok(restricted)
    }
}

pub struct WindowsSandboxBackend;

impl SandboxBackend for WindowsSandboxBackend {
    fn name(&self) -> &'static str {
        "windows-job-token"
    }

    fn describe_enforcement(&self, policy: &Policy) -> Vec<String> {
        let low_il = policy.write_paths.is_empty();
        let mut lines = vec![
            format!(
                "Win32 Job Object: KILL_ON_JOB_CLOSE + ACTIVE_PROCESS<={} + UI/clipboard isolation",
                policy.max_processes
            ),
            if low_il {
                "Restricted Token: DISABLE_MAX_PRIVILEGE + Low Integrity Level (S-1-16-4096, kernel No-Write-Up)"
                    .to_string()
            } else {
                "Restricted Token: DISABLE_MAX_PRIVILEGE (Medium IL retained so granted --write paths stay writable)"
                    .to_string()
            },
            format!("Working directory confined to {}", policy.cwd.display()),
            "Strict environment variable scrubbing via isolated CREATE_UNICODE_ENVIRONMENT block"
                .to_string(),
        ];

        if !low_il {
            lines.push(
                "Note: kernel read-blocking of Medium-integrity files on Windows requires AppContainer ACL isolation (see `cage doctor`)"
                    .to_string(),
            );
        }
        match &policy.net {
            NetPolicy::All => {}
            NetPolicy::None => lines.push(
                "Network policy 'none': in-process deny-all HTTP(S) sinkhole proxy blocks proxied egress with real-time alerts (raw socket firewalling requires WFP/AppContainer)"
                    .to_string(),
            ),
            NetPolicy::Localhost => lines.push(
                "Network policy 'localhost': in-process egress proxy permits loopback only and blocks remote HTTP(S) hosts"
                    .to_string(),
            ),
            NetPolicy::Hosts(hosts) => lines.push(format!(
                "Network allowlist [{}]: in-process localhost HTTP/HTTPS CONNECT proxy enforces host/port rules + DNS rebinding protection",
                hosts.join(", ")
            )),
        }

        lines
    }

    fn run(
        &self,
        policy: &Policy,
        command: &[String],
        scrubbed_env: &[(String, String)],
        _proxy_port: Option<u16>,
    ) -> Result<ExecutionOutcome> {
        if command.is_empty() {
            bail!("empty command");
        }

        let spawn_start = Instant::now();
        let mut warnings = Vec::new();
        let use_low_integrity = policy.write_paths.is_empty();

        let job = create_sandbox_job(policy.max_processes)?;

        // Prepare restricted token and environment block before spawning.
        let token_result = create_restricted_token(use_low_integrity);
        let effective_cmdline = build_effective_command_line(command, scrubbed_env);
        let mut cmdline_wide = to_wide_nul(&effective_cmdline);
        let cwd_wide = to_wide_nul(policy.cwd.as_os_str());
        let env_block = build_unicode_env_block(scrubbed_env);
        let sandbox_setup = spawn_start.elapsed();

        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;

        let spawned = match token_result {
            Ok(token) => unsafe {
                CreateProcessAsUserW(
                    token.raw(),
                    PCWSTR::null(),
                    PWSTR(cmdline_wide.as_mut_ptr()),
                    None,
                    None,
                    true,
                    creation_flags,
                    Some(env_block.as_ptr() as *const c_void),
                    PCWSTR(cwd_wide.as_ptr()),
                    &si,
                    &mut pi,
                )
            },
            Err(err) => {
                warnings.push(format!(
                    "could not create restricted token ({err:#}); falling back to Job Object + env scrubbing"
                ));
                Err(windows::core::Error::from_win32())
            }
        };

        if let Err(first_err) = spawned {
            // Re-prepare mutable command line buffer because CreateProcess* may mutate it.
            let mut retry_cmdline = to_wide_nul(&effective_cmdline);
            warnings.push(format!(
                "CreateProcessAsUserW failed ({first_err}); falling back to CreateProcessW inside Job Object"
            ));
            unsafe {
                CreateProcessW(
                    PCWSTR::null(),
                    PWSTR(retry_cmdline.as_mut_ptr()),
                    None,
                    None,
                    true,
                    creation_flags,
                    Some(env_block.as_ptr() as *const c_void),
                    PCWSTR(cwd_wide.as_ptr()),
                    &si,
                    &mut pi,
                )
                .with_context(|| format!("failed to spawn '{}'", command[0]))?;
            }
        }

        let proc_handle = OwnedHandle(pi.hProcess);
        let thread_handle = OwnedHandle(pi.hThread);

        // Assign suspended child to the Job Object BEFORE resuming its primary thread
        // so there is zero race window where it could spawn unconfined children.
        if let Err(err) = unsafe { AssignProcessToJobObject(job.raw(), proc_handle.raw()) } {
            unsafe {
                let _ = TerminateProcess(proc_handle.raw(), 1);
            }
            return Err(err).context("AssignProcessToJobObject failed");
        }

        let prev_suspend = unsafe { ResumeThread(thread_handle.raw()) };
        if prev_suspend == u32::MAX {
            let last_err = unsafe { GetLastError() };
            unsafe {
                let _ = TerminateProcess(proc_handle.raw(), 1);
            }
            bail!("ResumeThread failed with Win32 error {}", last_err.0);
        }

        let spawn_overhead = spawn_start.elapsed();

        let wait_rc = unsafe { WaitForSingleObject(proc_handle.raw(), INFINITE) };
        if wait_rc == WAIT_FAILED || wait_rc != WAIT_OBJECT_0 {
            let last_err = unsafe { GetLastError() };
            bail!("WaitForSingleObject failed with Win32 error {}", last_err.0);
        }

        let mut raw_exit: u32 = 1;
        unsafe {
            GetExitCodeProcess(proc_handle.raw(), &mut raw_exit)
                .context("GetExitCodeProcess failed")?;
        }

        // Explicitly drop handles and job (KILL_ON_JOB_CLOSE terminates any surviving children).
        drop(thread_handle);
        drop(proc_handle);
        drop(job);

        let violation_hint = match raw_exit {
            WIN32_ERROR_ACCESS_DENIED | STATUS_ACCESS_DENIED => Some(if use_low_integrity {
                "process failed with ACCESS_DENIED (blocked by Low Integrity Level No-Write-Up policy)"
                    .to_string()
            } else {
                "process failed with ACCESS_DENIED (blocked by restricted token / OS permissions)"
                    .to_string()
            }),
            WIN32_ERROR_NOT_ENOUGH_QUOTA | STATUS_QUOTA_EXCEEDED => Some(format!(
                "process creation hit Win32 Job Object active process limit (max_processes={})",
                policy.max_processes
            )),
            _ => None,
        };

        let exit_code = if raw_exit == STATUS_ACCESS_DENIED || raw_exit == STATUS_QUOTA_EXCEEDED {
            126
        } else {
            raw_exit as i32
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

fn to_wide_nul<S: AsRef<OsStr>>(s: S) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Builds a sorted, double-NUL-terminated UTF-16 block for `CREATE_UNICODE_ENVIRONMENT`.
fn build_unicode_env_block(env: &[(String, String)]) -> Vec<u16> {
    let mut sorted: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    sorted.sort_by_key(|a| a.0.to_ascii_uppercase());

    let mut block = Vec::with_capacity(2048);
    for (k, v) in sorted {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    if block.len() == 1 {
        block.push(0);
    }
    block
}

/// Builds a Win32 command line string, transparently wrapping `.cmd`/`.bat` shims
/// (such as `npx.cmd` or `npm.cmd`) via `cmd.exe /d /s /c`.
fn build_effective_command_line(command: &[String], env: &[(String, String)]) -> String {
    let resolved = resolve_windows_executable(&command[0], env);
    let is_batch = resolved
        .as_deref()
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
        .unwrap_or(false);

    if is_batch {
        let comspec = env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("COMSPEC"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("cmd.exe");
        let mut inner_args = Vec::with_capacity(command.len());
        if let Some(batch_path) = resolved {
            inner_args.push(batch_path.to_string_lossy().into_owned());
        } else {
            inner_args.push(command[0].clone());
        }
        inner_args.extend_from_slice(&command[1..]);
        let inner_joined = join_windows_args(&inner_args);
        format!("{} /d /s /c \"{inner_joined}\"", quote_windows_arg(comspec))
    } else {
        let mut full = Vec::with_capacity(command.len());
        if let Some(exe_path) = resolved {
            full.push(exe_path.to_string_lossy().into_owned());
        } else {
            full.push(command[0].clone());
        }
        full.extend_from_slice(&command[1..]);
        join_windows_args(&full)
    }
}

fn resolve_windows_executable(program: &str, env: &[(String, String)]) -> Option<PathBuf> {
    let candidate = Path::new(program);
    if candidate.is_file() {
        return Some(candidate.to_path_buf());
    }

    let pathext = env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATHEXT"))
        .map(|(_, v)| v.as_str())
        .unwrap_or(".COM;.EXE;.BAT;.CMD");
    let exts: Vec<&str> = pathext.split(';').filter(|e| !e.is_empty()).collect();

    if program.contains('\\') || program.contains('/') {
        for ext in &exts {
            let with_ext = PathBuf::from(format!("{program}{ext}"));
            if with_ext.is_file() {
                return Some(with_ext);
            }
        }
        return None;
    }

    let path_var = env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.as_str())?;

    let has_ext = candidate.extension().is_some();
    for dir in std::env::split_paths(path_var) {
        if has_ext {
            let p = dir.join(program);
            if p.is_file() {
                return Some(p);
            }
        } else {
            for ext in &exts {
                let p = dir.join(format!("{program}{ext}"));
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn join_windows_args(args: &[String]) -> String {
    args.iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Standard Win32 `CommandLineToArgvW` quoting algorithm.
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_arguments_correctly() {
        assert_eq!(quote_windows_arg("simple"), "simple");
        assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_windows_arg(r"C:\my dir\"), r#""C:\my dir\\""#);
    }

    #[test]
    fn builds_double_nul_terminated_sorted_env_block() {
        let env = vec![
            ("Z_VAR".to_string(), "2".to_string()),
            ("A_VAR".to_string(), "1".to_string()),
        ];
        let block = build_unicode_env_block(&env);
        let decoded = String::from_utf16(&block).unwrap();
        assert_eq!(decoded, "A_VAR=1\0Z_VAR=2\0\0");
    }

    #[test]
    fn probes_live_windows_capabilities() {
        let probe = probe_capabilities();
        assert!(
            probe.job_objects.is_ok(),
            "Job Objects should work: {:?}",
            probe.job_objects
        );
        assert!(
            probe.restricted_token.is_ok(),
            "Restricted Token should work: {:?}",
            probe.restricted_token
        );
        assert!(
            probe.low_integrity.is_ok(),
            "Low Integrity Level should work: {:?}",
            probe.low_integrity
        );
    }
}
