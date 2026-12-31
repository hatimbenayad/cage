mod audit_log;
mod cli;
mod doctor;
mod env_scrub;
mod policy;
mod presets;
mod proxy;
mod sandbox;
mod ui;
mod wrap_mcp;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use clap::{CommandFactory, Parser};

use crate::cli::{CageCommand, Cli};
use crate::policy::{write_init_config, Policy};
use crate::sandbox::native_backend;

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.subcommand {
        Some(CageCommand::Init { force }) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(err) => {
                    ui::emit_blocked(&format!("failed to determine current directory: {err}"));
                    return ExitCode::from(1);
                }
            };
            match write_init_config(&cwd, force) {
                Ok(path) => {
                    let theme = ui::Theme::for_stdout();
                    println!("{} wrote {}", theme.blue("[cage init]"), path.display());
                    println!(
                        "Run with: {}",
                        theme.bold("cage --config ./cage.toml -- <command>")
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    ui::emit_blocked(&format!("{err}"));
                    ExitCode::from(1)
                }
            }
        }
        Some(CageCommand::Doctor) => {
            let report = doctor::run_doctor();
            doctor::print_doctor_report(&report);
            if report.ready {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Some(CageCommand::WrapMcp {
            config,
            preset,
            net,
            allow_env,
            write,
            unwrap,
            cage_bin,
        }) => {
            let opts = wrap_mcp::WrapMcpOptions {
                config_path: config.clone(),
                preset,
                net,
                allow_env,
                write,
                unwrap,
                cage_bin,
            };
            match wrap_mcp::run_wrap_mcp(&opts) {
                Ok(summary) => {
                    let theme = ui::Theme::for_stderr();
                    let mode = if write { "updated" } else { "dry-run preview" };
                    if unwrap {
                        eprintln!(
                            "{} {} {} (unwrapped={}, untouched={}, non-stdio={})",
                            theme.blue("[cage wrap-mcp]"),
                            mode,
                            config.display(),
                            summary.unwrapped.len(),
                            summary.skipped_already.len(),
                            summary.skipped_non_stdio.len(),
                        );
                    } else {
                        eprintln!(
                            "{} {} {} (wrapped={}, already-wrapped={}, non-stdio={})",
                            theme.blue("[cage wrap-mcp]"),
                            mode,
                            config.display(),
                            summary.wrapped.len(),
                            summary.skipped_already.len(),
                            summary.skipped_non_stdio.len(),
                        );
                    }
                    if !write {
                        print!("{}", summary.rendered_json);
                        eprintln!(
                            "{} pass `--write` to update '{}' in place",
                            theme.blue("[cage wrap-mcp]"),
                            config.display()
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    ui::emit_blocked(&format!("{err:#}"));
                    ExitCode::from(1)
                }
            }
        }
        None => run_sandboxed(cli.run),
    }
}

fn run_sandboxed(args: cli::RunArgs) -> ExitCode {
    if args.command.is_empty() {
        let mut cmd = Cli::command();
        let _ = cmd.print_help();
        eprintln!("\n");
        ui::emit_blocked("missing command — pass the target binary after `--`, e.g. `cage --write ./src -- claude`");
        return ExitCode::from(2);
    }

    let start = Instant::now();

    let policy = match Policy::from_args(&args) {
        Ok(p) => p,
        Err(err) => {
            ui::emit_blocked(&format!("invalid policy: {err:#}"));
            return ExitCode::from(2);
        }
    };

    if policy.is_path_denied(&policy.cwd) {
        ui::emit_blocked(&format!(
            "refusing to launch inside sensitive denied directory '{}'",
            policy.cwd.display()
        ));
        return ExitCode::from(126);
    }

    let audit_logger = match &policy.audit_log {
        Some(path) if !args.dry_run => match audit_log::AuditLogger::open(path) {
            Ok(logger) => Some(Arc::new(logger)),
            Err(err) => {
                ui::emit_blocked(&format!("failed to open audit log: {err:#}"));
                return ExitCode::from(1);
            }
        },
        _ => None,
    };

    for rejected in &policy.blocked_grants {
        ui::emit_blocked(&format!(
            "refused filesystem grant to sensitive/denied path '{}'",
            rejected.display()
        ));
        if let Some(log) = &audit_logger {
            log.log_grant_blocked(rejected);
        }
    }

    let scrub = env_scrub::scrub_current_env(&policy.pass_env);
    let backend = native_backend();

    if args.dry_run {
        let enforcement = backend.describe_enforcement(&policy);
        ui::print_dry_run(backend.name(), &policy, &scrub, &enforcement, &args.command);
        return ExitCode::SUCCESS;
    }

    if let Some(log) = &audit_logger {
        log.log_run_start(
            backend.name(),
            policy.preset_name.as_deref(),
            &policy.net.to_string(),
            policy.write_paths.len(),
            policy.read_paths.len(),
            policy.deny_paths.len(),
            &scrub.stripped,
            &args.command,
        );
    }

    let mut child_env = scrub.kept.clone();
    let mut egress_proxy = match proxy::EgressProxy::start_if_needed(&policy, audit_logger.clone())
    {
        Ok(p) => p,
        Err(err) => {
            ui::emit_blocked(&format!("failed to start egress allowlist proxy: {err:#}"));
            return ExitCode::from(126);
        }
    };
    let proxy_port = egress_proxy.as_ref().map(|p| {
        p.inject_env(&mut child_env);
        p.port()
    });

    if policy.audit {
        let proxy_note = match proxy_port {
            Some(port) => format!(" proxy=127.0.0.1:{port}"),
            None => String::new(),
        };
        ui::emit_audit(&format!(
            "backend={} net={}{} rw={} ro={} deny={} env_stripped={} cmd={}",
            backend.name(),
            policy.net,
            proxy_note,
            policy.write_paths.len(),
            policy.read_paths.len(),
            policy.deny_paths.len(),
            scrub.stripped.len(),
            args.command.join(" "),
        ));
    }

    match backend.run(&policy, &args.command, &child_env, proxy_port) {
        Ok(outcome) => {
            let proxy_stats = egress_proxy.as_mut().map(|p| {
                p.shutdown();
                p.stats()
            });

            for warning in &outcome.warnings {
                ui::emit_warn(warning);
            }
            if let Some(violation) = &outcome.violation_hint {
                ui::emit_blocked(violation);
            }
            let total_ms = start.elapsed().as_secs_f64() * 1000.0;
            let setup_ms = outcome.sandbox_setup.as_secs_f64() * 1000.0;
            let spawn_ms = outcome.spawn_overhead.as_secs_f64() * 1000.0;
            let (egress_allowed, egress_blocked) = proxy_stats
                .map(|st| (st.allowed, st.blocked))
                .unwrap_or((0, 0));

            if let Some(log) = &audit_logger {
                log.log_run_end(
                    outcome.exit_code,
                    setup_ms,
                    spawn_ms,
                    total_ms,
                    egress_allowed,
                    egress_blocked,
                    outcome.violation_hint.as_deref(),
                );
            }

            if policy.audit {
                let egress_note = match proxy_stats {
                    Some(st) => format!(
                        " egress_allowed={} egress_blocked={}",
                        st.allowed, st.blocked
                    ),
                    None => String::new(),
                };
                ui::emit_audit(&format!(
                    "exit={} sandbox_setup={:.2}ms spawn={:.2}ms total={:.2}ms{}",
                    outcome.exit_code, setup_ms, spawn_ms, total_ms, egress_note,
                ));
            }
            ExitCode::from(outcome.exit_code.clamp(0, 255) as u8)
        }
        Err(err) => {
            if let Some(p) = egress_proxy.as_mut() {
                p.shutdown();
            }
            ui::emit_blocked(&format!("failed to launch sandboxed command: {err:#}"));
            ExitCode::from(126)
        }
    }
}
