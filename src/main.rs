mod cli;
mod doctor;
mod env_scrub;
mod policy;
mod presets;
mod sandbox;
mod ui;

use std::process::ExitCode;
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

    for rejected in &policy.blocked_grants {
        ui::emit_blocked(&format!(
            "refused filesystem grant to sensitive/denied path '{}'",
            rejected.display()
        ));
    }

    let scrub = env_scrub::scrub_current_env(&policy.pass_env);
    let backend = native_backend();

    if args.dry_run {
        let enforcement = backend.describe_enforcement(&policy);
        ui::print_dry_run(backend.name(), &policy, &scrub, &enforcement, &args.command);
        return ExitCode::SUCCESS;
    }

    if policy.audit {
        ui::emit_audit(&format!(
            "backend={} net={} rw={} ro={} deny={} env_stripped={} cmd={}",
            backend.name(),
            policy.net,
            policy.write_paths.len(),
            policy.read_paths.len(),
            policy.deny_paths.len(),
            scrub.stripped.len(),
            args.command.join(" "),
        ));
    }

    match backend.run(&policy, &args.command, &scrub.kept) {
        Ok(outcome) => {
            for warning in &outcome.warnings {
                ui::emit_warn(warning);
            }
            if let Some(violation) = &outcome.violation_hint {
                ui::emit_blocked(violation);
            }
            if policy.audit {
                let total_ms = start.elapsed().as_secs_f64() * 1000.0;
                ui::emit_audit(&format!(
                    "exit={} sandbox_setup={:.2}ms spawn={:.2}ms total={:.2}ms",
                    outcome.exit_code,
                    outcome.sandbox_setup.as_secs_f64() * 1000.0,
                    outcome.spawn_overhead.as_secs_f64() * 1000.0,
                    total_ms,
                ));
            }
            ExitCode::from(outcome.exit_code.clamp(0, 255) as u8)
        }
        Err(err) => {
            ui::emit_blocked(&format!("failed to launch sandboxed command: {err:#}"));
            ExitCode::from(126)
        }
    }
}
