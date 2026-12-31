use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Zero-Docker native OS sandbox for coding agents and MCP servers.
#[derive(Debug, Parser)]
#[command(
    name = "cage",
    version,
    about = "Zero-Docker native OS sandbox for coding agents and MCP servers",
    long_about = "Wraps coding agents (Claude Code, Codex, OpenCode) and untrusted npx/uvx MCP servers in sub-10ms native OS sandboxing (Landlock, Seatbelt, Windows Job Objects/Restricted Tokens).",
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub subcommand: Option<CageCommand>,

    #[command(flatten)]
    pub run: RunArgs,
}

#[derive(Debug, Subcommand)]
pub enum CageCommand {
    /// Generate a commented cage.toml policy template in the current directory
    Init {
        /// Overwrite an existing cage.toml file
        #[arg(long)]
        force: bool,
    },
    /// Probe the host OS and report available native isolation primitives
    Doctor,
    /// Wrap (or unwrap) stdio MCP servers in .mcp.json / .cursor/mcp.json / claude_desktop_config.json with cage
    #[command(name = "wrap-mcp")]
    WrapMcp {
        /// Path to the MCP JSON config file (e.g. .mcp.json or .cursor/mcp.json)
        #[arg(value_name = "CONFIG_JSON")]
        config: PathBuf,

        /// Sandbox preset applied to each wrapped stdio server (default: mcp-stdio)
        #[arg(long, value_enum, default_value_t = Preset::McpStdio)]
        preset: Preset,

        /// Optional network policy override (none, localhost, all, or host allowlist)
        #[arg(long)]
        net: Option<NetPolicy>,

        /// Opt-in to allow reading .env* files inside wrapped servers
        #[arg(long = "allow-env")]
        allow_env: bool,

        /// Write changes back to CONFIG_JSON in place (without --write, prints preview only)
        #[arg(long)]
        write: bool,

        /// Remove cage wrappers from CONFIG_JSON and restore original commands
        #[arg(long)]
        unwrap: bool,

        /// Path or name of the cage binary to insert (default: "cage")
        #[arg(long = "cage-bin", default_value = "cage")]
        cage_bin: String,
    },
}

#[derive(Debug, Args, Default, Clone)]
pub struct RunArgs {
    /// Grant read-only filesystem access (repeatable)
    #[arg(long = "read", value_name = "PATH")]
    pub read: Vec<PathBuf>,

    /// Grant read+write filesystem access (repeatable; defaults to cwd if no --read/--write given)
    #[arg(long = "write", value_name = "PATH")]
    pub write: Vec<PathBuf>,

    /// Explicitly block filesystem paths (repeatable; merged with built-in sensitive denylist)
    #[arg(long = "deny", value_name = "PATH")]
    pub deny: Vec<PathBuf>,

    /// Opt-in to allow reading .env* files inside allowed paths
    #[arg(long = "allow-env")]
    pub allow_env: bool,

    /// Explicitly pass a sensitive environment variable through the env scrubber (repeatable)
    #[arg(long = "pass-env", value_name = "VAR")]
    pub pass_env: Vec<String>,

    /// Network policy: none, localhost, all, or comma-separated hosts (e.g. api.anthropic.com)
    #[arg(long = "net", value_name = "POLICY")]
    pub net: Option<NetPolicy>,

    /// Built-in ergonomic profile
    #[arg(long = "preset", value_enum)]
    pub preset: Option<Preset>,

    /// Load declarative policy from a cage.toml file
    #[arg(long = "config", value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Print the resolved OS sandbox policy to stderr without executing the command
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Log policy summary, timing, and child exit status to stderr
    #[arg(long = "audit")]
    pub audit: bool,

    /// Append structured JSONL audit events (run start, egress allow/deny, exit) to a file
    #[arg(long = "audit-log", value_name = "FILE")]
    pub audit_log: Option<PathBuf>,

    /// Command and arguments to run inside the sandbox (preceded by `--`)
    #[arg(last = true, value_name = "CMD")]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Preset {
    /// Claude Code: RW workspace, api.anthropic.com, ANTHROPIC_API_KEY passthrough
    Claude,
    /// OpenAI Codex: RW workspace, api.openai.com, OPENAI_API_KEY passthrough
    Codex,
    /// Untrusted stdio MCP server: RO workspace, network none, strict env scrubbing
    #[value(name = "mcp-stdio")]
    McpStdio,
    /// Maximum isolation: RO workspace, network none, tight process cap, strict scrubbing
    Strict,
}

impl Preset {
    pub fn as_str(&self) -> &'static str {
        match self {
            Preset::Claude => "claude",
            Preset::Codex => "codex",
            Preset::McpStdio => "mcp-stdio",
            Preset::Strict => "strict",
        }
    }
}

impl FromStr for Preset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" => Ok(Preset::Claude),
            "codex" => Ok(Preset::Codex),
            "mcp-stdio" | "mcp_stdio" => Ok(Preset::McpStdio),
            "strict" => Ok(Preset::Strict),
            other => Err(format!(
                "unknown preset '{other}' (expected one of: claude, codex, mcp-stdio, strict)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NetPolicy {
    #[default]
    None,
    Localhost,
    All,
    Hosts(Vec<String>),
}

impl fmt::Display for NetPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetPolicy::None => write!(f, "none"),
            NetPolicy::Localhost => write!(f, "localhost"),
            NetPolicy::All => write!(f, "all"),
            NetPolicy::Hosts(hosts) => write!(f, "allowlist({})", hosts.join(", ")),
        }
    }
}

impl FromStr for NetPolicy {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("network policy cannot be empty".to_string());
        }

        match trimmed.to_ascii_lowercase().as_str() {
            "none" => Ok(NetPolicy::None),
            "localhost" | "local" | "loopback" => Ok(NetPolicy::Localhost),
            "all" | "any" => Ok(NetPolicy::All),
            _ => {
                let mut hosts = Vec::new();
                for part in trimmed.split(',') {
                    let host = part.trim();
                    if host.is_empty() {
                        return Err(format!("empty host entry in network policy '{raw}'"));
                    }
                    if !is_valid_host_spec(host) {
                        return Err(format!(
                            "invalid host '{host}' in network policy (expected hostname or host:port)"
                        ));
                    }
                    hosts.push(host.to_ascii_lowercase());
                }
                hosts.sort();
                hosts.dedup();
                Ok(NetPolicy::Hosts(hosts))
            }
        }
    }
}

fn is_valid_host_spec(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) if !n.contains(':') => (n, Some(p)),
        _ => (host, None),
    };
    if let Some(p) = port {
        if p.is_empty() || p.parse::<u16>().is_err() {
            return false;
        }
    }
    // Support scoped wildcard subdomains like `*.anthropic.com`, rejecting bare `*` or `*.com`.
    let domain = if let Some(rest) = name.strip_prefix("*.") {
        if !rest.contains('.') {
            return false;
        }
        rest
    } else {
        name
    };
    if domain.is_empty()
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_run_flags_and_trailing_command() {
        let cli = Cli::try_parse_from([
            "cage",
            "--write",
            "./src",
            "--read",
            "./docs",
            "--deny",
            "./src/secrets",
            "--net",
            "api.anthropic.com,api.openai.com",
            "--pass-env",
            "ANTHROPIC_API_KEY",
            "--audit",
            "--",
            "claude",
            "--help",
        ])
        .expect("should parse");

        assert!(cli.subcommand.is_none());
        assert_eq!(cli.run.write, vec![PathBuf::from("./src")]);
        assert_eq!(cli.run.read, vec![PathBuf::from("./docs")]);
        assert_eq!(cli.run.deny, vec![PathBuf::from("./src/secrets")]);
        assert_eq!(
            cli.run.net,
            Some(NetPolicy::Hosts(vec![
                "api.anthropic.com".to_string(),
                "api.openai.com".to_string()
            ]))
        );
        assert_eq!(cli.run.pass_env, vec!["ANTHROPIC_API_KEY".to_string()]);
        assert!(cli.run.audit);
        assert_eq!(cli.run.command, vec!["claude", "--help"]);
    }

    #[test]
    fn parses_subcommands() {
        let init = Cli::try_parse_from(["cage", "init", "--force"]).expect("init parses");
        assert!(matches!(
            init.subcommand,
            Some(CageCommand::Init { force: true })
        ));

        let doctor = Cli::try_parse_from(["cage", "doctor"]).expect("doctor parses");
        assert!(matches!(doctor.subcommand, Some(CageCommand::Doctor)));
    }

    #[test]
    fn parses_net_policy_variants() {
        assert_eq!("none".parse::<NetPolicy>().unwrap(), NetPolicy::None);
        assert_eq!(
            "localhost".parse::<NetPolicy>().unwrap(),
            NetPolicy::Localhost
        );
        assert_eq!("all".parse::<NetPolicy>().unwrap(), NetPolicy::All);
        assert_eq!(
            "api.anthropic.com:443".parse::<NetPolicy>().unwrap(),
            NetPolicy::Hosts(vec!["api.anthropic.com:443".to_string()])
        );
        assert_eq!(
            "*.anthropic.com".parse::<NetPolicy>().unwrap(),
            NetPolicy::Hosts(vec!["*.anthropic.com".to_string()])
        );
        assert!("*".parse::<NetPolicy>().is_err());
        assert!("*.com".parse::<NetPolicy>().is_err());
        assert!("bad host!".parse::<NetPolicy>().is_err());
        assert!("host\"quote".parse::<NetPolicy>().is_err());
    }
}
