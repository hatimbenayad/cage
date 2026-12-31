use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};

use crate::cli::{NetPolicy, Preset};

#[derive(Debug, Clone)]
pub struct WrapMcpOptions {
    pub config_path: PathBuf,
    pub preset: Preset,
    pub net: Option<NetPolicy>,
    pub allow_env: bool,
    pub write: bool,
    pub unwrap: bool,
    pub cage_bin: String,
}

#[derive(Debug, Default)]
pub struct WrapSummary {
    pub wrapped: Vec<String>,
    pub unwrapped: Vec<String>,
    pub skipped_already: Vec<String>,
    pub skipped_non_stdio: Vec<String>,
    pub rendered_json: String,
}

pub fn run_wrap_mcp(opts: &WrapMcpOptions) -> Result<WrapSummary> {
    let raw = fs::read_to_string(&opts.config_path)
        .with_context(|| format!("failed to read MCP config '{}'", opts.config_path.display()))?;

    let mut root: Value = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse '{}' as JSON", opts.config_path.display()))?;

    let servers_key = if root.get("mcpServers").and_then(Value::as_object).is_some() {
        "mcpServers"
    } else if root.get("servers").and_then(Value::as_object).is_some() {
        "servers"
    } else {
        bail!(
            "'{}' does not contain a top-level \"mcpServers\" or \"servers\" object",
            opts.config_path.display()
        );
    };

    let servers = root
        .get_mut(servers_key)
        .and_then(Value::as_object_mut)
        .expect("verified object above");

    let mut summary = WrapSummary::default();

    for (name, entry) in servers.iter_mut() {
        let Some(obj) = entry.as_object_mut() else {
            summary.skipped_non_stdio.push(name.clone());
            continue;
        };
        let Some(cmd) = obj
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            // Remote HTTP/SSE MCP server (url/serverUrl) — nothing to wrap over stdio.
            summary.skipped_non_stdio.push(name.clone());
            continue;
        };

        if opts.unwrap {
            if unwrap_server_entry(obj, &cmd) {
                summary.unwrapped.push(name.clone());
            } else {
                summary.skipped_already.push(name.clone());
            }
        } else if is_cage_command(&cmd) {
            summary.skipped_already.push(name.clone());
        } else {
            wrap_server_entry(obj, &cmd, opts);
            summary.wrapped.push(name.clone());
        }
    }

    let rendered = format!("{}\n", serde_json::to_string_pretty(&root)?);
    if opts.write {
        fs::write(&opts.config_path, &rendered).with_context(|| {
            format!(
                "failed to write updated MCP config '{}'",
                opts.config_path.display()
            )
        })?;
    }
    summary.rendered_json = rendered;
    Ok(summary)
}

fn is_cage_command(cmd: &str) -> bool {
    let base = Path::new(cmd)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(cmd);
    base.eq_ignore_ascii_case("cage") || base.eq_ignore_ascii_case("cage.exe")
}

fn wrap_server_entry(obj: &mut Map<String, Value>, orig_cmd: &str, opts: &WrapMcpOptions) {
    let orig_args: Vec<Value> = obj
        .get("args")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut new_args: Vec<Value> = vec![
        Value::String("--preset".to_string()),
        Value::String(opts.preset.as_str().to_string()),
    ];
    if let Some(net) = &opts.net {
        let net_arg = match net {
            NetPolicy::None => "none".to_string(),
            NetPolicy::Localhost => "localhost".to_string(),
            NetPolicy::All => "all".to_string(),
            NetPolicy::Hosts(hosts) => hosts.join(","),
        };
        new_args.push(Value::String("--net".to_string()));
        new_args.push(Value::String(net_arg));
    }
    if opts.allow_env {
        new_args.push(Value::String("--allow-env".to_string()));
    }
    new_args.push(Value::String("--".to_string()));
    new_args.push(Value::String(orig_cmd.to_string()));
    new_args.extend(orig_args);

    obj.insert("command".to_string(), Value::String(opts.cage_bin.clone()));
    obj.insert("args".to_string(), Value::Array(new_args));
}

fn unwrap_server_entry(obj: &mut Map<String, Value>, current_cmd: &str) -> bool {
    if !is_cage_command(current_cmd) {
        return false;
    }
    let Some(args) = obj.get("args").and_then(Value::as_array) else {
        return false;
    };
    let Some(sep_idx) = args.iter().position(|v| v.as_str() == Some("--")) else {
        return false;
    };
    let Some(orig_cmd) = args
        .get(sep_idx + 1)
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return false;
    };
    let orig_args: Vec<Value> = args[(sep_idx + 2)..].to_vec();

    obj.insert("command".to_string(), Value::String(orig_cmd));
    obj.insert("args".to_string(), Value::Array(orig_args));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn wraps_stdio_servers_idempotently_and_preserves_remote_servers() {
        let tmp = TempDir::new().unwrap();
        let cfg = tmp.path().join(".mcp.json");
        fs::write(
            &cfg,
            r#"{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]
    },
    "remote-docs": {
      "url": "https://mcp.example.com/sse"
    }
  }
}"#,
        )
        .unwrap();

        let opts = WrapMcpOptions {
            config_path: cfg.clone(),
            preset: Preset::McpStdio,
            net: None,
            allow_env: false,
            write: true,
            unwrap: false,
            cage_bin: "cage".to_string(),
        };

        let first = run_wrap_mcp(&opts).unwrap();
        assert_eq!(first.wrapped, vec!["filesystem"]);
        assert_eq!(first.skipped_non_stdio, vec!["remote-docs"]);

        // Second run must be idempotent (never double-wrap).
        let second = run_wrap_mcp(&opts).unwrap();
        assert!(second.wrapped.is_empty());
        assert_eq!(second.skipped_already, vec!["filesystem"]);

        // Unwrap must restore the original command and args identically.
        let unwrap_opts = WrapMcpOptions {
            unwrap: true,
            ..opts
        };
        let unwrapped = run_wrap_mcp(&unwrap_opts).unwrap();
        assert_eq!(unwrapped.unwrapped, vec!["filesystem"]);

        let final_json: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(final_json["mcpServers"]["filesystem"]["command"], "npx");
        assert_eq!(
            final_json["mcpServers"]["filesystem"]["args"],
            serde_json::json!(["-y", "@modelcontextprotocol/server-filesystem", "."])
        );
        assert_eq!(
            final_json["mcpServers"]["remote-docs"]["url"],
            "https://mcp.example.com/sse"
        );
    }
}
