use std::path::{Path, PathBuf};

use crate::cli::{NetPolicy, Preset};

/// Declarative definition of a built-in ergonomic preset.
#[derive(Debug, Clone)]
pub struct PresetProfile {
    pub name: &'static str,
    pub description: &'static str,
    pub read_paths: Vec<PathBuf>,
    pub write_paths: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
    pub net: NetPolicy,
    pub allow_env: bool,
    pub pass_env: Vec<String>,
    pub max_processes: u32,
}

/// Resolve a built-in preset relative to `cwd` and optional `home`.
pub fn resolve_preset(preset: Preset, cwd: &Path, home: Option<&Path>) -> PresetProfile {
    match preset {
        Preset::Claude => {
            let mut write_paths = vec![cwd.to_path_buf()];
            if let Some(h) = home {
                let claude_dir = h.join(".claude");
                if claude_dir.exists() {
                    write_paths.push(claude_dir);
                }
                let claude_json = h.join(".claude.json");
                if claude_json.exists() {
                    write_paths.push(claude_json);
                }
            }
            PresetProfile {
                name: preset.as_str(),
                description: "Claude Code coding agent profile",
                read_paths: Vec::new(),
                write_paths,
                deny_paths: Vec::new(),
                net: NetPolicy::Hosts(vec!["api.anthropic.com".to_string()]),
                allow_env: false,
                pass_env: vec!["ANTHROPIC_API_KEY".to_string()],
                max_processes: 64,
            }
        }
        Preset::Codex => {
            let mut write_paths = vec![cwd.to_path_buf()];
            if let Some(h) = home {
                let codex_dir = h.join(".codex");
                if codex_dir.exists() {
                    write_paths.push(codex_dir);
                }
            }
            PresetProfile {
                name: "codex",
                description: "OpenAI Codex coding agent profile",
                read_paths: Vec::new(),
                write_paths,
                deny_paths: Vec::new(),
                net: NetPolicy::Hosts(vec!["api.openai.com".to_string()]),
                allow_env: false,
                pass_env: vec!["OPENAI_API_KEY".to_string()],
                max_processes: 64,
            }
        }
        Preset::McpStdio => PresetProfile {
            name: "mcp-stdio",
            description: "Untrusted stdio MCP server (read-only workspace, no network)",
            read_paths: vec![cwd.to_path_buf()],
            write_paths: Vec::new(),
            deny_paths: Vec::new(),
            net: NetPolicy::None,
            allow_env: false,
            pass_env: Vec::new(),
            max_processes: 32,
        },
        Preset::Strict => PresetProfile {
            name: "strict",
            description: "Maximum isolation (read-only workspace, no network, tight process cap)",
            read_paths: vec![cwd.to_path_buf()],
            write_paths: Vec::new(),
            deny_paths: Vec::new(),
            net: NetPolicy::None,
            allow_env: false,
            pass_env: Vec::new(),
            max_processes: 16,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn presets_match_security_defaults() {
        let cwd = Path::new("/workspace/demo");

        let claude = resolve_preset(Preset::Claude, cwd, None);
        assert_eq!(claude.write_paths, vec![cwd.to_path_buf()]);
        assert_eq!(
            claude.net,
            NetPolicy::Hosts(vec!["api.anthropic.com".to_string()])
        );
        assert_eq!(claude.pass_env, vec!["ANTHROPIC_API_KEY"]);
        assert!(!claude.allow_env);

        let codex = resolve_preset(Preset::Codex, cwd, None);
        assert_eq!(
            codex.net,
            NetPolicy::Hosts(vec!["api.openai.com".to_string()])
        );
        assert_eq!(codex.pass_env, vec!["OPENAI_API_KEY"]);

        let mcp = resolve_preset(Preset::McpStdio, cwd, None);
        assert!(mcp.write_paths.is_empty());
        assert_eq!(mcp.read_paths, vec![cwd.to_path_buf()]);
        assert_eq!(mcp.net, NetPolicy::None);
        assert!(mcp.pass_env.is_empty());

        let strict = resolve_preset(Preset::Strict, cwd, None);
        assert!(strict.write_paths.is_empty());
        assert_eq!(strict.net, NetPolicy::None);
        assert_eq!(strict.max_processes, 16);
    }
}
