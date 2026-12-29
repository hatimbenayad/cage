use std::collections::BTreeSet;

/// Exact secret variable names stripped by default (compared uppercase).
const EXACT_SENSITIVE_NAMES: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "DATABASE_URL",
    "REDIS_URL",
    "SSH_AUTH_SOCK",
    "SLACK_TOKEN",
    "DISCORD_TOKEN",
    "SENDGRID_API_KEY",
    "TWILIO_AUTH_TOKEN",
    "DOCKER_AUTH_CONFIG",
    "KUBECONFIG",
];

/// Prefixes of secret environment variables stripped by default (compared uppercase).
const SENSITIVE_PREFIXES: &[&str] = &[
    "AWS_",
    "STRIPE_",
    "GCP_",
    "GOOGLE_APPLICATION_",
    "AZURE_",
    "VERCEL_",
    "SUPABASE_",
    "CLOUDFLARE_",
    "DIGITALOCEAN_",
];

/// Suffixes of secret environment variables stripped by default (compared uppercase).
const SENSITIVE_SUFFIXES: &[&str] = &[
    "_SECRET",
    "_TOKEN",
    "_API_KEY",
    "_SECRET_KEY",
    "_ACCESS_KEY",
    "_PRIVATE_KEY",
    "_AUTH_KEY",
    "_SIGNING_KEY",
    "_PASSWORD",
    "_PASSWD",
    "_CREDENTIAL",
    "_CREDENTIALS",
];

/// Deterministic output of environment variable scrubbing.
/// Note: `stripped` stores ONLY variable names (never values) so audit/dry-run
/// output can never accidentally leak a secret.
#[derive(Debug, Clone, Default)]
pub struct ScrubResult {
    pub kept: Vec<(String, String)>,
    pub stripped: Vec<String>,
    pub passed_through: Vec<String>,
}

/// Returns `true` if `name` matches any built-in sensitive environment rule.
pub fn is_sensitive_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();

    if EXACT_SENSITIVE_NAMES.contains(&upper.as_str()) {
        return true;
    }
    if SENSITIVE_PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return true;
    }
    if SENSITIVE_SUFFIXES.iter().any(|s| upper.ends_with(s)) {
        return true;
    }

    false
}

/// Scrub inherited environment variables, stripping sensitive variables unless
/// explicitly allowlisted via `pass_env`.
pub fn scrub_env<I>(vars: I, pass_env: &[String]) -> ScrubResult
where
    I: IntoIterator<Item = (String, String)>,
{
    let allow_set: BTreeSet<String> = pass_env.iter().map(|v| normalize_env_key(v)).collect();

    let mut kept = Vec::new();
    let mut stripped = Vec::new();
    let mut passed_through = Vec::new();

    for (key, value) in vars {
        let sensitive = is_sensitive_env_var(&key);
        let explicitly_passed = allow_set.contains(&normalize_env_key(&key));

        if sensitive && !explicitly_passed {
            stripped.push(key);
        } else {
            if sensitive && explicitly_passed {
                passed_through.push(key.clone());
            }
            kept.push((key, value));
        }
    }

    kept.sort_by_key(|a| a.0.to_ascii_uppercase());
    stripped.sort();
    passed_through.sort();

    ScrubResult {
        kept,
        stripped,
        passed_through,
    }
}

/// Convenience wrapper reading from `std::env::vars()`.
pub fn scrub_current_env(pass_env: &[String]) -> ScrubResult {
    scrub_env(std::env::vars(), pass_env)
}

fn normalize_env_key(key: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        key.to_ascii_uppercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        key.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_sensitive_env_vars() {
        for sensitive in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "aws_session_token",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "STRIPE_LIVE_KEY",
            "MY_CUSTOM_SECRET",
            "SERVICE_TOKEN",
            "DB_PASSWORD",
            "SSH_AUTH_SOCK",
            "NPM_TOKEN",
        ] {
            assert!(
                is_sensitive_env_var(sensitive),
                "expected {sensitive} to be flagged as sensitive"
            );
        }

        for safe in [
            "PATH",
            "HOME",
            "USER",
            "USERPROFILE",
            "TERM",
            "LANG",
            "RUST_LOG",
            "CARGO_HOME",
            "NODE_ENV",
            "SYSTEMROOT",
        ] {
            assert!(
                !is_sensitive_env_var(safe),
                "expected {safe} NOT to be flagged as sensitive"
            );
        }
    }

    #[test]
    fn scrubs_secrets_and_respects_pass_env() {
        let input = vec![
            ("PATH".into(), "/usr/bin".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "supersecret".into()),
            ("ANTHROPIC_API_KEY".into(), "sk-ant-123".into()),
            ("GITHUB_TOKEN".into(), "ghp_123".into()),
            ("APP_SECRET".into(), "s3cr3t".into()),
            ("HOME".into(), "/home/dev".into()),
        ];

        let result = scrub_env(input, &["ANTHROPIC_API_KEY".to_string()]);
        let kept_keys: Vec<&str> = result.kept.iter().map(|(k, _)| k.as_str()).collect();

        assert!(kept_keys.contains(&"PATH"));
        assert!(kept_keys.contains(&"HOME"));
        assert!(kept_keys.contains(&"ANTHROPIC_API_KEY"));
        assert!(!kept_keys.contains(&"AWS_SECRET_ACCESS_KEY"));
        assert!(!kept_keys.contains(&"GITHUB_TOKEN"));
        assert!(!kept_keys.contains(&"APP_SECRET"));

        assert_eq!(result.passed_through, vec!["ANTHROPIC_API_KEY"]);
        assert_eq!(
            result.stripped,
            vec!["APP_SECRET", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"]
        );
    }
}
