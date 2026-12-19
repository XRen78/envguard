#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFinding {
    pub rule: &'static str,
    pub reason: String,
}

const SECRET_KEY_HINTS: &[&str] = &[
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "AUTH_KEY",
    "CLIENT_SECRET",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "JWT",
    "WEBHOOK_SECRET",
    "CREDENTIALS",
];

const PLACEHOLDER_TOKENS: &[&str] = &[
    "changeme",
    "change_me",
    "replace_me",
    "replaceme",
    "your_",
    "my_",
    "example",
    "placeholder",
    "dummy",
    "fake",
    "sample",
    "test_key",
    "todo",
    "fixme",
    "insert_",
    "put_your",
    "xxxx",
    "000000",
    "123456",
    "secret_here",
    "token_here",
    "password_here",
];

pub fn is_secret_key_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    SECRET_KEY_HINTS.iter().any(|hint| upper.contains(hint))
}

pub fn is_placeholder_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    if (trimmed.starts_with('<') && trimmed.ends_with('>'))
        || (trimmed.starts_with("${") && trimmed.ends_with('}'))
        || (trimmed.starts_with("{{") && trimmed.ends_with("}}"))
        || trimmed.contains("<password>")
        || trimmed.contains("<secret>")
        || trimmed.contains("<token>")
        || trimmed.contains("<key>")
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if PLACEHOLDER_TOKENS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    // Repeated single character like "********" or "aaaaaaaa"
    let mut chars = trimmed.chars();
    if let Some(first) = chars.next() {
        if chars.all(|c| c == first) {
            return true;
        }
    }
    false
}

pub fn detect_leaked_secret(key: &str, value: &str, marked_secret: bool) -> Option<SecretFinding> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Private key blocks (always flag)
    if trimmed.contains("BEGIN PRIVATE KEY")
        || trimmed.contains("BEGIN RSA PRIVATE KEY")
        || trimmed.contains("BEGIN EC PRIVATE KEY")
        || trimmed.contains("BEGIN OPENSSH PRIVATE KEY")
    {
        return Some(SecretFinding {
            rule: "private-key",
            reason: "Contains a PEM/SSH private key block".into(),
        });
    }

    // 2. AWS Access Key ID
    if (trimmed.starts_with("AKIA") || trimmed.starts_with("ASIA"))
        && trimmed.len() == 20
        && trimmed.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Some(SecretFinding {
            rule: "aws-access-key",
            reason: "Matches AWS Access Key ID format".into(),
        });
    }

    // 3. GitHub Personal Access Tokens
    if (trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("ghu_")
        || trimmed.starts_with("ghs_")
        || trimmed.starts_with("ghr_")
        || trimmed.starts_with("github_pat_"))
        && trimmed.len() >= 24
    {
        return Some(SecretFinding {
            rule: "github-token",
            reason: "Matches GitHub token prefix".into(),
        });
    }

    // 4. Stripe live keys
    if (trimmed.starts_with("sk_live_") || trimmed.starts_with("rk_live_")) && trimmed.len() >= 24 {
        return Some(SecretFinding {
            rule: "stripe-live-key",
            reason: "Matches Stripe live secret key format".into(),
        });
    }

    // 5. Slack tokens
    if (trimmed.starts_with("xoxb-")
        || trimmed.starts_with("xoxp-")
        || trimmed.starts_with("xoxa-"))
        && trimmed.len() >= 24
    {
        return Some(SecretFinding {
            rule: "slack-token",
            reason: "Matches Slack API token format".into(),
        });
    }

    // 6. JWT (three base64url segments starting with eyJ)
    if trimmed.starts_with("eyJ") {
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|p| p.len() >= 10) {
            return Some(SecretFinding {
                rule: "jwt-token",
                reason: "Looks like a real JWT token".into(),
            });
        }
    }

    // Skip remaining heuristic checks for obvious placeholders
    if is_placeholder_value(trimmed) {
        return None;
    }

    // 7. Database/service URL with embedded non-placeholder password
    if let Some(scheme_pos) = trimmed.find("://") {
        let after_scheme = &trimmed[scheme_pos + 3..];
        let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some((_, pass)) = userinfo.split_once(':') {
                if pass.len() >= 8 && !is_placeholder_value(pass) && shannon_entropy(pass) >= 2.8 {
                    return Some(SecretFinding {
                        rule: "url-credentials",
                        reason: "URL contains an embedded non-placeholder password".into(),
                    });
                }
            }
        }
    }

    // 8. High-entropy value on a secret-looking key or @secret annotated key
    if (marked_secret || is_secret_key_name(key)) && trimmed.len() >= 16 {
        let entropy = shannon_entropy(trimmed);
        if entropy >= 3.5 {
            return Some(SecretFinding {
                rule: "high-entropy-secret",
                reason: format!(
                    "High-entropy value ({:.2} bits/char) on sensitive key '{}'",
                    entropy, key
                ),
            });
        }
    }

    None
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn mask_value(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 4 {
        return "****".to_string();
    }
    let prefix: String = chars[..2].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{}****{}", prefix, suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_known_secret_patterns() {
        let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let fake_gh = format!("{}{}", "ghp_", "aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890");
        assert!(detect_leaked_secret("AWS_KEY", &fake_aws, false).is_some());
        assert!(detect_leaked_secret("GH_TOKEN", &fake_gh, false).is_some());
        assert!(detect_leaked_secret(
            "DATABASE_URL",
            "postgres://admin:S3cur3P@ssW0rd99@db.prod.internal:5432/app",
            false
        )
        .is_some());
    }

    #[test]
    fn ignores_safe_placeholders() {
        assert!(detect_leaked_secret("API_SECRET", "<your-secret-here>", true).is_none());
        assert!(detect_leaked_secret("API_SECRET", "changeme", true).is_none());
        assert!(detect_leaked_secret("DATABASE_URL", "postgres://user:changeme@localhost:5432/db", false).is_none());
    }
}
