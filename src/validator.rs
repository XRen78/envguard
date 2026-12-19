use crate::parser::{EnvFile, ValueType};
use crate::secrets::detect_leaked_secret;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub file: String,
    pub line: usize,
    pub key: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct CheckOptions {
    pub strict: bool,
    pub allow_empty: bool,
    pub check_leaks: bool,
}

pub fn validate_against_schema(
    env_file: &EnvFile,
    env_path: &str,
    schema_file: &EnvFile,
    schema_path: &str,
    opts: &CheckOptions,
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();

    // 1. Parse issues in both files
    for issue in &schema_file.issues {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "PARSE_ERROR",
            file: schema_path.to_string(),
            line: issue.line,
            key: None,
            message: issue.message.clone(),
        });
    }
    for issue in &env_file.issues {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "PARSE_ERROR",
            file: env_path.to_string(),
            line: issue.line,
            key: None,
            message: issue.message.clone(),
        });
    }

    // 2. Duplicate keys
    for (key, first_line, dup_line) in &schema_file.duplicates {
        diags.push(Diagnostic {
            severity: Severity::Warning,
            code: "DUPLICATE_KEY",
            file: schema_path.to_string(),
            line: *dup_line,
            key: Some(key.clone()),
            message: format!(
                "Duplicate key '{}' (first defined on line {})",
                key, first_line
            ),
        });
    }
    for (key, first_line, dup_line) in &env_file.duplicates {
        diags.push(Diagnostic {
            severity: if opts.strict {
                Severity::Error
            } else {
                Severity::Warning
            },
            code: "DUPLICATE_KEY",
            file: env_path.to_string(),
            line: *dup_line,
            key: Some(key.clone()),
            message: format!(
                "Duplicate key '{}' (first defined on line {})",
                key, first_line
            ),
        });
    }

    // 3. Check for leaked secrets inside the schema (.env.example)
    if opts.check_leaks {
        diags.extend(scan_for_leaks(schema_file, schema_path));
    }

    // 4. Required keys & type validation
    for schema_entry in &schema_file.entries {
        match env_file.get(&schema_entry.key) {
            None => {
                if !schema_entry.meta.optional {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "MISSING_KEY",
                        file: env_path.to_string(),
                        line: 1,
                        key: Some(schema_entry.key.clone()),
                        message: format!(
                            "Missing required key '{}' (defined in {}:{})",
                            schema_entry.key, schema_path, schema_entry.line
                        ),
                    });
                }
            }
            Some(env_entry) => {
                if env_entry.value.trim().is_empty() {
                    if !schema_entry.meta.optional && !opts.allow_empty {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "EMPTY_VALUE",
                            file: env_path.to_string(),
                            line: env_entry.line,
                            key: Some(env_entry.key.clone()),
                            message: format!(
                                "Key '{}' is empty (mark with '# @optional' in {} if intentional)",
                                env_entry.key, schema_path
                            ),
                        });
                    }
                    continue;
                }

                if let Some(ref vtype) = schema_entry.meta.value_type {
                    if let Err(reason) = validate_value_type(&env_entry.value, vtype) {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "INVALID_TYPE",
                            file: env_path.to_string(),
                            line: env_entry.line,
                            key: Some(env_entry.key.clone()),
                            message: format!("Key '{}': {}", env_entry.key, reason),
                        });
                    }
                }
            }
        }
    }

    // 5. Extra undocumented keys in .env
    for env_entry in &env_file.entries {
        if schema_file.get(&env_entry.key).is_none() {
            diags.push(Diagnostic {
                severity: if opts.strict {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                code: "EXTRA_KEY",
                file: env_path.to_string(),
                line: env_entry.line,
                key: Some(env_entry.key.clone()),
                message: format!(
                    "Key '{}' is present in {} but undocumented in {}",
                    env_entry.key, env_path, schema_path
                ),
            });
        }
    }

    diags
}

pub fn scan_for_leaks(file: &EnvFile, path: &str) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    for entry in &file.entries {
        if let Some(finding) = detect_leaked_secret(&entry.key, &entry.value, entry.meta.secret) {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "SECRET_LEAK",
                file: path.to_string(),
                line: entry.line,
                key: Some(entry.key.clone()),
                message: format!(
                    "Potential leaked secret in '{}' [{}]: {}",
                    entry.key, finding.rule, finding.reason
                ),
            });
        }
    }
    diags
}

pub fn validate_value_type(value: &str, vtype: &ValueType) -> Result<(), String> {
    match vtype {
        ValueType::String => Ok(()),
        ValueType::NonEmpty => {
            if value.trim().is_empty() {
                Err("expected a non-empty value".into())
            } else {
                Ok(())
            }
        }
        ValueType::Int { min, max } => {
            let n = value
                .parse::<i64>()
                .map_err(|_| format!("expected an integer, got '{}'", value))?;
            if let Some(lo) = min {
                if n < *lo {
                    return Err(format!("integer {} is below minimum {}", n, lo));
                }
            }
            if let Some(hi) = max {
                if n > *hi {
                    return Err(format!("integer {} exceeds maximum {}", n, hi));
                }
            }
            Ok(())
        }
        ValueType::Float => value
            .parse::<f64>()
            .map(|_| ())
            .map_err(|_| format!("expected a floating-point number, got '{}'", value)),
        ValueType::Bool => match value.to_ascii_lowercase().as_str() {
            "true" | "false" | "1" | "0" | "yes" | "no" => Ok(()),
            _ => Err(format!(
                "expected boolean (true/false/1/0/yes/no), got '{}'",
                value
            )),
        },
        ValueType::Port => match value.parse::<u16>() {
            Ok(p) if p >= 1 => Ok(()),
            _ => Err(format!("expected valid TCP/UDP port (1..65535), got '{}'", value)),
        },
        ValueType::Url => {
            if let Some((scheme, rest)) = value.split_once("://") {
                if !scheme.is_empty()
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
                    && !rest.is_empty()
                    && !rest.starts_with('/')
                {
                    return Ok(());
                }
            }
            Err(format!("expected valid URL with scheme://host, got '{}'", value))
        }
        ValueType::Email => {
            if let Some((local, domain)) = value.split_once('@') {
                if !local.is_empty()
                    && !domain.is_empty()
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
                    && !value.chars().any(char::is_whitespace)
                {
                    return Ok(());
                }
            }
            Err(format!("expected valid email address, got '{}'", value))
        }
        ValueType::Enum(variants) => {
            if variants.iter().any(|v| v == value) {
                Ok(())
            } else {
                Err(format!(
                    "expected one of [{}], got '{}'",
                    variants.join(", "),
                    value
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_env;

    #[test]
    fn validates_types_and_missing_keys() {
        let schema = parse_env(
            r#"
# @type: port
PORT=3000
# @type: enum(dev,staging,prod)
APP_ENV=dev
# @type: url
DATABASE_URL=postgres://user:changeme@localhost:5432/app
# @optional
DEBUG=false
"#,
        );
        let env = parse_env(
            r#"
PORT=99999
APP_ENV=local
EXTRA_VAR=hello
"#,
        );
        let diags = validate_against_schema(
            &env,
            ".env",
            &schema,
            ".env.example",
            &CheckOptions {
                strict: false,
                allow_empty: false,
                check_leaks: true,
            },
        );
        let codes: Vec<&str> = diags.iter().map(|d| d.code).collect();
        assert!(codes.contains(&"INVALID_TYPE"));
        assert!(codes.contains(&"MISSING_KEY"));
        assert!(codes.contains(&"EXTRA_KEY"));
        assert!(!diags.iter().any(|d| d.key.as_deref() == Some("DEBUG")));
    }
}
