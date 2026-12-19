use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueType {
    String,
    NonEmpty,
    Int { min: Option<i64>, max: Option<i64> },
    Float,
    Bool,
    Port,
    Url,
    Email,
    Enum(Vec<String>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemaMeta {
    pub value_type: Option<ValueType>,
    pub optional: bool,
    pub secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvEntry {
    pub key: String,
    pub value: String,
    pub line: usize,
    pub meta: SchemaMeta,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseIssue {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct EnvFile {
    pub entries: Vec<EnvEntry>,
    pub index: HashMap<String, usize>,
    pub duplicates: Vec<(String, usize, usize)>, // (key, first_line, dup_line)
    pub issues: Vec<ParseIssue>,
}

impl EnvFile {
    pub fn get(&self, key: &str) -> Option<&EnvEntry> {
        self.index.get(key).map(|&idx| &self.entries[idx])
    }
}

pub fn parse_env(content: &str) -> EnvFile {
    let mut entries: Vec<EnvEntry> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut duplicates: Vec<(String, usize, usize)> = Vec::new();
    let mut issues: Vec<ParseIssue> = Vec::new();
    let mut pending_meta = SchemaMeta::default();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            pending_meta = SchemaMeta::default();
            continue;
        }

        if let Some(comment) = trimmed.strip_prefix('#') {
            parse_annotation(comment.trim(), &mut pending_meta, line_no, &mut issues);
            continue;
        }

        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);

        let Some(eq_pos) = body.find('=') else {
            issues.push(ParseIssue {
                line: line_no,
                message: format!("Malformed line without '=': {}", trimmed),
            });
            pending_meta = SchemaMeta::default();
            continue;
        };

        let key = body[..eq_pos].trim();
        let raw_val = body[eq_pos + 1..].trim();

        if !is_valid_key(key) {
            issues.push(ParseIssue {
                line: line_no,
                message: format!("Invalid environment variable name '{}'", key),
            });
            pending_meta = SchemaMeta::default();
            continue;
        }

        let value = match parse_value(raw_val) {
            Ok(v) => v,
            Err(msg) => {
                issues.push(ParseIssue {
                    line: line_no,
                    message: msg,
                });
                raw_val.to_string()
            }
        };

        let key_str = key.to_string();
        if let Some(&first_idx) = index.get(&key_str) {
            duplicates.push((key_str.clone(), entries[first_idx].line, line_no));
            // Update to latest value as dotenv loaders typically do
            entries[first_idx].value = value;
            entries[first_idx].line = line_no;
            entries[first_idx].meta = std::mem::take(&mut pending_meta);
        } else {
            let entry_idx = entries.len();
            index.insert(key_str.clone(), entry_idx);
            entries.push(EnvEntry {
                key: key_str,
                value,
                line: line_no,
                meta: std::mem::take(&mut pending_meta),
            });
        }
    }

    EnvFile {
        entries,
        index,
        duplicates,
        issues,
    }
}

fn is_valid_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_value(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Ok(String::new());
    }

    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => return Err("Unterminated escape sequence in double-quoted value".into()),
                }
            } else if c == '"' {
                closed = true;
                break;
            } else {
                out.push(c);
            }
        }
        if !closed {
            return Err("Unterminated double-quoted value".into());
        }
        return Ok(out);
    }

    if let Some(rest) = raw.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return Ok(rest[..end].to_string());
        }
        return Err("Unterminated single-quoted value".into());
    }

    // Unquoted value: strip inline comment preceded by whitespace
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            return Ok(raw[..i].trim_end().to_string());
        }
    }
    Ok(raw.to_string())
}

fn parse_annotation(
    comment: &str,
    meta: &mut SchemaMeta,
    line: usize,
    issues: &mut Vec<ParseIssue>,
) {
    // Support multiple directives on one line or separate lines
    if comment.contains("@optional") {
        meta.optional = true;
    }
    if comment.contains("@secret") {
        meta.secret = true;
    }
    if let Some(pos) = comment.find("@type:") {
        let after = comment[pos + "@type:".len()..].trim();
        let spec = after.split_whitespace().next().unwrap_or("");
        match parse_value_type(spec) {
            Some(vt) => meta.value_type = Some(vt),
            None => issues.push(ParseIssue {
                line,
                message: format!("Unknown @type annotation '{}'", spec),
            }),
        }
    }
}

pub fn parse_value_type(spec: &str) -> Option<ValueType> {
    let lower = spec.to_ascii_lowercase();
    match lower.as_str() {
        "string" | "str" => Some(ValueType::String),
        "nonempty" | "required" => Some(ValueType::NonEmpty),
        "int" | "integer" => Some(ValueType::Int {
            min: None,
            max: None,
        }),
        "float" | "number" => Some(ValueType::Float),
        "bool" | "boolean" => Some(ValueType::Bool),
        "port" => Some(ValueType::Port),
        "url" | "uri" => Some(ValueType::Url),
        "email" => Some(ValueType::Email),
        _ => {
            if let Some(inner) = lower.strip_prefix("int(").and_then(|s| s.strip_suffix(')')) {
                let (min_s, max_s) = inner.split_once("..")?;
                let min = if min_s.is_empty() {
                    None
                } else {
                    Some(min_s.parse::<i64>().ok()?)
                };
                let max = if max_s.is_empty() {
                    None
                } else {
                    Some(max_s.parse::<i64>().ok()?)
                };
                return Some(ValueType::Int { min, max });
            }
            if let Some(inner) = spec
                .strip_prefix("enum(")
                .or_else(|| spec.strip_prefix("ENUM("))
                .and_then(|s| s.strip_suffix(')'))
            {
                let variants: Vec<String> = inner
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !variants.is_empty() {
                    return Some(ValueType::Enum(variants));
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_and_quoted_values() {
        let input = r#"
# @type: port
PORT=8080 # server port
export HOST="127.0.0.1"
GREETING="hello\nworld"
SINGLE='raw # not comment'
EMPTY=
"#;
        let parsed = parse_env(input);
        assert!(parsed.issues.is_empty());
        assert_eq!(parsed.get("PORT").unwrap().value, "8080");
        assert_eq!(parsed.get("PORT").unwrap().meta.value_type, Some(ValueType::Port));
        assert_eq!(parsed.get("HOST").unwrap().value, "127.0.0.1");
        assert_eq!(parsed.get("GREETING").unwrap().value, "hello\nworld");
        assert_eq!(parsed.get("SINGLE").unwrap().value, "raw # not comment");
        assert_eq!(parsed.get("EMPTY").unwrap().value, "");
    }

    #[test]
    fn detects_duplicates_and_schema_annotations() {
        let input = r#"
# @type: enum(dev,staging,prod)
# @optional
NODE_ENV=dev
NODE_ENV=prod
"#;
        let parsed = parse_env(input);
        assert_eq!(parsed.duplicates.len(), 1);
        assert_eq!(parsed.duplicates[0].0, "NODE_ENV");
        assert_eq!(parsed.get("NODE_ENV").unwrap().value, "prod");
    }

    #[test]
    fn parses_int_range_type() {
        assert_eq!(
            parse_value_type("int(1..100)"),
            Some(ValueType::Int {
                min: Some(1),
                max: Some(100)
            })
        );
        assert_eq!(
            parse_value_type("int(0..)"),
            Some(ValueType::Int {
                min: Some(0),
                max: None
            })
        );
    }
}
