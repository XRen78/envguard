use crate::diff::{DiffItem, DiffKind};
use crate::validator::{Diagnostic, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Pretty,
    Json,
    Github,
    Sarif,
}

pub fn format_diagnostics(diags: &[Diagnostic], format: OutputFormat, color: bool) -> String {
    match format {
        OutputFormat::Pretty => format_pretty(diags, color),
        OutputFormat::Json => format_json(diags),
        OutputFormat::Github => format_github(diags),
        OutputFormat::Sarif => format_sarif(diags),
    }
}

fn format_pretty(diags: &[Diagnostic], color: bool) -> String {
    if diags.is_empty() {
        return if color {
            "\x1b[32m✓ All environment checks passed.\x1b[0m\n".into()
        } else {
            "OK: All environment checks passed.\n".into()
        };
    }

    let mut out = String::new();
    let mut errors = 0usize;
    let mut warnings = 0usize;

    for d in diags {
        let (tag, code_color) = match d.severity {
            Severity::Error => {
                errors += 1;
                ("error", "\x1b[31m")
            }
            Severity::Warning => {
                warnings += 1;
                ("warning", "\x1b[33m")
            }
        };

        if color {
            out.push_str(&format!(
                "{}{}[{}]\x1b[0m \x1b[1m{}:{}\x1b[0m — {}\n",
                code_color, tag, d.code, d.file, d.line, d.message
            ));
        } else {
            out.push_str(&format!(
                "{}[{}] {}:{} - {}\n",
                tag, d.code, d.file, d.line, d.message
            ));
        }
    }

    out.push_str(&format!(
        "\nSummary: {} error(s), {} warning(s)\n",
        errors, warnings
    ));
    out
}

fn format_github(diags: &[Diagnostic]) -> String {
    let mut out = String::new();
    for d in diags {
        let level = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let msg = d.message.replace('\n', "%0A");
        out.push_str(&format!(
            "::{} file={},line={},title={}::{}\n",
            level, d.file, d.line, d.code, msg
        ));
    }
    out
}

fn format_json(diags: &[Diagnostic]) -> String {
    let errors = diags.iter().filter(|d| d.severity == Severity::Error).count();
    let warnings = diags.iter().filter(|d| d.severity == Severity::Warning).count();

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"ok\": {},\n", errors == 0));
    out.push_str(&format!("  \"errors\": {},\n", errors));
    out.push_str(&format!("  \"warnings\": {},\n", warnings));
    out.push_str("  \"diagnostics\": [");

    for (i, d) in diags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('\n');
        let sev = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let key_json = match &d.key {
            Some(k) => format!("\"{}\"", escape_json(k)),
            None => "null".into(),
        };
        out.push_str(&format!(
            "    {{\"severity\":\"{}\",\"code\":\"{}\",\"file\":\"{}\",\"line\":{},\"key\":{},\"message\":\"{}\"}}",
            sev,
            escape_json(d.code),
            escape_json(&d.file),
            d.line,
            key_json,
            escape_json(&d.message),
        ));
    }

    if !diags.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
    out
}

pub fn format_diff(items: &[DiffItem], color: bool) -> String {
    if items.is_empty() {
        return "No differences found.\n".into();
    }
    let mut out = String::new();
    for item in items {
        match &item.kind {
            DiffKind::Added(v) => {
                if color {
                    out.push_str(&format!("\x1b[32m+ {}={}\x1b[0m\n", item.key, v));
                } else {
                    out.push_str(&format!("+ {}={}\n", item.key, v));
                }
            }
            DiffKind::Removed(v) => {
                if color {
                    out.push_str(&format!("\x1b[31m- {}={}\x1b[0m\n", item.key, v));
                } else {
                    out.push_str(&format!("- {}={}\n", item.key, v));
                }
            }
            DiffKind::Changed { old, new } => {
                if color {
                    out.push_str(&format!(
                        "\x1b[33m~ {}\x1b[0m: '{}' -> '{}'\n",
                        item.key, old, new
                    ));
                } else {
                    out.push_str(&format!("~ {}: '{}' -> '{}'\n", item.key, old, new));
                }
            }
        }
    }
    out
}

fn format_sarif(diags: &[Diagnostic]) -> String {
    let mut results = Vec::new();
    for d in diags {
        let level = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        results.push(format!(
            "        {{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}",
            escape_json(d.code),
            level,
            escape_json(&d.message),
            escape_json(&d.file),
            d.line.max(1)
        ));
    }
    format!(
        "{{\n  \"version\": \"2.1.0\",\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"runs\": [\n    {{\n      \"tool\": {{\n        \"driver\": {{\n          \"name\": \"envguard\",\n          \"version\": \"{}\"\n        }}\n      }},\n      \"results\": [\n{}\n      ]\n    }}\n  ]\n}}\n",
        env!("CARGO_PKG_VERSION"),
        results.join(",\n")
    )
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
