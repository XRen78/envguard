use envguard::diff::diff_env_files;
use envguard::format::{format_diagnostics, format_diff, OutputFormat};
use envguard::init::generate_example;
use envguard::parser::parse_env;
use envguard::validator::{scan_for_leaks, validate_against_schema, CheckOptions, Severity};
use std::env;
use std::fs;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return ExitCode::from(2);
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            ExitCode::SUCCESS
        }
        "-V" | "--version" | "version" => {
            println!("envguard {}", VERSION);
            ExitCode::SUCCESS
        }
        "check" => run_check(&args[1..]),
        "scan" => run_scan(&args[1..]),
        "init" => run_init(&args[1..]),
        "diff" => run_diff(&args[1..]),
        "export" => run_export(&args[1..]),
        other => {
            eprintln!("Unknown command '{}'. Run 'envguard --help' for usage.", other);
            ExitCode::from(2)
        }
    }
}

fn run_check(args: &[String]) -> ExitCode {
    let mut env_path = ".env".to_string();
    let mut schema_path = ".env.example".to_string();
    let mut strict = false;
    let mut allow_empty = false;
    let mut check_leaks = true;
    let mut format = OutputFormat::Pretty;
    let mut no_color = env::var_os("NO_COLOR").is_some();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--env" | "-e" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Missing value for --env");
                    return ExitCode::from(2);
                };
                env_path = v.clone();
            }
            "--schema" | "-s" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Missing value for --schema");
                    return ExitCode::from(2);
                };
                schema_path = v.clone();
            }
            "--strict" => strict = true,
            "--allow-empty" => allow_empty = true,
            "--no-leak-check" => check_leaks = false,
            "--no-color" => no_color = true,
            "--format" | "-f" => {
                i += 1;
                match args.get(i).map(String::as_str) {
                    Some("pretty") => format = OutputFormat::Pretty,
                    Some("json") => format = OutputFormat::Json,
                    Some("github") => format = OutputFormat::Github,
                    Some("sarif") => format = OutputFormat::Sarif,
                    _ => {
                        eprintln!("Invalid --format (expected: pretty, json, github, sarif)");
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                eprintln!("Unknown flag '{}' for 'check'", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let env_content = match fs::read_to_string(&env_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read '{}': {}", env_path, e);
            return ExitCode::from(2);
        }
    };
    let schema_content = match fs::read_to_string(&schema_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read '{}': {}", schema_path, e);
            return ExitCode::from(2);
        }
    };

    let env_file = parse_env(&env_content);
    let schema_file = parse_env(&schema_content);

    let diags = validate_against_schema(
        &env_file,
        &env_path,
        &schema_file,
        &schema_path,
        &CheckOptions {
            strict,
            allow_empty,
            check_leaks,
        },
    );

    print!("{}", format_diagnostics(&diags, format, !no_color));

    if diags.iter().any(|d| d.severity == Severity::Error) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_scan(args: &[String]) -> ExitCode {
    let mut target = ".env.example".to_string();
    let mut format = OutputFormat::Pretty;
    let mut no_color = env::var_os("NO_COLOR").is_some();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                i += 1;
                match args.get(i).map(String::as_str) {
                    Some("pretty") => format = OutputFormat::Pretty,
                    Some("json") => format = OutputFormat::Json,
                    Some("github") => format = OutputFormat::Github,
                    Some("sarif") => format = OutputFormat::Sarif,
                    _ => {
                        eprintln!("Invalid --format (expected: pretty, json, github, sarif)");
                        return ExitCode::from(2);
                    }
                }
            }
            "--no-color" => no_color = true,
            flag if flag.starts_with('-') => {
                eprintln!("Unknown flag '{}' for 'scan'", flag);
                return ExitCode::from(2);
            }
            path => target = path.to_string(),
        }
        i += 1;
    }

    let content = match fs::read_to_string(&target) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read '{}': {}", target, e);
            return ExitCode::from(2);
        }
    };

    let parsed = parse_env(&content);
    let diags = scan_for_leaks(&parsed, &target);
    print!("{}", format_diagnostics(&diags, format, !no_color));

    if diags.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_init(args: &[String]) -> ExitCode {
    let mut source = ".env".to_string();
    let mut output: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" | "-i" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Missing value for --from");
                    return ExitCode::from(2);
                };
                source = v.clone();
            }
            "--out" | "-o" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Missing value for --out");
                    return ExitCode::from(2);
                };
                output = Some(v.clone());
            }
            other => {
                eprintln!("Unknown flag '{}' for 'init'", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let content = match fs::read_to_string(&source) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read '{}': {}", source, e);
            return ExitCode::from(2);
        }
    };

    let example = generate_example(&content);
    match output {
        Some(path) => {
            if let Err(e) = fs::write(&path, example) {
                eprintln!("Failed to write '{}': {}", path, e);
                return ExitCode::from(2);
            }
            println!("Wrote sanitized template to '{}'", path);
        }
        None => print!("{}", example),
    }

    ExitCode::SUCCESS
}

fn run_diff(args: &[String]) -> ExitCode {
    let mut positional: Vec<String> = Vec::new();
    let mut mask = false;
    let mut no_color = env::var_os("NO_COLOR").is_some();

    for arg in args {
        match arg.as_str() {
            "--mask" | "-m" => mask = true,
            "--no-color" => no_color = true,
            flag if flag.starts_with('-') => {
                eprintln!("Unknown flag '{}' for 'diff'", flag);
                return ExitCode::from(2);
            }
            p => positional.push(p.to_string()),
        }
    }

    if positional.len() != 2 {
        eprintln!("Usage: envguard diff <fileA> <fileB> [--mask] [--no-color]");
        return ExitCode::from(2);
    }

    let left_raw = match fs::read_to_string(&positional[0]) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read '{}': {}", positional[0], e);
            return ExitCode::from(2);
        }
    };
    let right_raw = match fs::read_to_string(&positional[1]) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read '{}': {}", positional[1], e);
            return ExitCode::from(2);
        }
    };

    let left = parse_env(&left_raw);
    let right = parse_env(&right_raw);
    let items = diff_env_files(&left, &right, mask);
    print!("{}", format_diff(&items, !no_color));

    if items.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_export(args: &[String]) -> ExitCode {
    let mut source = ".env".to_string();
    let mut fmt = "shell".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--env" | "-e" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Missing value for --env");
                    return ExitCode::from(2);
                };
                source = v.clone();
            }
            "--format" | "-f" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Missing value for --format");
                    return ExitCode::from(2);
                };
                fmt = v.clone();
            }
            other => {
                eprintln!("Unknown flag '{}' for 'export'", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let content = match fs::read_to_string(&source) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read '{}': {}", source, e);
            return ExitCode::from(2);
        }
    };
    let parsed = parse_env(&content);

    match fmt.as_str() {
        "shell" => {
            for e in &parsed.entries {
                let escaped = e.value.replace('\'', "'\"'\"'");
                println!("export {}='{}'", e.key, escaped);
            }
        }
        "docker" => {
            let flags: Vec<String> = parsed
                .entries
                .iter()
                .map(|e| format!("-e {}={}", e.key, e.value))
                .collect();
            println!("{}", flags.join(" "));
        }
        "json" => {
            let items: Vec<String> = parsed
                .entries
                .iter()
                .map(|e| {
                    let v = e
                        .value
                        .replace('\\', "\\\\")
                        .replace('"', "\\\"")
                        .replace('\n', "\\n");
                    format!("  \"{}\": \"{}\"", e.key, v)
                })
                .collect();
            println!("{{\n{}\n}}", items.join(",\n"));
        }
        other => {
            eprintln!("Invalid --format '{}' (expected: shell, docker, json)", other);
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn print_help() {
    println!(
        r#"envguard {} — Validate .env files, catch leaked secrets, and keep schemas in sync.

USAGE:
  envguard <COMMAND> [OPTIONS]

COMMANDS:
  check [OPTIONS]        Validate .env against .env.example schema
    -e, --env <PATH>       Path to .env file (default: .env)
    -s, --schema <PATH>    Path to schema/example file (default: .env.example)
    --strict               Treat extra undocumented keys and duplicates as errors
    --allow-empty          Allow empty values on non-optional keys
    --no-leak-check        Skip secret leak scanning on the schema file
    -f, --format <FMT>     Output format: pretty (default), json, github
    --no-color             Disable ANSI color output

  scan [PATH] [OPTIONS]  Scan an env template file for accidentally committed secrets
    -f, --format <FMT>     Output format: pretty (default), json, github
    --no-color             Disable ANSI color output

  init [OPTIONS]         Generate a redacted .env.example from an existing .env
    -i, --from <PATH>      Source .env file (default: .env)
    -o, --out <PATH>       Write output to file (defaults to stdout)

  diff <A> <B> [OPTIONS] Compare two .env files
    -m, --mask             Mask sensitive values in diff output
    --no-color             Disable ANSI color output

EXIT CODES:
  0  Success / no errors
  1  Validation errors, leaked secrets, or diff detected
  2  CLI usage or file I/O error"#,
        VERSION
    );
}
