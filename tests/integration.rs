use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_envguard")
}

fn temp_dir(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("envguard_test_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn cli_check_passes_for_valid_env() {
    let dir = temp_dir("valid");
    let schema = dir.join(".env.example");
    let env_file = dir.join(".env");

    fs::write(
        &schema,
        "# @type: port\nPORT=3000\n# @type: enum(dev,staging,prod)\nAPP_ENV=dev\n# @type: email\nADMIN_EMAIL=admin@example.com\n# @optional\nDEBUG=false\n",
    )
    .unwrap();
    fs::write(
        &env_file,
        "PORT=8080\nAPP_ENV=prod\nADMIN_EMAIL=ops@company.io\n",
    )
    .unwrap();

    let out = Command::new(bin_path())
        .args([
            "check",
            "--env",
            env_file.to_str().unwrap(),
            "--schema",
            schema.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"ok\": true"));
    assert!(stdout.contains("\"errors\": 0"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_check_fails_and_emits_github_annotations() {
    let dir = temp_dir("invalid");
    let schema = dir.join(".env.example");
    let env_file = dir.join(".env");

    fs::write(
        &schema,
        "# @type: int(1..10)\nWORKERS=4\n# @type: url\nAPI_URL=https://api.example.com\n",
    )
    .unwrap();
    fs::write(&env_file, "WORKERS=42\nEXTRA=1\n").unwrap();

    let out = Command::new(bin_path())
        .args([
            "check",
            "--env",
            env_file.to_str().unwrap(),
            "--schema",
            schema.to_str().unwrap(),
            "--strict",
            "--format",
            "github",
        ])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("::error "));
    assert!(stdout.contains("title=INVALID_TYPE"));
    assert!(stdout.contains("title=MISSING_KEY"));
    assert!(stdout.contains("title=EXTRA_KEY"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_scan_detects_leaked_secrets() {
    let dir = temp_dir("scan");
    let example = dir.join(".env.example");

    let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    fs::write(
        &example,
        format!("AWS_ACCESS_KEY_ID={}\nSAFE_KEY=changeme\n", fake_aws),
    )
    .unwrap();

    let out = Command::new(bin_path())
        .args(["scan", example.to_str().unwrap(), "--no-color"])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SECRET_LEAK"));
    assert!(stdout.contains("aws-access-key"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_init_and_diff_work_end_to_end() {
    let dir = temp_dir("init_diff");
    let env_a = dir.join(".env.a");
    let env_b = dir.join(".env.b");
    let generated = dir.join(".env.example");

    fs::write(
        &env_a,
        "PORT=3000\nJWT_SECRET=aVeryRandomAndLongSecretValue987654321!\n",
    )
    .unwrap();
    fs::write(
        &env_b,
        "PORT=4000\nJWT_SECRET=anotherRandomAndLongSecretValue123456!\nNEW_FLAG=true\n",
    )
    .unwrap();

    let init_out = Command::new(bin_path())
        .args([
            "init",
            "--from",
            env_a.to_str().unwrap(),
            "--out",
            generated.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(init_out.status.success());

    let gen_text = fs::read_to_string(&generated).unwrap();
    assert!(gen_text.contains("# @type: port"));
    assert!(gen_text.contains("<your_jwt_secret_here>"));
    assert!(!gen_text.contains("aVeryRandomAndLongSecretValue"));

    let diff_out = Command::new(bin_path())
        .args([
            "diff",
            env_a.to_str().unwrap(),
            env_b.to_str().unwrap(),
            "--mask",
            "--no-color",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(1));
    let diff_text = String::from_utf8_lossy(&diff_out.stdout);
    assert!(diff_text.contains("~ PORT: '3000' -> '4000'"));
    assert!(diff_text.contains("+ NEW_FLAG=true"));
    assert!(diff_text.contains("****"));
    assert!(!diff_text.contains("aVeryRandom"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sarif_and_export_work() {
    let dir = temp_dir("sarif_export");
    let schema = dir.join(".env.example");
    let env_file = dir.join(".env");

    fs::write(&schema, "# @type: port\nPORT=3000\n").unwrap();
    fs::write(&env_file, "PORT=notaport\nAPP_NAME=demo\n").unwrap();

    let sarif_out = Command::new(bin_path())
        .args([
            "check",
            "--env",
            env_file.to_str().unwrap(),
            "--schema",
            schema.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif = String::from_utf8_lossy(&sarif_out.stdout);
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(sarif.contains("\"ruleId\":\"INVALID_TYPE\""));

    let exp_out = Command::new(bin_path())
        .args(["export", "--env", env_file.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert!(exp_out.status.success());
    let exp = String::from_utf8_lossy(&exp_out.stdout);
    assert!(exp.contains("\"APP_NAME\": \"demo\""));

    let _ = fs::remove_dir_all(&dir);
}
