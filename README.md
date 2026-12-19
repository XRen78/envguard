# envguard

[![Release](https://img.shields.io/github/v/release/XRen78/envguard?style=flat-square&color=58a6ff)](https://github.com/XRen78/envguard/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-zero--deps-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)

**Zero-dependency Rust CLI** to validate `.env` files against typed `.env.example` schemas, catch leaked secrets before they hit Git, diff environments safely, and generate sanitized templates.

```text
$ envguard check --env .env --schema .env.example --strict
error[INVALID_TYPE] .env:1 — Key 'PORT': expected valid TCP/UDP port (1..65535), got '99999'
error[MISSING_KEY]  .env:1 — Missing required key 'DATABASE_URL' (defined in .env.example:6)
error[SECRET_LEAK]  .env.example:9 — Potential leaked secret in 'AWS_ACCESS_KEY_ID' [aws-access-key]
error[EXTRA_KEY]    .env:4 — Key 'UNTRACKED_FLAG' is present in .env but undocumented in .env.example

Summary: 4 error(s), 0 warning(s)
```

## Why envguard?

- **Zero dependencies** — compiles to a single tiny static binary in ~2 seconds.
- **Typed `.env.example` schemas** — add lightweight `# @type:` comments right in `.env.example` (`port`, `int`, `int(1..100)`, `float`, `bool`, `url`, `email`, `enum(dev,staging,prod)`, `nonempty`, `# @optional`, `# @secret`).
- **Secret leak detection** — catches accidentally committed AWS keys, GitHub tokens, Stripe live keys, Slack tokens, private keys, JWTs, URL passwords, and high-entropy secrets in `.env.example`.
- **CI-native output** — `--format pretty`, `--format json`, or `--format github` (emits GitHub Actions `::error` / `::warning` annotations).

## Installation

Download a prebuilt binary from [Releases](https://github.com/XRen78/envguard/releases), or build from source:

```bash
cargo install --git https://github.com/XRen78/envguard
```

## Quickstart

### 1. Annotate your `.env.example`

```dotenv
# @type: port
PORT=3000

# @type: enum(dev,staging,prod)
APP_ENV=dev

# @type: url
# @secret
DATABASE_URL=postgres://app:<password>@localhost:5432/mydb

# @type: int(1..64)
WORKERS=4

# @optional
DEBUG=false
```

### 2. Run checks, scans, init & diffs

```bash
# Validate .env against .env.example (and scan .env.example for leaked secrets)
envguard check --env .env --schema .env.example

# Strict mode + GitHub Actions annotations
envguard check --strict --format github

# Scan a template file for accidentally committed secrets
envguard scan .env.example

# Generate a sanitized .env.example from an existing .env
envguard init --from .env --out .env.example

# Compare two env files with automatic secret masking
envguard diff .env.staging .env.prod --mask
```

## Exit Codes

| Code | Meaning |
|------|---------|
| `0`  | All checks passed / no differences |
| `1`  | Validation errors, leaked secrets, or diff detected |
| `2`  | CLI usage or file I/O error |

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

MIT — see [LICENSE](./LICENSE).
