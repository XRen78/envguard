# envguard

**Zero-dependency Rust CLI** to validate `.env` files against `.env.example` schemas, catch leaked secrets before they hit Git, diff environments safely, and generate sanitized templates.

## Why envguard?

- **Zero dependencies** — compiles to a single tiny static binary in ~2 seconds.
- **Typed `.env.example` schemas** — add lightweight `# @type:` comments right in `.env.example` (`port`, `int`, `int(1..100)`, `float`, `bool`, `url`, `email`, `enum(dev,staging,prod)`, `nonempty`, `# @optional`, `# @secret`).
- **Secret leak detection** — catches accidentally committed AWS keys, GitHub tokens, Stripe live keys, Slack tokens, private keys, JWTs, URL passwords, and high-entropy secrets in `.env.example`.
- **CI-native output** — `--format pretty`, `--format json`, or `--format github` (emits GitHub Actions `::error` / `::warning` annotations).

## Quickstart

### Build from source

```bash
cargo build --release
# Binary is at target/release/envguard (or envguard.exe on Windows)
```

### Annotate your `.env.example`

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

### Commands

```bash
# 1. Validate .env against .env.example (and scan .env.example for leaked secrets)
envguard check --env .env --schema .env.example

# Strict mode (fail on undocumented extra keys or duplicates) + GitHub Actions annotations
envguard check --strict --format github

# 2. Scan a template file for accidentally committed secrets
envguard scan .env.example

# 3. Generate a sanitized .env.example from an existing .env
envguard init --from .env --out .env.example

# 4. Compare two env files with automatic secret masking
envguard diff .env.staging .env.prod --mask
```

## Exit Codes

| Code | Meaning |
|------|---------|
| `0`  | All checks passed / no differences |
| `1`  | Validation errors, leaked secrets, or diff detected |
| `2`  | CLI usage or file I/O error |

## Running Tests

```bash
cargo test
```

## License

MIT — see [LICENSE](./LICENSE).
