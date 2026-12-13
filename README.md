# OpenTrace

**Offline-first log investigation for developers.** OpenTrace turns noisy application logs into grouped failure patterns, preserves stack traces, redacts common sensitive values, and compares reports to show what is new, resolved, or changing.

> Current status: `0.2.0` — early alpha. Useful for local triage; not a replacement for a production observability platform.

## Why it exists

During debugging, one underlying failure can appear hundreds of times with changing request IDs, timestamps, IPs, or user identifiers. OpenTrace groups similar events so developers can prioritize recurring failures rather than manually scan every line.

## Features

- Plain-text and JSON Lines (`.jsonl`, `.ndjson`) parsing.
- Multiline event assembly for stack traces and continuation lines.
- Severity filtering (`WARN`, `ERROR`, `CRITICAL`).
- Heuristic fingerprinting to group similar messages despite changing numbers.
- Best-effort masking of emails, IPv4 addresses, UUIDs, bearer credentials, common secret assignments, and token-like values.
- Markdown and structured JSON reports with counts, fingerprints, timestamps, source files, and line references.
- Baseline comparison: identify new, resolved, and changed failure groups between two JSON reports.
- Recursive directory scanning with deterministic file ordering.
- No telemetry, no account, no network calls, no runtime third-party dependencies.

## Requirements

Python 3.10+. Windows, macOS, and Linux.

## Quick start

From the repository directory:

```bash
python -m opentrace scan examples/sample.log
```

Scan a folder and save JSON:

```bash
python -m opentrace scan ./logs --format json --output current.json
```

Only show errors:

```bash
python -m opentrace scan ./logs --min-level ERROR
```

Compare two saved JSON reports:

```bash
python -m opentrace compare baseline.json current.json --output changes.json
```

Disable multiline assembly for strictly line-oriented logs:

```bash
python -m opentrace scan ./logs --no-multiline
```

Install as a command:

```bash
python -m pip install .
opentrace scan ./logs
```

## How grouping works

OpenTrace redacts common identifiers, replaces variable numbers and hexadecimal values with placeholders, normalizes whitespace, then hashes the normalized message into a short fingerprint. This is a heuristic: messages grouped together may not share the same root cause, and distinct causes can occasionally look alike. Use the fingerprint as a triage aid, not as proof.

## Privacy and security

All analysis runs locally. OpenTrace reads source files but never edits or deletes them. There is no network client or telemetry in the runtime package.

Redaction is pattern-based and **not guaranteed to catch every secret or personal identifier**. Review reports before sharing them. Do not attach production logs or secrets to public issues. See [docs/PRIVACY.md](docs/PRIVACY.md) and [SECURITY.md](SECURITY.md).

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

Tests use synthetic fixtures. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- [ ] Configurable custom redaction rules.
- [ ] Better timestamp parsing and time-window filters.
- [ ] JSON report schema validation and compatibility guarantees.
- [ ] Optional HTML report output.
- [ ] More robust multiline handling for mixed-format logs.
- [ ] SARIF export for security and code-scanning workflows.

Roadmap items are planned, not implemented.

## License

MIT. See [LICENSE](LICENSE).
