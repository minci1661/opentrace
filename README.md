# OpenTrace

**Local-first log triage for developers.** OpenTrace groups recurring failures, highlights the signals worth investigating, and creates shareable debugging reports without uploading log data.

> Status: early development (`0.1.0`). This is a useful first release, not a claim of production-grade observability coverage.

## Why OpenTrace?

Logs are often noisy: the same underlying failure appears hundreds of times with changing request IDs, timestamps, IP addresses, or other values. OpenTrace helps developers move from raw text to a short list of recurring failure patterns.

- **Local by default:** analysis runs on your machine. No account, hosted service, telemetry, or network access is required.
- **Useful grouping:** recurring warning/error messages are grouped by a normalized fingerprint.
- **Privacy-aware output:** common secrets and identifiers are redacted before they appear in reports.
- **Reproducible reports:** JSON output is structured and deterministic apart from its generated timestamp.
- **Small footprint:** Python standard library at runtime; no heavyweight dependencies.

## Quick start

Requires Python 3.10 or newer.

```bash
python -m opentrace examples/application.log
```

Create a JSON report:

```bash
python -m opentrace ./logs/ --format json --output report.json
```

Create a Markdown report:

```bash
python -m opentrace ./logs/ --format markdown --output report.md
```

Install the command globally in the active Python environment:

```bash
python -m pip install .
opentrace ./logs/
```

## What it does

1. Reads individual log files or recursively discovers `.log`, `.txt`, `.jsonl`, and `.ndjson` files in directories.
2. Recognizes common plain-text severity labels and common JSON log fields.
3. Filters to warning-level and higher events for the initial triage report.
4. Normalizes changing numbers and common identifiers to group similar messages.
5. Redacts common email addresses, IPv4 addresses, UUIDs, bearer credentials, secret assignments, and long token-like strings.
6. Produces a Markdown or JSON report with counts, fingerprints, example messages, source files, and line references.

## Example

Input:

```text
2026-12-01T10:01:12Z ERROR database connection failed for user person@example.com
2026-12-01T10:01:15Z ERROR database connection failed for user other@example.com
```

The report groups the events and redacts email addresses. The source files are never modified.

## Privacy and security

OpenTrace does not make network requests and does not modify source logs. Redaction is **best-effort**, not a guarantee that every secret or personal identifier will be detected. Review reports before sharing them. Do not use real production logs in public issues or pull requests.

See [SECURITY.md](SECURITY.md) for responsible vulnerability reporting and [docs/PRIVACY.md](docs/PRIVACY.md) for the data-handling model.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m opentrace examples/application.log --format json
```

The test suite uses synthetic log data only.

## Project principles

- Local-first and offline-capable.
- No telemetry or hidden data collection.
- Explicit, reviewable output.
- Conservative claims about redaction and detection.
- Small, understandable components over a large dependency stack.

## Roadmap

- [ ] Configurable severity thresholds and redaction rules.
- [ ] Better multiline exception and stack-trace grouping.
- [ ] Support for common structured logging formats.
- [ ] SARIF export for integration with developer workflows.
- [ ] Baseline comparison between two reports.
- [ ] Optional GitHub Actions integration that never uploads raw logs by default.

Roadmap items are proposals, not implemented features. Contributions and focused issue reports are welcome.

## License

MIT. See [LICENSE](LICENSE).
