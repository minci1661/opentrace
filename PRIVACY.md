# Privacy model

OpenTrace is designed for local analysis.

- Runtime analysis uses only the Python standard library.
- The program does not send logs, reports, or usage data to a remote service.
- Input files are opened for reading; OpenTrace does not rewrite or delete them.
- Common email addresses, IPv4 addresses, UUIDs, bearer values, secret assignments, and long token-like strings are redacted in report examples.

## Important limitation

Pattern-based redaction cannot guarantee detection of every secret or personal identifier. Custom formats, encoded values, multiline credentials, and unusual token formats may remain. Always inspect a report before sharing it.

OpenTrace does not claim compliance with any regulatory framework or replace an organization's logging and data-handling policies.
