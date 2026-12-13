# Architecture

OpenTrace is intentionally split into a small core and a command-line interface.

- `core.py` owns input discovery, line parsing, redaction, normalization, grouping, and report rendering.
- `cli.py` owns argument parsing, output selection, and user-facing error handling.
- `tests/` validates parsing, redaction, grouping, output, and deterministic input discovery.

## Data flow

```text
log files
   |
   v
input discovery -> line parser -> redaction -> severity filter
                                          |
                                          v
                               message normalization
                                          |
                                          v
                                  fingerprint grouping
                                          |
                                          v
                                  JSON / Markdown report
```

No network client exists in the runtime package. Input files are opened read-only. Directory traversal is sorted to keep results reproducible.
