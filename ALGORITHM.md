# Analysis algorithm

1. Discover supported log files in deterministic path order.
2. Parse common JSON object fields or plain-text severity/timestamp patterns.
3. Optionally attach continuation lines to the preceding event.
4. Redact common sensitive values in message text.
5. Filter events below the selected severity threshold.
6. Normalize likely variable values (numbers, hexadecimal values, identifiers).
7. Hash normalized messages into fingerprints and aggregate counts.
8. Export a JSON or Markdown report.

This process is intentionally explainable and dependency-light. It is heuristic, not semantic root-cause analysis.
