# Privacy model

OpenTrace runs locally and has no telemetry or network client. It reads log inputs and writes reports only when requested. It does not modify source logs.

The current redaction rules cover common email addresses, IPv4 addresses, UUIDs, bearer values, common secret assignments, and some token-like strings. This is not exhaustive. Encoded credentials, custom formats, secrets embedded in unusual fields, and multiline values may not be detected. Always review reports before sharing.

OpenTrace makes no claim of regulatory compliance and does not replace organizational data-handling rules.
