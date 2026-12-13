"""Core log parsing, redaction, grouping, and report generation.

The module intentionally uses only the Python standard library. It never sends
input data over the network and never modifies source log files.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Iterable, Iterator, Sequence

LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b", re.I)
TIMESTAMP_RE = re.compile(
    r"^\s*(?:\[[^\]]+\]\s*)?"
    r"(?:\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\s*)"
)
ASSIGNMENT_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|authorization)\b(\s*[:=]\s*)([^\s,;]+)"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
LONG_TOKEN_RE = re.compile(r"\b(?=[A-Za-z0-9_-]{28,}\b)(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_-]+\b")
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I
)

SEVERITY_ORDER = {"TRACE": 0, "DEBUG": 1, "INFO": 2, "WARN": 3,
                  "WARNING": 3, "ERROR": 4, "FATAL": 5, "CRITICAL": 5}


@dataclass(frozen=True)
class LogEvent:
    source: str
    line: int
    timestamp: str | None
    level: str
    message: str


@dataclass
class Finding:
    fingerprint: str
    level: str
    count: int
    first_seen: str | None
    last_seen: str | None
    example: str
    sources: list[str]
    lines: list[int]


def redact(text: str) -> str:
    """Best-effort redaction of common secrets and personal identifiers."""
    text = ASSIGNMENT_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    text = BEARER_RE.sub("Bearer [REDACTED]", text)
    text = EMAIL_RE.sub("[EMAIL]", text)
    text = IPV4_RE.sub("[IP]", text)
    text = UUID_RE.sub("[UUID]", text)
    text = LONG_TOKEN_RE.sub("[TOKEN]", text)
    return text


def _normalise_message(message: str) -> str:
    message = TIMESTAMP_RE.sub("", message)
    message = LEVEL_RE.sub("", message, count=1)
    message = redact(message)
    message = re.sub(r"\b0x[0-9a-f]+\b", "[HEX]", message, flags=re.I)
    message = re.sub(r"\b\d+\b", "[N]", message)
    message = re.sub(r"\s+", " ", message).strip().lower()
    return message[:1200]


def _parse_json_line(raw: str) -> tuple[str | None, str, str] | None:
    try:
        obj = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    timestamp = obj.get("timestamp") or obj.get("@timestamp") or obj.get("time")
    level = obj.get("level") or obj.get("severity") or obj.get("log.level") or "INFO"
    message = obj.get("message") or obj.get("msg") or obj.get("error") or raw
    return (str(timestamp) if timestamp is not None else None,
            str(level).upper(), str(message))


def parse_line(raw: str) -> tuple[str | None, str, str]:
    parsed = _parse_json_line(raw)
    if parsed:
        return parsed
    timestamp = None
    match = re.match(r"^\s*(\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?)\s+(.*)$", raw)
    body = raw
    if match:
        timestamp, body = match.group(1), match.group(2)
    level_match = LEVEL_RE.search(body)
    level = level_match.group(1).upper() if level_match else "INFO"
    return timestamp, level, body.strip()


def iter_events(paths: Sequence[Path]) -> Iterator[LogEvent]:
    for path in paths:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as stream:
                for number, raw in enumerate(stream, 1):
                    line = raw.rstrip("\r\n")
                    if not line.strip():
                        continue
                    timestamp, level, message = parse_line(line)
                    yield LogEvent(
                        source=str(path),
                        line=number,
                        timestamp=timestamp,
                        level=level if level in SEVERITY_ORDER else "INFO",
                        message=redact(message),
                    )
        except (OSError, UnicodeError) as exc:
            raise RuntimeError(f"Cannot read {path}: {exc}") from exc


def discover_inputs(inputs: Sequence[str]) -> list[Path]:
    """Resolve files and directories deterministically, without following symlinks."""
    found: set[Path] = set()
    allowed = {".log", ".txt", ".jsonl", ".ndjson"}
    for item in inputs:
        path = Path(item).expanduser()
        if path.is_file():
            found.add(path.resolve())
        elif path.is_dir():
            for candidate in path.rglob("*"):
                if candidate.is_file() and candidate.suffix.lower() in allowed:
                    found.add(candidate.resolve())
        else:
            raise FileNotFoundError(f"Input does not exist: {item}")
    return sorted(found, key=lambda p: str(p).casefold())


def build_report(events: Iterable[LogEvent], *, generated_at: str | None = None) -> dict:
    groups: dict[str, list[LogEvent]] = {}
    for event in events:
        if SEVERITY_ORDER.get(event.level, 0) < SEVERITY_ORDER["WARN"]:
            continue
        normalized = _normalise_message(event.message)
        if not normalized:
            normalized = "[empty failure message]"
        fingerprint = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]
        groups.setdefault(fingerprint, []).append(event)

    findings: list[Finding] = []
    for fingerprint, group in groups.items():
        group.sort(key=lambda e: (e.timestamp or "", e.source, e.line))
        strongest = max(group, key=lambda e: SEVERITY_ORDER.get(e.level, 0)).level
        findings.append(Finding(
            fingerprint=fingerprint,
            level=strongest,
            count=len(group),
            first_seen=group[0].timestamp,
            last_seen=group[-1].timestamp,
            example=group[0].message[:500],
            sources=sorted({e.source for e in group}),
            lines=sorted({e.line for e in group})[:100],
        ))
    findings.sort(key=lambda f: (-f.count, -SEVERITY_ORDER.get(f.level, 0), f.fingerprint))
    return {
        "schema_version": "1.0",
        "tool": "OpenTrace",
        "generated_at": generated_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "summary": {
            "failure_groups": len(findings),
            "total_warning_or_higher_events": sum(f.count for f in findings),
            "levels": dict(sorted(Counter(f.level for f in findings).items())),
        },
        "findings": [asdict(f) for f in findings],
        "disclaimer": "Redaction is best-effort. Review reports before sharing.",
    }


def render_markdown(report: dict) -> str:
    summary = report["summary"]
    lines = [
        "# OpenTrace report", "",
        f"- Generated: `{report['generated_at']}`",
        f"- Failure groups: **{summary['failure_groups']}**",
        f"- Warning-or-higher events: **{summary['total_warning_or_higher_events']}**",
        "", "## Findings", "",
    ]
    if not report["findings"]:
        lines.append("No warning, error, or critical events were detected.")
    for index, finding in enumerate(report["findings"], 1):
        lines.extend([
            f"### {index}. {finding['level']} — {finding['count']} occurrence(s)",
            f"- Fingerprint: `{finding['fingerprint']}`",
            f"- First seen: `{finding['first_seen'] or 'unknown'}`",
            f"- Last seen: `{finding['last_seen'] or 'unknown'}`",
            f"- Sources: {', '.join(f'`{s}`' for s in finding['sources'])}",
            "", "```text", finding["example"], "```", "",
        ])
    lines.extend(["---", "", f"> {report['disclaimer']}", ""])
    return "\n".join(lines)
