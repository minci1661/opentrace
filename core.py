"""Offline log parsing and analysis engine. Standard-library only."""
from __future__ import annotations
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib, json, re
from pathlib import Path
from typing import Iterable, Iterator, Sequence

LEVELS = {"TRACE": 0, "DEBUG": 1, "INFO": 2, "WARN": 3, "WARNING": 3,
          "ERROR": 4, "FATAL": 5, "CRITICAL": 5}
LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b", re.I)
START_RE = re.compile(
    r"^\s*(?:\[[^\]]+\]\s*)?(?:\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\s+)?"
    r"(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b", re.I
)
TS_RE = re.compile(r"^\s*(\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?)\s+")
SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|client[_-]?secret|authorization)\b(\s*[:=]\s*)([^\s,;]+)"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I)
LONG_TOKEN_RE = re.compile(r"\b(?=[A-Za-z0-9_-]{28,}\b)(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_-]+\b")
NUMBER_RE = re.compile(r"\b\d+\b")
HEX_RE = re.compile(r"\b0x[0-9a-f]+\b", re.I)
DEFAULT_EXTENSIONS = {".log", ".txt", ".jsonl", ".ndjson"}

@dataclass
class Event:
    source: str
    line: int
    timestamp: str | None
    level: str
    message: str

def redact(text: str) -> str:
    text = SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    text = BEARER_RE.sub("Bearer [REDACTED]", text)
    text = EMAIL_RE.sub("[EMAIL]", text)
    text = IP_RE.sub("[IP]", text)
    text = UUID_RE.sub("[UUID]", text)
    return LONG_TOKEN_RE.sub("[TOKEN]", text)

def parse_record(raw: str):
    """Return timestamp, severity, message for common text or JSON records."""
    try:
        obj = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        obj = None
    if isinstance(obj, dict):
        ts = obj.get("timestamp") or obj.get("@timestamp") or obj.get("time") or obj.get("ts")
        level = obj.get("level") or obj.get("severity") or obj.get("log.level") or "INFO"
        msg = obj.get("message") or obj.get("msg") or obj.get("error") or raw
        return str(ts) if ts is not None else None, str(level).upper(), str(msg)
    match = TS_RE.match(raw)
    ts = match.group(1) if match else None
    body = raw[match.end():] if match else raw
    lm = LEVEL_RE.search(body)
    level = lm.group(1).upper() if lm else "INFO"
    return ts, level, body.strip()

def read_events(paths: Sequence[Path], multiline: bool = True) -> Iterator[Event]:
    """Read files safely; continuation lines are attached to preceding record."""
    for path in paths:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                current = None
                start_line = 0
                for line_no, raw in enumerate(fh, 1):
                    line = raw.rstrip("\r\n")
                    if not line.strip():
                        continue
                    is_json = path.suffix.lower() in {".jsonl", ".ndjson"}
                    is_new = bool(START_RE.match(line)) or (is_json and _is_json_object(line))
                    if current is not None and multiline and not is_new:
                        current["message"] += "\n" + line
                        continue
                    if current is not None:
                        yield Event(str(path), start_line, current["timestamp"], current["level"],
                                    redact(current["message"]))
                    ts, level, msg = parse_record(line)
                    current = {"timestamp": ts, "level": level if level in LEVELS else "INFO",
                               "message": msg}
                    start_line = line_no
                if current is not None:
                    yield Event(str(path), start_line, current["timestamp"], current["level"],
                                redact(current["message"]))
        except OSError as exc:
            raise RuntimeError(f"Cannot read {path}: {exc}") from exc

def _is_json_object(line: str) -> bool:
    try:
        return isinstance(json.loads(line), dict)
    except json.JSONDecodeError:
        return False

def discover(inputs: Sequence[str]) -> list[Path]:
    found = set()
    for item in inputs:
        p = Path(item).expanduser()
        if p.is_file():
            found.add(p.resolve())
        elif p.is_dir():
            found.update(x.resolve() for x in p.rglob("*")
                         if x.is_file() and x.suffix.lower() in DEFAULT_EXTENSIONS)
        else:
            raise FileNotFoundError(f"Input does not exist: {item}")
    return sorted(found, key=lambda x: str(x).casefold())

def normalize(message: str) -> str:
    msg = redact(message)
    msg = HEX_RE.sub("[HEX]", msg)
    msg = NUMBER_RE.sub("[N]", msg)
    msg = re.sub(r"\b[0-9a-f]{12,}\b", "[ID]", msg, flags=re.I)
    msg = re.sub(r"\s+", " ", msg).strip().lower()
    return msg[:1600]

def analyze(events: Iterable[Event], min_level: str = "WARN") -> dict:
    threshold = LEVELS[min_level.upper()]
    groups = defaultdict(list)
    totals = Counter()
    for event in events:
        level = event.level.upper()
        totals[level] += 1
        if LEVELS.get(level, 0) < threshold:
            continue
        normalized = normalize(event.message) or "[empty message]"
        fp = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
        groups[fp].append(event)
    findings = []
    for fp, items in groups.items():
        items.sort(key=lambda e: (e.timestamp or "", e.source, e.line))
        strongest = max(items, key=lambda e: LEVELS.get(e.level, 0)).level
        findings.append({
            "fingerprint": fp, "level": strongest, "count": len(items),
            "first_seen": items[0].timestamp, "last_seen": items[-1].timestamp,
            "example": items[0].message[:1000],
            "sources": sorted({e.source for e in items}),
            "line_references": [{"file": e.source, "line": e.line} for e in items[:200]],
        })
    findings.sort(key=lambda x: (-x["count"], -LEVELS[x["level"]], x["fingerprint"]))
    return {
        "schema_version": "1.0", "tool": "OpenTrace", "tool_version": "0.2.0",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "settings": {"minimum_level": min_level.upper(), "multiline": True},
        "summary": {
            "files_scanned": len({e.source for e in all_events}) if False else None,
            "events_by_level": dict(sorted(totals.items())),
            "groups_found": len(findings),
            "events_in_findings": sum(x["count"] for x in findings),
        },
        "findings": findings,
        "limitations": [
            "Redaction is pattern-based and best-effort; inspect reports before sharing.",
            "Grouping is heuristic and does not prove a shared root cause.",
        ],
    }

def markdown(report: dict) -> str:
    s = report["summary"]
    out = ["# OpenTrace investigation report", "",
           f"- Generated: `{report['generated_at']}`",
           f"- Failure groups: **{s['groups_found']}**",
           f"- Events in groups: **{s['events_in_findings']}**",
           f"- Minimum severity: **{report['settings']['minimum_level']}**", "",
           "## Events by severity", ""]
    for level, count in s["events_by_level"].items():
        out.append(f"- {level}: {count}")
    out += ["", "## Findings", ""]
    if not report["findings"]:
        out.append("No events met the selected severity threshold.")
    for i, f in enumerate(report["findings"], 1):
        out += [f"### {i}. {f['level']} — {f['count']} occurrence(s)",
                f"- Fingerprint: `{f['fingerprint']}`",
                f"- First / last: `{f['first_seen'] or 'unknown'}` / `{f['last_seen'] or 'unknown'}`",
                f"- Sources: {', '.join('`'+x+'`' for x in f['sources'])}", "",
                "```text", f["example"], "```", ""]
        if len(f["line_references"]) <= 20:
            out += [f"- Lines: " + ", ".join(f"`{x['file']}:{x['line']}`" for x in f["line_references"]), ""]
    out += ["## Limitations", ""]
    out += [f"- {x}" for x in report["limitations"]]
    return "\n".join(out) + "\n"

def compare_reports(old: dict, new: dict) -> dict:
    before = {x["fingerprint"]: x for x in old.get("findings", [])}
    after = {x["fingerprint"]: x for x in new.get("findings", [])}
    return {
        "new": [after[k] for k in sorted(after.keys() - before.keys())],
        "resolved": [before[k] for k in sorted(before.keys() - after.keys())],
        "changed": [{"before": before[k], "after": after[k]}
                    for k in sorted(before.keys() & after.keys())
                    if before[k]["count"] != after[k]["count"]],
    }
