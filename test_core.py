import json
from pathlib import Path

from opentrace.core import (
    LogEvent, build_report, discover_inputs, parse_line, redact, render_markdown,
)


def test_parse_plain_text_line():
    timestamp, level, message = parse_line("2026-12-01T10:00:00Z ERROR database unavailable")
    assert timestamp == "2026-12-01T10:00:00Z"
    assert level == "ERROR"
    assert "database unavailable" in message


def test_parse_json_line():
    timestamp, level, message = parse_line(
        '{"timestamp":"2026-12-01T10:00:00Z","level":"error","message":"disk full"}'
    )
    assert timestamp == "2026-12-01T10:00:00Z"
    assert level == "ERROR"
    assert message == "disk full"


def test_redaction_removes_common_sensitive_values():
    value = "email=person@example.com ip=192.168.1.10 api_key=abc123secretvalue"
    cleaned = redact(value)
    assert "person@example.com" not in cleaned
    assert "192.168.1.10" not in cleaned
    assert "abc123secretvalue" not in cleaned
    assert "[REDACTED]" in cleaned


def test_grouping_is_deterministic_and_groups_variable_numbers():
    events = [
        LogEvent("a.log", 1, "2026-12-01T10:00:00Z", "ERROR", "request 123 failed"),
        LogEvent("a.log", 2, "2026-12-01T10:01:00Z", "ERROR", "request 456 failed"),
        LogEvent("b.log", 3, "2026-12-01T10:02:00Z", "INFO", "healthy"),
    ]
    report = build_report(events, generated_at="fixed")
    assert report["summary"]["failure_groups"] == 1
    assert report["summary"]["total_warning_or_higher_events"] == 2
    assert report["findings"][0]["count"] == 2
    assert report["generated_at"] == "fixed"


def test_markdown_report_contains_finding():
    report = build_report([LogEvent("app.log", 7, None, "CRITICAL", "worker crashed")],
                          generated_at="fixed")
    markdown = render_markdown(report)
    assert "# OpenTrace report" in markdown
    assert "worker crashed" in markdown


def test_discover_inputs_recurses_and_sorts(tmp_path: Path):
    (tmp_path / "z.log").write_text("ERROR z", encoding="utf-8")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "a.jsonl").write_text('{"level":"ERROR","message":"a"}', encoding="utf-8")
    (nested / "ignore.csv").write_text("x", encoding="utf-8")
    paths = discover_inputs([str(tmp_path)])
    assert [p.name for p in paths] == ["a.jsonl", "z.log"]
