import json
from pathlib import Path
from opentrace.core import Event, analyze, compare_reports, discover, read_events, redact

def test_redaction():
    s = redact("user=a@b.com ip=10.0.0.1 api_key=secretvalue")
    assert "a@b.com" not in s and "10.0.0.1" not in s and "secretvalue" not in s

def test_multiline_stack_trace(tmp_path):
    p = tmp_path / "app.log"
    p.write_text("2026-01-01T10:00:00Z ERROR request failed\n  Traceback:\n    ValueError: bad input\n2026-01-01T10:01:00Z INFO healthy\n", encoding="utf-8")
    events = list(read_events([p]))
    assert len(events) == 2
    assert "ValueError" in events[0].message
    assert events[0].line == 1

def test_jsonl_and_text_are_parsed(tmp_path):
    p = tmp_path / "app.jsonl"
    p.write_text('{"timestamp":"t1","level":"ERROR","message":"db down"}\n', encoding="utf-8")
    e = list(read_events([p]))[0]
    assert e.level == "ERROR" and e.message == "db down"

def test_grouping_ignores_variable_numbers():
    events = [Event("a.log", 1, None, "ERROR", "request 123 failed"),
              Event("a.log", 2, None, "ERROR", "request 456 failed")]
    report = analyze(events)
    assert report["summary"]["groups_found"] == 1
    assert report["findings"][0]["count"] == 2

def test_minimum_severity():
    events = [Event("a.log", 1, None, "WARN", "slow request"),
              Event("a.log", 2, None, "ERROR", "database down")]
    assert analyze(events, "ERROR")["summary"]["events_in_findings"] == 1

def test_compare_reports():
    a = {"findings": [{"fingerprint":"same","count":4},{"fingerprint":"gone","count":1}]}
    b = {"findings": [{"fingerprint":"same","count":2},{"fingerprint":"new","count":1}]}
    d = compare_reports(a,b)
    assert len(d["new"]) == 1 and len(d["resolved"]) == 1 and len(d["changed"]) == 1

def test_directory_discovery(tmp_path):
    (tmp_path/"a.log").write_text("ERROR one", encoding="utf-8")
    (tmp_path/"ignore.csv").write_text("x", encoding="utf-8")
    assert len(discover([str(tmp_path)])) == 1
