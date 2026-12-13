import argparse, json, sys
from pathlib import Path
from .core import analyze, compare_reports, discover, markdown, read_events

def parser():
    p = argparse.ArgumentParser(prog="opentrace",
        description="Investigate local application logs and compare reports.")
    sub = p.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan log files or directories")
    scan.add_argument("inputs", nargs="+")
    scan.add_argument("--min-level", choices=["WARN", "ERROR", "CRITICAL"], default="WARN")
    scan.add_argument("--format", choices=["markdown", "json"], default="markdown")
    scan.add_argument("--output", "-o")
    scan.add_argument("--no-multiline", action="store_true",
                      help="Treat each non-empty line as a separate event.")
    diff = sub.add_parser("compare", help="Compare two previously generated JSON reports")
    diff.add_argument("baseline")
    diff.add_argument("current")
    diff.add_argument("--output", "-o")
    return p

def write_output(data, target):
    if target:
        path = Path(target)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8")
        print(f"Report saved: {path}")
    else:
        sys.stdout.write(data)

def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "scan":
            paths = discover(args.inputs)
            if not paths:
                raise FileNotFoundError("No supported log files found.")
            report = analyze(read_events(paths, multiline=not args.no_multiline), args.min_level)
            report["summary"]["files_scanned"] = len(paths)
            result = json.dumps(report, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else markdown(report)
            write_output(result, args.output)
        else:
            old = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            new = json.loads(Path(args.current).read_text(encoding="utf-8"))
            result = json.dumps(compare_reports(old, new), indent=2, ensure_ascii=False) + "\n"
            write_output(result, args.output)
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError) as exc:
        print(f"opentrace: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
