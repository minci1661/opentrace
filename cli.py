from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .core import build_report, discover_inputs, iter_events, render_markdown


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opentrace",
        description="Group recurring log failures into a local, privacy-aware report.",
    )
    parser.add_argument("inputs", nargs="+", help="Log file(s) or directories to scan")
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown")
    parser.add_argument("--output", "-o", help="Write report to this path (default: stdout)")
    parser.add_argument("--include-empty", action="store_true",
                        help="Reserved for future filtering controls; currently no-op.")
    parser.add_argument("--version", action="version", version="OpenTrace 0.1.0")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = make_parser().parse_args(argv)
    try:
        paths = discover_inputs(args.inputs)
        if not paths:
            raise FileNotFoundError("No supported log files found.")
        report = build_report(iter_events(paths))
        output = json.dumps(report, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else render_markdown(report)
        if args.output:
            target = Path(args.output)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(output, encoding="utf-8")
            print(f"OpenTrace: report written to {target}")
        else:
            sys.stdout.write(output)
        return 0
    except (OSError, RuntimeError, FileNotFoundError) as exc:
        print(f"opentrace: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
