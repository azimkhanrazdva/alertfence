"""Show how an alert looks to the model, or check alerts for values written for its reader."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from alertfence import __version__
from alertfence.fence import fence
from alertfence.signals import inspect


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="alertfence",
        description=__doc__,
        epilog="exit codes: 0 done; 1 --check found suspicious values; 2 the alerts cannot be read",
    )
    parser.add_argument("file", help="alerts as JSON or JSON lines, - for standard input")
    parser.add_argument("--check", action="store_true", help="only list the suspicious values")
    parser.add_argument("--json", action="store_true", help="print rules, text and signals as JSON lines")
    parser.add_argument("--no-notes", action="store_true", help="leave out the remark about suspicious values")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        data = sys.stdin.buffer.read() if args.file == "-" else Path(args.file).read_bytes()
        alerts = list(_alerts(data.decode("utf-8-sig")))
    except (OSError, ValueError) as error:
        print(f"alertfence: cannot read {args.file}: {error}", file=sys.stderr)
        return 2
    if args.check:
        return _check(alerts)
    for number, alert in enumerate(alerts):
        fenced = fence(alert, notes=not args.no_notes)
        if args.json:
            signals = [{"field": s.field, "kind": s.kind, "text": s.text} for s in fenced.signals]
            print(json.dumps({"rules": fenced.rules, "text": fenced.text, "signals": signals}, ensure_ascii=False))
        else:
            print(("\n" if number else "") + fenced.text)
    return 0


def _check(alerts: list[dict[str, Any]]) -> int:
    suspicious = 0
    for number, alert in enumerate(alerts, 1):
        signals = inspect(alert)
        suspicious += bool(signals)
        for signal in signals:
            print(f"alert {number}  {signal.field}  {signal.kind}: {ascii(signal.text)[1:-1]}")
    print(f"{suspicious} of {len(alerts)} alerts have suspicious values")
    return int(suspicious > 0)


def _alerts(text: str) -> Iterator[dict[str, Any]]:
    """One JSON object, a list of them, or one object after another."""
    decoder = json.JSONDecoder()
    text = text.strip()
    if not text:
        raise ValueError("there is no alert")
    while text:
        value, end = decoder.raw_decode(text)
        for alert in value if isinstance(value, list) else [value]:
            if not isinstance(alert, dict):
                raise ValueError("an alert must be a JSON object")
            yield alert
        text = text[end:].lstrip()
