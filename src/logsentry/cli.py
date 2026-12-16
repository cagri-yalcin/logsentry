"""Command-line interface.

Exit codes:
  0  analysis finished, nothing at or above --fail-on
  1  usage or input error (missing file, bad option)
  2  analysis finished and at least one finding is at or above --fail-on
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from logsentry import __version__
from logsentry.analysis import analyse
from logsentry.config import Config
from logsentry.findings import Severity
from logsentry.report import write_all

EXIT_OK, EXIT_ERROR, EXIT_FINDINGS = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logsentry",
        description="Find SSH brute force, web scanners and injection attempts in server logs.",
    )
    p.add_argument("--auth", nargs="+", default=[], metavar="FILE",
                   help="auth.log / secure files (plain or .gz)")
    p.add_argument("--access", nargs="+", default=[], metavar="FILE",
                   help="nginx/Apache access logs in Common or Combined format (plain or .gz)")
    p.add_argument("--out", default="logsentry-report", metavar="DIR",
                   help="output directory (default: %(default)s)")
    p.add_argument("--year", type=int, default=None,
                   help="year for syslog timestamps, which carry none (default: current year)")
    p.add_argument("--ignore", nargs="+", default=[], metavar="CIDR",
                   help="addresses or networks to skip, e.g. your office IP or monitoring")
    p.add_argument("--fail-on", choices=[s.value for s in Severity], default=None,
                   help="exit with code 2 if any finding is at or above this severity (for cron/CI)")
    p.add_argument("--quiet", action="store_true", help="only print the output paths")
    t = p.add_argument_group("thresholds")
    t.add_argument("--ssh-bruteforce", type=int, default=Config.ssh_bruteforce)
    t.add_argument("--ssh-success-after", type=int, default=Config.ssh_success_after)
    t.add_argument("--web-404-burst", type=int, default=Config.web_404_burst)
    t.add_argument("--web-flood", type=int, default=Config.web_flood)
    t.add_argument("--web-login-bruteforce", type=int, default=Config.web_login_bruteforce)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.auth and not args.access:
        parser.print_usage(sys.stderr)
        print("logsentry: error: give at least one --auth or --access file", file=sys.stderr)
        return EXIT_ERROR

    missing = [f for f in args.auth + args.access if not Path(f).is_file()]
    if missing:
        for f in missing:
            print(f"logsentry: error: file not found: {f}", file=sys.stderr)
        return EXIT_ERROR

    try:
        cfg = Config(
            ssh_bruteforce=args.ssh_bruteforce,
            ssh_success_after=args.ssh_success_after,
            web_404_burst=args.web_404_burst,
            web_flood=args.web_flood,
            web_login_bruteforce=args.web_login_bruteforce,
            ignore=Config.parse_networks(args.ignore),
        )
    except ValueError as exc:
        print(f"logsentry: error: bad --ignore value: {exc}", file=sys.stderr)
        return EXIT_ERROR

    try:
        analysis = analyse(args.auth, args.access, cfg, year=args.year)
    except OSError as exc:
        print(f"logsentry: error: cannot read input: {exc}", file=sys.stderr)
        return EXIT_ERROR

    written = write_all(analysis, Path(args.out))

    if not args.quiet:
        _print_summary(analysis)
    for path in written:
        print(f"  wrote {path}")

    if args.fail_on:
        threshold = Severity(args.fail_on)
        if any(f.severity.rank >= threshold.rank for f in analysis.findings):
            return EXIT_FINDINGS
    return EXIT_OK


def _print_summary(analysis) -> None:
    print(f"LogSentry {__version__}")
    for st in analysis.stats:
        print(f"  {st.source}: {st.total_lines} lines, {st.parsed} parsed, "
              f"{st.ignored} ignored, {st.malformed} malformed")
    sev = analysis.by_severity()
    print("  findings: " + ", ".join(f"{v} {k}" for k, v in sev.items() if v) if analysis.findings
          else "  findings: none")
    for f in analysis.findings[:15]:
        who = f.ip or "multiple"
        print(f"  [{f.severity.value.upper():8}] {f.rule_id}  {who:<16} {f.title} ({f.count})")
    if len(analysis.findings) > 15:
        print(f"  ... {len(analysis.findings) - 15} more in the report")


if __name__ == "__main__":
    raise SystemExit(main())
