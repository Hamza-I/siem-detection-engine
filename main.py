#!/usr/bin/env python3
"""
SIEM Log Detection Engine
=========================
A Python-based threat detection tool that ingests Windows event logs
(JSON format) and evaluates them against Sigma-inspired YAML detection
rules, mapping every alert to the MITRE ATT&CK framework.

Usage
-----
  python main.py --demo                          # quickstart with sample logs
  python main.py --logs sample_logs/ --rules rules/
  python main.py --logs /path/to/logs --output json > report.json
  python main.py --demo --severity high --verbose

See README.md for full documentation.
"""

import argparse
import logging
import sys
from pathlib import Path

from engine.log_ingester import LogIngester
from engine.reporter import Reporter
from engine.rule_engine import RuleEngine

BANNER = """
  +---------------------------------------------------------+
  |        SIEM Log Detection Engine                        |
  |        Sigma-like Rules  |  MITRE ATT&CK Mapped         |
  +---------------------------------------------------------+
"""

SEVERITY_LEVELS = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="siem-engine",
        description="Detect threats in Windows event logs using YAML rules.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python main.py --demo
  python main.py --logs sample_logs/ --rules rules/ --verbose
  python main.py --logs /var/log/evtx_json/ --output json > report.json
  python main.py --demo --severity high --output csv
        """,
    )

    parser.add_argument(
        "--logs", "-l",
        metavar="PATH",
        help="Path to a .json log file or a directory of .json log files.",
    )
    parser.add_argument(
        "--rules", "-r",
        metavar="DIR",
        default="rules",
        help="Directory containing YAML detection rules. (default: ./rules)",
    )
    parser.add_argument(
        "--output", "-o",
        choices=["console", "json", "csv"],
        default="console",
        help="Output format. (default: console)",
    )
    parser.add_argument(
        "--severity", "-s",
        choices=list(SEVERITY_LEVELS.keys()),
        metavar="LEVEL",
        help=(
            "Only show alerts at or above this severity level. "
            "Choices: informational, low, medium, high, critical."
        ),
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run with the bundled sample logs in ./sample_logs/.",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print individual matched events for each alert.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug logging (rule load errors, timestamp parse issues).",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    # Configure logging
    log_level = logging.DEBUG if args.debug else logging.WARNING
    logging.basicConfig(format="[%(levelname)s] %(name)s: %(message)s", level=log_level)

    # Print banner for console output
    if args.output == "console":
        print(BANNER)

    # ------------------------------------------------------------------ #
    #  Determine log source                                                #
    # ------------------------------------------------------------------ #
    if args.demo:
        log_path = "sample_logs"
        if args.output == "console":
            print("  [*] Demo mode - using bundled sample logs\n")
    elif args.logs:
        log_path = args.logs
    else:
        parser.error(
            "Specify --logs PATH to analyse your own logs, or use --demo "
            "to run with the bundled sample data."
        )
        return  # unreachable; satisfies type checkers

    # ------------------------------------------------------------------ #
    #  Load events                                                         #
    # ------------------------------------------------------------------ #
    ingester = LogIngester()
    path = Path(log_path)

    try:
        if path.is_dir():
            events = ingester.load_directory(str(path))
        elif path.is_file():
            events = ingester.load_file(str(path))
        else:
            print(f"[ERROR] Log path not found: {log_path}", file=sys.stderr)
            sys.exit(1)
    except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)

    if not events:
        print("[WARN] No events loaded - check that your JSON files are valid.", file=sys.stderr)
        sys.exit(0)

    if args.output == "console":
        print(f"  [*] Loaded {len(events):,} event(s)\n")

    # ------------------------------------------------------------------ #
    #  Load rules and run detections                                       #
    # ------------------------------------------------------------------ #
    try:
        engine = RuleEngine(args.rules)
    except FileNotFoundError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)

    if args.output == "console":
        print(f"  [*] Loaded {len(engine.rules)} detection rule(s)")
        print(f"  [*] Running detections ...\n")

    alerts = engine.run(events)

    # ------------------------------------------------------------------ #
    #  Severity filter                                                     #
    # ------------------------------------------------------------------ #
    if args.severity:
        min_level = SEVERITY_LEVELS[args.severity]
        alerts = [
            a for a in alerts
            if SEVERITY_LEVELS.get(a.severity, 0) >= min_level
        ]

    # ------------------------------------------------------------------ #
    #  Output                                                              #
    # ------------------------------------------------------------------ #
    reporter = Reporter(verbose=args.verbose)

    if args.output == "json":
        print(reporter.to_json(alerts, ingester.total_events))
    elif args.output == "csv":
        print(reporter.to_csv(alerts))
    else:
        reporter.print_console(alerts, ingester.total_events, len(engine.rules))


if __name__ == "__main__":
    main()
