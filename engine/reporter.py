"""
reporter.py
-----------
Renders detection alerts in three formats:

  console  — coloured human-readable output (default)
  json     — machine-readable JSON report
  csv      — spreadsheet-friendly CSV

Colour support relies on colorama (optional).  If colorama is not
installed, output falls back to plain text automatically.
"""

import csv
import json
import sys
from datetime import datetime, timezone
from io import StringIO
from typing import TYPE_CHECKING, List

if TYPE_CHECKING:
    from engine.rule_engine import Alert

try:
    from colorama import Fore, Style, init as _colorama_init

    _colorama_init(autoreset=True)
    _HAS_COLOR = True
except ImportError:
    _HAS_COLOR = False


# ------------------------------------------------------------------ #
#  Colour helpers                                                       #
# ------------------------------------------------------------------ #

def _ansi(text: str, *codes: str) -> str:
    """Wrap *text* in ANSI codes when colour is available and stdout is a tty."""
    if not _HAS_COLOR or not sys.stdout.isatty():
        return text
    return "".join(codes) + text + Style.RESET_ALL


def _bold(text: str) -> str:
    return _ansi(text, Style.BRIGHT) if _HAS_COLOR else text


def _dim(text: str) -> str:
    return _ansi(text, Fore.WHITE) if _HAS_COLOR else text


_SEVERITY_FMT = {
    "critical": lambda t: _ansi(t, Fore.RED, Style.BRIGHT),
    "high":     lambda t: _ansi(t, Fore.RED),
    "medium":   lambda t: _ansi(t, Fore.YELLOW),
    "low":      lambda t: _ansi(t, Fore.CYAN),
    "informational": lambda t: _ansi(t, Fore.WHITE),
}

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]


# ------------------------------------------------------------------ #
#  Reporter                                                             #
# ------------------------------------------------------------------ #

class Reporter:
    """Formats and outputs detection alerts."""

    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose

    # ---------------------------------------------------------------- #
    #  Public output methods                                             #
    # ---------------------------------------------------------------- #

    def print_console(
        self,
        alerts: List["Alert"],
        total_events: int,
        rules_count: int,
    ) -> None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        print()
        print(_bold("=" * 70))
        print(_bold("  SIEM Detection Engine  |  Threat Detection Report"))
        print(_bold("=" * 70))
        print(f"  Generated : {now} UTC")
        print(f"  Events    : {total_events:,}")
        print(f"  Rules     : {rules_count}")
        print(f"  Alerts    : {len(alerts)}")
        print(_bold("=" * 70))

        if not alerts:
            msg = "\n  [+] No threats detected - logs are clean.\n"
            print(_ansi(msg, Fore.GREEN) if _HAS_COLOR else msg)
            return

        # Group alerts by severity for ordered display
        grouped: dict = {}
        for alert in alerts:
            grouped.setdefault(alert.severity, []).append(alert)

        for sev in _SEVERITY_ORDER:
            if sev not in grouped:
                continue
            fmt = _SEVERITY_FMT.get(sev, lambda t: t)
            count = len(grouped[sev])
            print(f"\n  {fmt(f'[{sev.upper()}]')}  {count} detection(s)")
            print(_dim("  " + "-" * 68))
            for alert in grouped[sev]:
                self._print_alert(alert, fmt)

        # Summary table
        print()
        print(_bold("  Summary"))
        print(_bold("  " + "-" * 30))
        for sev in _SEVERITY_ORDER:
            if sev in grouped:
                fmt = _SEVERITY_FMT.get(sev, lambda t: t)
                print(f"  {fmt(sev.upper().ljust(16))}  {len(grouped[sev])}")
        print()

    def to_json(self, alerts: List["Alert"], total_events: int) -> str:
        report = {
            "metadata": {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "total_events_processed": total_events,
                "total_alerts": len(alerts),
            },
            "alerts": [a.to_dict() for a in alerts],
        }
        return json.dumps(report, indent=2, default=str)

    def to_csv(self, alerts: List["Alert"]) -> str:
        buf = StringIO()
        fieldnames = [
            "rule_id", "title", "severity", "event_count",
            "first_seen", "last_seen", "matched_value",
            "mitre_tactic", "mitre_technique", "mitre_technique_id",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for a in alerts:
            writer.writerow({
                "rule_id":            a.rule_id,
                "title":              a.title,
                "severity":           a.severity,
                "event_count":        a.event_count,
                "first_seen":         a.first_seen,
                "last_seen":          a.last_seen,
                "matched_value":      a.matched_value,
                "mitre_tactic":       a.mitre.get("tactic", ""),
                "mitre_technique":    a.mitre.get("technique", ""),
                "mitre_technique_id": a.mitre.get("technique_id", ""),
            })
        return buf.getvalue()

    # ---------------------------------------------------------------- #
    #  Private helpers                                                   #
    # ---------------------------------------------------------------- #

    def _print_alert(self, alert: "Alert", fmt_fn) -> None:
        print()
        print(f"  {_bold('ALERT:')} {alert.title}")
        print(f"  {'Rule ID':<14}: {alert.rule_id}")
        print(f"  {'Description':<14}: {alert.description}")

        if alert.mitre:
            tactic = alert.mitre.get("tactic", "")
            technique = alert.mitre.get("technique", "")
            tid = alert.mitre.get("technique_id", "")
            url = alert.mitre.get("url", "")
            mitre_line = f"{tactic} > {technique} ({tid})"
            if url:
                mitre_line += f"  {url}"
            print(f"  {'MITRE ATT&CK':<14}: {_bold(mitre_line)}")

        print(f"  {'Events':<14}: {alert.event_count}")
        if alert.matched_value:
            print(f"  {'Grouped by':<14}: {alert.matched_value}")
        print(f"  {'First Seen':<14}: {alert.first_seen}")
        print(f"  {'Last Seen':<14}: {alert.last_seen}")

        if alert.tags:
            print(f"  {'Tags':<14}: {', '.join(alert.tags)}")

        if alert.false_positives:
            fp_str = "; ".join(alert.false_positives)
            print(f"  {'False +ves':<14}: {fp_str}")

        if self.verbose and alert.events:
            print(f"  {'Matched':<14}:")
            for i, event in enumerate(alert.events[:5]):
                ts = event.get("timestamp", "unknown")
                eid = event.get("event_id", "?")
                computer = event.get("computer", "?")
                extra_parts = []
                ip = event.get("IpAddress", "")
                if ip and ip not in ("-", ""):
                    extra_parts.append(f"src={ip}")
                user = event.get("TargetUserName", "") or event.get("SubjectUserName", "")
                if user and user not in ("-", ""):
                    extra_parts.append(f"user={user}")
                extra = f"  {' '.join(extra_parts)}" if extra_parts else ""
                print(f"    [{i + 1}] {ts}  EID:{eid}  {computer}{extra}")
            remaining = len(alert.events) - 5
            if remaining > 0:
                print(f"    ... and {remaining} more event(s)")
