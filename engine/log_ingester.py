"""
log_ingester.py
---------------
Parses and normalises Windows event logs from JSON files.

Supports the nested Event > System / EventData structure produced by
common EVTX-to-JSON conversion tools:
  - evtx_dump   (https://github.com/0xrawsec/golang-evtx)
  - python-evtx (https://github.com/williballenthin/python-evtx)
  - PowerShell: Get-WinEvent | ConvertTo-Json
"""

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List


class LogIngester:
    """Loads Windows event log JSON files and normalises each event to a
    flat dictionary for use by the rule engine."""

    def __init__(self) -> None:
        self.total_events: int = 0

    # ------------------------------------------------------------------ #
    #  Public API                                                           #
    # ------------------------------------------------------------------ #

    def load_file(self, filepath: str) -> List[Dict[str, Any]]:
        """Load and normalise events from a single JSON file."""
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {filepath}")

        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)

        if isinstance(data, list):
            raw_events = data
        elif isinstance(data, dict):
            # Support both a bare event object and {"Events": [...]}
            raw_events = data.get("Events", [data])
        else:
            raise ValueError(f"Unexpected JSON structure in {filepath}")

        normalised = [self._normalise(e) for e in raw_events]
        self.total_events += len(normalised)
        return normalised

    def load_directory(self, dirpath: str) -> List[Dict[str, Any]]:
        """Load every *.json file in a directory and return a
        chronologically sorted list of normalised events."""
        path = Path(dirpath)
        if not path.is_dir():
            raise NotADirectoryError(f"Not a directory: {dirpath}")

        json_files = sorted(path.glob("*.json"))
        if not json_files:
            print(f"  [!] Warning: no JSON files found in {dirpath}", file=sys.stderr)
            return []

        all_events: List[Dict[str, Any]] = []
        for jf in json_files:
            print(f"  [+] Ingesting: {jf.name}", file=sys.stderr)
            all_events.extend(self.load_file(str(jf)))

        all_events.sort(key=lambda e: e.get("timestamp", ""))
        return all_events

    # ------------------------------------------------------------------ #
    #  Internal helpers                                                     #
    # ------------------------------------------------------------------ #

    def _normalise(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Flatten the nested Windows event structure into a single dict.

        After normalisation every event contains at minimum:
            event_id, timestamp, computer, channel, provider, level
        All EventData key/value pairs are merged directly into the dict.
        """
        if "Event" in event:
            system = event["Event"].get("System", {})
            event_data = event["Event"].get("EventData", {})
        else:
            system = event.get("System", {})
            event_data = event.get("EventData", {})

        # Provider can be a nested dict or a plain string
        provider_raw = system.get("Provider", {})
        provider_name = (
            provider_raw.get("Name", "Unknown")
            if isinstance(provider_raw, dict)
            else str(provider_raw)
        )

        # TimeCreated can be nested {"SystemTime": "..."} or a plain string
        time_created = system.get("TimeCreated", "")
        raw_ts = (
            time_created.get("SystemTime", "")
            if isinstance(time_created, dict)
            else str(time_created)
        )

        normalised: Dict[str, Any] = {
            "event_id": int(system.get("EventID", 0)),
            "timestamp": self._normalise_timestamp(raw_ts),
            "computer": system.get("Computer", "Unknown"),
            "channel": system.get("Channel", "Unknown"),
            "provider": provider_name,
            "level": int(system.get("Level", 0)),
            "_raw": event,
        }

        # Merge EventData fields (skip None values → empty string)
        if isinstance(event_data, dict):
            for key, value in event_data.items():
                if key not in normalised:
                    normalised[key] = value if value is not None else ""

        return normalised

    @staticmethod
    def _normalise_timestamp(ts_str: str) -> str:
        """Convert a Windows event log timestamp to ISO 8601 with
        microsecond precision (Python datetime max resolution).

        Windows uses 100-nanosecond ticks (7 decimal places); we truncate
        to 6 decimal places and replace trailing Z with +00:00.
        """
        if not ts_str:
            return ""
        ts = re.sub(r"(\.\d{6})\d+", r"\1", ts_str)
        ts = ts.replace("Z", "+00:00")
        return ts
