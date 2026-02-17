"""
rule_engine.py
--------------
Loads Sigma-inspired YAML detection rules and evaluates them against
a list of normalised Windows event log entries.

Supported rule types
--------------------
  pattern   : Fires once per event that matches all field/value patterns.
  threshold : Fires when N matching events occur within a sliding time
              window, optionally grouped by one or more fields.

Pattern formats (per field value)
----------------------------------
  /regex/   - Regular expression; always case-insensitive.
  glob*     - Shell-style wildcard converted to regex.
  exact     - Case-insensitive exact string match.

A field may map to a list of patterns — any match in the list satisfies
that field (OR within list, AND across fields).
"""

import logging
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

logger = logging.getLogger(__name__)

SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]


# ------------------------------------------------------------------ #
#  Alert                                                                #
# ------------------------------------------------------------------ #

class Alert:
    """A triggered detection alert produced by the rule engine."""

    def __init__(
        self,
        rule: Dict[str, Any],
        events: List[Dict[str, Any]],
        matched_value: str = "",
    ) -> None:
        self.rule_id: str = rule.get("id", "unknown")
        self.title: str = rule.get("title", "Unknown Alert")
        self.description: str = rule.get("description", "")
        self.severity: str = rule.get("severity", "medium").lower()
        self.mitre: Dict[str, str] = rule.get("mitre", {})
        self.tags: List[str] = rule.get("tags", [])
        self.false_positives: List[str] = rule.get("false_positives", [])
        self.references: List[str] = rule.get("references", [])
        self.matched_value: str = matched_value
        self.events: List[Dict[str, Any]] = events
        self.event_count: int = len(events)
        self.first_seen: str = events[0].get("timestamp", "") if events else ""
        self.last_seen: str = events[-1].get("timestamp", "") if events else ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "mitre": self.mitre,
            "matched_value": self.matched_value,
            "event_count": self.event_count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "tags": self.tags,
            "false_positives": self.false_positives,
            "references": self.references,
        }


# ------------------------------------------------------------------ #
#  RuleEngine                                                           #
# ------------------------------------------------------------------ #

class RuleEngine:
    """Loads rules from a directory and evaluates them against events."""

    def __init__(self, rules_dir: str) -> None:
        self.rules: List[Dict[str, Any]] = []
        self.alerts: List[Alert] = []
        self._load_rules(rules_dir)

    # ---------------------------------------------------------------- #
    #  Public API                                                        #
    # ---------------------------------------------------------------- #

    def run(self, events: List[Dict[str, Any]]) -> List[Alert]:
        """Evaluate all loaded rules against *events*.

        Returns a list of Alert objects sorted by severity (highest first).
        """
        self.alerts = []

        for rule in self.rules:
            rule_type = rule.get("type", "pattern")
            try:
                if rule_type == "threshold":
                    new = self._apply_threshold(rule, events)
                elif rule_type == "pattern":
                    new = self._apply_pattern(rule, events)
                else:
                    logger.warning(
                        "Unknown rule type '%s' in rule %s",
                        rule_type,
                        rule.get("id", "?"),
                    )
                    continue
                self.alerts.extend(new)
            except Exception:  # pylint: disable=broad-except
                logger.exception("Error applying rule %s", rule.get("id", "?"))

        self.alerts.sort(
            key=lambda a: SEVERITY_ORDER.index(a.severity)
            if a.severity in SEVERITY_ORDER
            else 0,
            reverse=True,
        )
        return self.alerts

    # ---------------------------------------------------------------- #
    #  Rule loading                                                      #
    # ---------------------------------------------------------------- #

    def _load_rules(self, rules_dir: str) -> None:
        path = Path(rules_dir)
        if not path.exists():
            raise FileNotFoundError(f"Rules directory not found: {rules_dir}")

        rule_files = sorted(path.glob("*.yaml")) + sorted(path.glob("*.yml"))
        if not rule_files:
            logger.warning("No YAML rule files found in %s", rules_dir)
            return

        for rf in rule_files:
            try:
                with open(rf, "r", encoding="utf-8") as fh:
                    rule = yaml.safe_load(fh)
                if rule and isinstance(rule, dict):
                    rule["_source_file"] = rf.name
                    self.rules.append(rule)
            except yaml.YAMLError as exc:
                logger.error("YAML parse error in %s: %s", rf.name, exc)
            except OSError as exc:
                logger.error("Cannot read %s: %s", rf.name, exc)

    # ---------------------------------------------------------------- #
    #  Rule evaluation                                                   #
    # ---------------------------------------------------------------- #

    def _filter_by_event_id(
        self, rule: Dict, events: List[Dict]
    ) -> List[Dict]:
        detection = rule.get("detection", {})
        target = detection.get("event_id")
        if target is None:
            return events
        if isinstance(target, list):
            target_set = {int(x) for x in target}
            return [e for e in events if e.get("event_id") in target_set]
        return [e for e in events if e.get("event_id") == int(target)]

    def _apply_pattern(
        self, rule: Dict, events: List[Dict]
    ) -> List[Alert]:
        """Emit one alert per event that satisfies all field patterns."""
        detection = rule.get("detection", {})
        patterns = detection.get("patterns", {})
        candidates = self._filter_by_event_id(rule, events)

        alerts = []
        for event in candidates:
            if not patterns or self._event_matches(event, patterns):
                alerts.append(Alert(rule, [event]))
        return alerts

    def _apply_threshold(
        self, rule: Dict, events: List[Dict]
    ) -> List[Alert]:
        """Emit one alert per group that crosses the count threshold
        within the specified time window."""
        detection = rule.get("detection", {})
        threshold_cfg = detection.get("threshold", {})
        count_limit = int(threshold_cfg.get("count", 5))
        window_secs = int(threshold_cfg.get("timewindow", 300))
        groupby_fields: List[str] = detection.get("groupby", [])
        extra_patterns = detection.get("patterns", {})

        candidates = self._filter_by_event_id(rule, events)
        if extra_patterns:
            candidates = [
                e for e in candidates if self._event_matches(e, extra_patterns)
            ]
        if not candidates:
            return []

        # Group events by the configured field(s)
        groups: Dict[str, List[Dict]] = defaultdict(list)
        for event in candidates:
            if groupby_fields:
                key = " | ".join(
                    str(event.get(f, "N/A")) for f in groupby_fields
                )
            else:
                key = "__all__"
            groups[key].append(event)

        alerts: List[Alert] = []
        alerted_keys: set = set()

        for group_key, group_events in groups.items():
            if group_key in alerted_keys:
                continue
            sorted_evts = sorted(
                group_events, key=lambda e: e.get("timestamp", "")
            )
            for i, anchor in enumerate(sorted_evts):
                window = self._events_in_window(
                    sorted_evts[i:], anchor.get("timestamp", ""), window_secs
                )
                if len(window) >= count_limit:
                    alerts.append(Alert(rule, window, matched_value=group_key))
                    alerted_keys.add(group_key)
                    break

        return alerts

    # ---------------------------------------------------------------- #
    #  Pattern matching helpers                                          #
    # ---------------------------------------------------------------- #

    def _event_matches(
        self, event: Dict[str, Any], patterns: Dict[str, Any]
    ) -> bool:
        """Return True only when ALL field patterns are satisfied.

        Within a single field, a list of patterns is evaluated as OR.
        Across fields the conditions are AND.
        """
        for field, pattern_or_list in patterns.items():
            value = str(event.get(field, "") or "")
            if isinstance(pattern_or_list, list):
                if not any(self._match(value, str(p)) for p in pattern_or_list):
                    return False
            else:
                if not self._match(value, str(pattern_or_list)):
                    return False
        return True

    @staticmethod
    def _match(value: str, pattern: str) -> bool:
        """Match *value* against *pattern*.

        /regex/  — compiled with re.IGNORECASE
        glob*    — wildcard (* → .*), matched with re.IGNORECASE
        exact    — str.lower() comparison
        """
        if pattern.startswith("/") and pattern.endswith("/") and len(pattern) > 2:
            try:
                return bool(re.search(pattern[1:-1], value, re.IGNORECASE))
            except re.error:
                return False
        if "*" in pattern:
            regex = re.escape(pattern).replace(r"\*", ".*")
            return bool(re.fullmatch(regex, value, re.IGNORECASE))
        return value.lower() == pattern.lower()

    # ---------------------------------------------------------------- #
    #  Time-window helper                                                #
    # ---------------------------------------------------------------- #

    def _events_in_window(
        self,
        events: List[Dict[str, Any]],
        start_ts: str,
        window_secs: int,
    ) -> List[Dict[str, Any]]:
        """Return events whose timestamps fall in [start, start + window]."""
        start = self._parse_ts(start_ts)
        if start is None:
            return events
        end = start + timedelta(seconds=window_secs)
        result = []
        for event in events:
            t = self._parse_ts(event.get("timestamp", ""))
            if t and start <= t <= end:
                result.append(event)
        return result

    @staticmethod
    def _parse_ts(ts_str: str) -> Optional[datetime]:
        if not ts_str:
            return None
        try:
            return datetime.fromisoformat(ts_str)
        except ValueError:
            return None
