# SIEM Log Detection Engine

A lightweight, extensible threat detection engine written in Python.
Ingests Windows event logs (JSON), evaluates them against **Sigma-inspired YAML rules**, and maps every alert to the **MITRE ATT&CK** framework.

Built as a portfolio demonstration of detection engineering principles applied in real-world SIEM workflows.

---

## Features

| Capability | Detail |
|---|---|
| Log ingestion | Windows EVTX logs converted to JSON |
| Rule format | Sigma-like YAML — human-readable, version-controllable |
| Detection types | `pattern` (single-event) and `threshold` (sliding-window) |
| MITRE mapping | Every alert maps to a tactic, technique, and technique ID |
| Output formats | Coloured console, JSON report, CSV export |
| Reproducibility | Docker image — zero local dependencies |

---

## Detections

| Rule ID | Title | Event ID | Type | Severity | MITRE Technique |
|---|---|---|---|---|---|
| `bf-001` | Brute Force Login | 4625 | threshold | HIGH | T1110 |
| `ps-001` | Suspicious PowerShell (Script Block) | 4104 | pattern | HIGH | T1059.001 |
| `ps-002` | Suspicious PowerShell (Process Args) | 4688 | pattern | HIGH | T1059.001 |
| `al-001` | Account Lockout | 4740 | pattern | MEDIUM | T1110 |
| `lm-001` | Explicit Credential Use | 4648 | pattern | MEDIUM | T1550.002 |
| `pe-001` | User Added to Privileged Group | 4732 | pattern | HIGH | T1098 |
| `pe-002` | Suspicious Scheduled Task Creation | 4698 | pattern | MEDIUM | T1053.005 |
| `de-001` | Shadow Copy Deletion via LOLBins | 4688 | pattern | CRITICAL | T1490 |

---

## Quick Start

### Option 1 — Docker (zero dependencies)

```bash
git clone https://github.com/Hamza-I/siem-detection-engine.git
cd siem-detection-engine

docker build -t siem-engine .
docker run --rm siem-engine
```

To analyse your own logs:

```bash
docker run --rm \
  -v /path/to/your/logs:/app/custom_logs:ro \
  siem-engine --logs /app/custom_logs --rules /app/rules
```

### Option 2 — Python 3.8+

```bash
git clone https://github.com/Hamza-I/siem-detection-engine.git
cd siem-detection-engine

pip install -r requirements.txt
python main.py --demo
```

---

## Usage

```
usage: siem-engine [-h] [--logs PATH] [--rules DIR]
                   [--output {console,json,csv}]
                   [--severity LEVEL] [--demo] [--verbose] [--debug]

options:
  --logs PATH       Log file (.json) or directory of log files
  --rules DIR       Rules directory (default: ./rules)
  --output FORMAT   console | json | csv  (default: console)
  --severity LEVEL  Filter: informational | low | medium | high | critical
  --demo            Run with bundled sample logs
  --verbose         Show matched event details for each alert
  --debug           Enable debug-level logging
```

### Examples

```bash
# Demo with verbose event details
python main.py --demo --verbose

# Analyse a directory of logs, show only high+ severity
python main.py --logs /var/log/winlogs/ --severity high

# Export detections as JSON
python main.py --demo --output json > report.json

# Export as CSV for Excel/Splunk import
python main.py --demo --output csv > report.csv
```

---

## Sample Output

Running `python main.py --demo --verbose` produces output like:

```
======================================================================
  SIEM Detection Engine  |  Threat Detection Report
======================================================================
  Generated : 2024-01-15 10:30:00 UTC
  Events    : 21
  Rules     : 5
  Alerts    : 5
======================================================================

  [HIGH]  2 detection(s)
  ────────────────────────────────────────────────────────────────────

  ALERT: Brute Force Login Attempt
  Rule ID       : bf-001
  Description   : Detects 5 or more failed logon attempts from the same
                  source IP within a 5-minute window.
  MITRE ATT&CK  : Credential Access > Brute Force (T1110)
  Events        : 8
  Grouped by    : 192.168.1.50
  First Seen    : 2024-01-15T10:23:45.000000+00:00
  Last Seen     : 2024-01-15T10:25:26.000000+00:00

  ALERT: Suspicious PowerShell Script Block
  Rule ID       : ps-001
  Description   : PowerShell script block containing download cradle.
  MITRE ATT&CK  : Execution > Command and Scripting Interpreter: PowerShell (T1059.001)
  Events        : 2
  ...

  Summary
  ──────────────────────────────
  HIGH              2
  MEDIUM            3
```

---

## Writing Custom Rules

Drop a `.yaml` file into the `rules/` directory. No code changes required.

### Pattern rule — triggers on a single matching event

```yaml
title: "New Local User Account Created"
id: "ac-001"
description: "Detects creation of local user accounts, which may indicate persistence."
author: "Your Name"
status: stable

tags:
  - attack.persistence
  - attack.t1136.001

mitre:
  tactic: "Persistence"
  technique: "Create Account: Local Account"
  technique_id: "T1136.001"
  url: "https://attack.mitre.org/techniques/T1136/001/"

severity: medium
type: pattern

detection:
  event_id: 4720       # A user account was created
  # No patterns = match every event with this event_id

false_positives:
  - "IT helpdesk creating legitimate accounts"
references:
  - "https://attack.mitre.org/techniques/T1136/001/"
```

### Threshold rule — triggers on frequency within a time window

```yaml
title: "Kerberoasting — High-Volume TGS Requests"
id: "krb-001"
description: "Detects many Kerberos TGS requests in a short period (Kerberoasting)."
status: stable

tags:
  - attack.credential_access
  - attack.t1558.003

mitre:
  tactic: "Credential Access"
  technique: "Steal or Forge Kerberos Tickets: Kerberoasting"
  technique_id: "T1558.003"
  url: "https://attack.mitre.org/techniques/T1558/003/"

severity: high
type: threshold

detection:
  event_id: 4769           # A Kerberos service ticket was requested
  threshold:
    count: 10              # 10 or more requests ...
    timewindow: 60         # ... within 60 seconds
  groupby:
    - SubjectUserName      # from the same account
  patterns:
    TicketEncryptionType: "0x17"   # RC4 — used by Kerberoasting tools
```

### Pattern match formats

| Format | Example | Behaviour |
|---|---|---|
| `/regex/` | `/powershell\.exe$/` | Compiled regex, always case-insensitive |
| `glob*` | `admin*` | Shell-style wildcard, case-insensitive |
| `exact` | `administrator` | Case-insensitive equality |

A field accepting a **list** uses **OR** logic (any match triggers the field).
Multiple **fields** in `patterns` use **AND** logic (all must match).

---

## Log Format

The engine expects Windows event logs in the JSON format produced by common EVTX conversion tools.

### Converting EVTX files

```bash
# python-evtx
pip install python-evtx
evtxdump.py Security.evtx > security_events.json

# PowerShell (Windows)
Get-WinEvent -LogName Security | ConvertTo-Json -Depth 5 | Out-File security.json
```

### Expected JSON structure

```json
[
  {
    "Event": {
      "System": {
        "EventID": 4625,
        "TimeCreated": { "SystemTime": "2024-01-15T10:23:45.000000Z" },
        "Computer": "WIN-DC01.corp.local",
        "Channel": "Security"
      },
      "EventData": {
        "TargetUserName": "administrator",
        "IpAddress": "192.168.1.50",
        "LogonType": "3"
      }
    }
  }
]
```

See [`sample_logs/`](sample_logs/) for complete examples.

---

## Project Structure

```
siem-detection-engine/
├── engine/
│   ├── log_ingester.py     # EVTX JSON parser and field normaliser
│   ├── rule_engine.py      # Rule loader, evaluator, and Alert model
│   └── reporter.py         # Console / JSON / CSV output renderer
├── rules/
│   ├── brute_force.yaml
│   ├── suspicious_powershell_scriptblock.yaml
│   ├── suspicious_powershell_process.yaml
│   ├── account_lockout.yaml
│   ├── lateral_movement.yaml
│   ├── privilege_escalation.yaml
│   ├── suspicious_scheduled_task.yaml
│   └── shadow_copy_deletion.yaml
├── sample_logs/
│   ├── security_events.json    # Simulated Security channel (attack scenario)
│   └── powershell_events.json  # Simulated PowerShell/Operational channel
├── output/                 # Save JSON/CSV reports here (git-ignored)
├── main.py                 # CLI entry point
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

---

## MITRE ATT&CK Coverage

```
Credential Access
  └── T1110      Brute Force                              (bf-001, al-001)

Execution
  └── T1059.001  PowerShell                               (ps-001, ps-002)

Lateral Movement
  └── T1550.002  Pass the Hash                            (lm-001)

Privilege Escalation / Persistence
  ├── T1098      Account Manipulation                     (pe-001)
  └── T1053.005  Scheduled Task/Job: Scheduled Task       (pe-002)

Impact
  └── T1490      Inhibit System Recovery (shadow copies)  (de-001)
```

---

## Extending the Engine

1. **Add a rule** — create a `.yaml` file in `rules/` and re-run. Zero code changes.
2. **Add a new rule type** — implement `_apply_<type>` in `engine/rule_engine.py`.
3. **Add an output format** — add a method to `engine/reporter.py` and wire it into `main.py`.
4. **Ingest from a live source** — replace `LogIngester.load_file()` with a streaming reader (e.g. Kafka, Elasticsearch, Windows Event Forwarding).

---

## Dependencies

| Package | Purpose |
|---|---|
| `PyYAML` | Parse YAML detection rules |
| `colorama` | Cross-platform ANSI colour in the terminal |

Python standard library only beyond these two packages.

---

## References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Sigma — Generic Signature Format for SIEM](https://github.com/SigmaHQ/sigma)
- [Windows Security Event Log Reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/security-auditing-overview)
- [Threat Hunting with Windows Event Logs](https://www.sans.org/white-papers/windows-event-log-guide/)
