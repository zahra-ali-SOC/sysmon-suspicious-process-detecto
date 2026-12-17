# Sysmon Suspicious Activity Detector

A small Python tool that reads Sysmon logs (CSV) and flags suspicious activity. It checks process, network and file events, prints alerts with a severity, maps each one to MITRE ATT&CK, and saves a report.

> **Note:** The sample data (`sysmon_sample.csv`) is a **lab simulation** that I created. It is not from a real company or a real attack.

## What it detects

The tool reads three Sysmon event types:

| Sysmon Event ID | Meaning |
|---|---|
| 1 | Process created |
| 3 | Network connection |
| 11 | File created |

### Detection rules

| # | Rule | Severity | MITRE ATT&CK |
|---|---|---|---|
| 1 | Office app (Word, Excel...) starts a shell or script tool | HIGH | T1204.002 / T1059 |
| 2 | Encoded PowerShell command | HIGH | T1059.001 / T1027 |
| 3 | `certutil`, `bitsadmin` or `curl` used to download a file | HIGH | T1105 |
| 4 | Program running from a user folder (Temp, Downloads, Public) | MEDIUM | T1204 / T1036 |
| 5 | Recon commands from a suspicious parent (`whoami`, `net user`...) | MEDIUM | T1033 / T1087 / T1016 |
| 6 | Persistence: scheduled task or Run key created | HIGH | T1053.005 / T1547.001 |
| 7 | Password cracking (wordlist such as rockyou, or a cracking tool) | HIGH | T1110.002 |
| 8 | Disguised file with a double extension (`Invoice.pdf.html`) | HIGH | T1036.007 |
| 9 | Browser opens a downloaded HTML file (HTML smuggling) | MEDIUM | T1027.006 |
| 10 | Connection to a known attacker port (for example 4444) | HIGH | T1571 / T1095 |
| 11 | Scripting tool (python, powershell, cmd) makes a network connection | MEDIUM | T1071 |
| 12 | Executable created in a user folder | MEDIUM | T1204.002 |
| 13 | 50 or more writes to the same file in one minute | MEDIUM | T1110 |

Rule 11 is the rule I added myself after the first version.

## How to run it

```bash
python3 sysmon_detector.py sysmon_sample.csv
```

The script prints each alert and saves `alerts_report.csv`. It needs only Python 3, with no extra libraries.

## Example result

On the sample file (422 events), the tool finds **8 alerts (3 HIGH, 5 MEDIUM)** and reconstructs this attack story:

1. Firefox opens
