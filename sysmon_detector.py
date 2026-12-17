"""
Sysmon Suspicious Activity Detector (v3)
Reads a Sysmon CSV and checks three event types:
  EventID 1  = process created
  EventID 3  = network connection
  EventID 11 = file created
It prints alerts, saves alerts_report.csv, and shows a summary.

Usage:  python sysmon_detector.py sysmon_sample.csv
"""
import csv
import re
import sys
from collections import Counter

OFFICE_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
BROWSERS = {"firefox.exe", "chrome.exe", "msedge.exe"}
SCRIPT_TOOLS = {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "rundll32.exe", "regsvr32.exe"}
DOWNLOAD_TOOLS = {"certutil.exe", "bitsadmin.exe", "curl.exe"}
CRACKING_TOOLS = {"hashcat.exe", "john.exe", "hydra.exe"}
RECON_COMMANDS = ["whoami", "net user", "net localgroup", "ipconfig /all",
                  "systeminfo", "nltest"]
RISKY_FOLDERS = ["\\appdata\\local\\temp\\", "\\downloads\\", "\\users\\public\\"]
ALLOWLIST = ["\\appdata\\local\\microsoft\\teams\\"]   # normal programs
BAD_PORTS = {4444, 1337, 31337, 5555}                  # common attacker ports
BURST_LIMIT = 50                                       # file writes per minute
DOUBLE_EXTENSION = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.(html?|exe|js|vbs|scr|lnk)\b")


def file_name(path):
    """Get the file name from a Windows path, in lower case."""
    return path.replace("\\", "/").split("/")[-1].lower()


def in_risky_folder(path):
    return any(f in path.lower() for f in RISKY_FOLDERS)


def load_events(path):
    """Read every row of the CSV."""
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


# ---------- EventID 1: process created ----------
def check_process(row):
    findings = []
    parent = file_name(row["ParentImage"])
    child = file_name(row["Image"])
    image = row["Image"].lower()
    command = row["CommandLine"].lower()

    if parent in OFFICE_APPS and child in SCRIPT_TOOLS:
        findings.append(("HIGH", f"{parent} started {child}", "T1204.002 / T1059"))

    if child == "powershell.exe" and ("-enc" in command or "-encodedcommand" in command):
        findings.append(("HIGH", "Encoded PowerShell command", "T1059.001 / T1027"))

    if child in DOWNLOAD_TOOLS and "http" in command:
        findings.append(("HIGH", f"{child} used to download a file", "T1105"))

    if image.endswith(".exe") and in_risky_folder(image):
        if not any(a in image for a in ALLOWLIST):
            findings.append(("MEDIUM", "Program running from a user folder", "T1204 / T1036"))

    if any(c in command for c in RECON_COMMANDS):
        if in_risky_folder(row["ParentImage"]) or parent == "update.exe":
            findings.append(("MEDIUM", "Recon command from a suspicious parent", "T1033 / T1087 / T1016"))

    if "schtasks" in command and "/create" in command:
        findings.append(("HIGH", "Scheduled task created (persistence)", "T1053.005"))
    if "reg add" in command and "\\run" in command:
        findings.append(("HIGH", "Run key added (persistence)", "T1547.001"))

    # Rule 7: password cracking (wordlist like rockyou, or a cracking tool)
    if "rockyou" in command or child in CRACKING_TOOLS:
        findings.append(("HIGH", "Password cracking activity", "T1110.002"))

    # Rule 8: file with a fake double extension, like Invoice.pdf.html
    if DOUBLE_EXTENSION.search(command):
        findings.append(("HIGH", "Double file extension (disguised file)", "T1036.007"))

    # Rule 9: browser opening an HTML file from Downloads (HTML smuggling)
    if parent not in BROWSERS and child in BROWSERS and ".html" in command and "\\downloads\\" in command:
        findings.append(("MEDIUM", "Browser opened a downloaded HTML file", "T1027.006"))

    return findings


# ---------- EventID 3: network connection ----------
def check_network(row):
    findings = []
    match = re.search(r"DestinationIp=(\S+)\s+DestinationPort=(\d+)", row["Extra"])
    if match:
        ip, port = match.group(1), int(match.group(2))
        if port in BAD_PORTS:
            findings.append(("HIGH", f"{file_name(row['Image'])} connected to {ip}:{port} (attacker port)",
                             "T1571 / T1095"))

        if file_name(row["Image"]) in {"python.exe", "powershell.exe", "cmd.exe"}:
            findings.append(("MEDIUM", f"{file_name(row['Image'])} made a network connection to {ip}:{port}",
                             "T1071"))
    return findings


# ---------- EventID 11: file created ----------
def check_files(events):
    """Find executables created in user folders, and bursts of file writes."""
    alerts = []
    per_minute = Counter()
    first_seen = {}
    for row in events:
        if row["EventID"] != "11":
            continue
        target = row["Extra"].replace("TargetFilename=", "")
        if target.lower().endswith((".exe", ".dll", ".scr")) and in_risky_folder(target):
            alerts.append([row["UtcTime"], "11", "MEDIUM",
                           f"Executable created in a user folder: {target}", "T1204.002",
                           row["User"], row["Extra"]])
        key = (target, row["UtcTime"][:16])          # same file, same minute
        per_minute[key] += 1
        first_seen.setdefault(key, row)
    for (target, minute), count in per_minute.items():
        if count >= BURST_LIMIT:
            row = first_seen[(target, minute)]
            alerts.append([row["UtcTime"], "11", "MEDIUM",
                           f"{count} writes to {target} in one minute (possible cracking or brute force)",
                           "T1110", row["User"], row["Extra"]])
    return alerts


def main():
    if len(sys.argv) != 2:
        print("Usage: python sysmon_detector.py <csv file>")
        return
    events = load_events(sys.argv[1])
    counts_by_type = Counter(e["EventID"] for e in events)
    print(f"Checked {len(events)} events: {dict(counts_by_type)}\n")

    alerts = []
    for row in events:
        if row["EventID"] == "1":
            found = check_process(row)
        elif row["EventID"] == "3":
            found = check_network(row)
        else:
            found = []
        for severity, reason, mitre in found:
            alerts.append([row["UtcTime"], row["EventID"], severity, reason, mitre,
                           row["User"], row["CommandLine"] or row["Extra"]])
    alerts += check_files(events)
    alerts.sort(key=lambda a: a[0])

    for a in alerts:
        print(f"[{a[2]}] {a[0]}  (EventID {a[1]})  user={a[5]}")
        print(f"        {a[3]}  (MITRE {a[4]})")
        print(f"        detail: {a[6]}\n")

    with open("alerts_report.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["time", "event_id", "severity", "reason", "mitre", "user", "detail"])
        w.writerows(alerts)

    counts = Counter(a[2] for a in alerts)
    print("---- Summary ----")
    print(f"Total alerts: {len(alerts)}  (HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']})")
    print("Report saved to alerts_report.csv")


if __name__ == "__main__":
    main()
