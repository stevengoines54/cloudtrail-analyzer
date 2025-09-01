import os
import json
import gzip
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Tuple

# -------- Config --------
INPUT_DIR = Path("cloudtrail_logs")  # Folder with CloudTrail .json or .json.gz files
LOG_FILE = Path("cloudtrail_findings.log")
JSON_REPORT = Path("cloudtrail_findings.json")

# Allowed regions (tune if needed). Anything not in this list is flagged as MEDIUM (unusual region).
ALLOWED_REGIONS = {"us-east-1", "us-west-2", "us-east-2", "us-west-1"}

# -------- Detection rules (simple, transparent) --------
def get_severity(event: Dict[str, Any]) -> Tuple[str, str]:
    """
    Return (severity, reason) if the event is suspicious; otherwise ("", "").
    Rules are intentionally simple and auditable for interviews.
    """
    event_name = event.get("eventName", "")
    event_source = event.get("eventSource", "")
    user_id = event.get("userIdentity", {}) or {}
    user_type = user_id.get("type", "")
    is_root = user_type == "Root"
    region = event.get("awsRegion", "")

    # 1) Root account activity
    if is_root:
        return "CRITICAL", "Root user activity detected"

    # 2) CloudTrail tampering
    if event_source == "cloudtrail.amazonaws.com" and event_name in {"StopLogging", "DeleteTrail"}:
        return "CRITICAL", f"CloudTrail tampering: {event_name}"

    # 3) New access keys created
    if event_source == "iam.amazonaws.com" and event_name == "CreateAccessKey":
        return "HIGH", "New access key created"

    # 4) Console login failures
    if event_source == "signin.amazonaws.com" and event_name == "ConsoleLogin":
        # CloudTrail ConsoleLogin uses additional fields
        if event.get("errorMessage", "") == "Failed authentication":
            return "HIGH", "Console login failure"
        if event.get("responseElements", {}) == {"ConsoleLogin": "Failure"}:
            return "HIGH", "Console login failure"

    # 5) S3 policy/ACL changes
    if event_source == "s3.amazonaws.com" and event_name in {"PutBucketPolicy", "PutBucketAcl", "PutBucketPublicAccessBlock"}:
        return "HIGH", f"S3 bucket configuration change: {event_name}"

    # 6) Unusual regions
    if region and region not in ALLOWED_REGIONS:
        return "MEDIUM", f"Activity in unusual region: {region}"

    # 7) IAM role assumptions (common escalation path)
    if event_source == "sts.amazonaws.com" and event_name == "AssumeRole":
        return "MEDIUM", "AssumeRole activity"

    # 8) Default: not suspicious
    return "", ""


# -------- Helpers --------
def iter_events_from_file(path: Path):
    """
    Yield CloudTrail events from:
      - Plain JSON files containing {"Records": [...]}
      - Gzipped JSON (.json.gz) with the same structure
    """
    try:
        if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf-8") as f:
                doc = json.load(f)
        else:
            with open(path, "r", encoding="utf-8") as f:
                doc = json.load(f)
    except Exception as e:
        print(f"[!] Skipping unreadable file {path.name}: {e}")
        return

    records = doc.get("Records", [])
    if isinstance(records, list):
        for rec in records:
            yield rec


def log_finding(log_fp, ts: str, severity: str, reason: str, event: Dict[str, Any]):
    principal = event.get("userIdentity", {}).get("arn") or event.get("userIdentity", {}).get("principalId") or "UnknownPrincipal"
    region = event.get("awsRegion", "unknown-region")
    event_name = event.get("eventName", "UnknownEvent")
    msg = f"{ts} - [{severity}] {reason} | principal={principal} event={event_name} region={region}"
    print(msg)
    log_fp.write(msg + "\n")


def analyze() -> Dict[str, Any]:
    """
    Scan all files under INPUT_DIR, apply rules, write findings to a log,
    and return a report dict {findings: [...], summary: {...}}.
    """
    report = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "findings": [],   # list of dicts
        "summary": {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "TOTAL_EVENTS": 0,
            "FILES_SCANNED": 0,
        },
    }

    files = []
    if INPUT_DIR.exists():
        for p in INPUT_DIR.rglob("*"):
            if p.is_file() and (p.suffix in {".json"} or p.suffixes[-2:] == [".json", ".gz"]):
                files.append(p)

    with open(LOG_FILE, "a", encoding="utf-8") as log_fp:
        ts_run = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_fp.write(f"{ts_run} - [*] Starting CloudTrail analysis in {INPUT_DIR}\n")

        for f in files:
            report["summary"]["FILES_SCANNED"] += 1
            for event in iter_events_from_file(f):
                report["summary"]["TOTAL_EVENTS"] += 1
                sev, reason = get_severity(event)
                if not sev:
                    continue

                # Normalize event fields
                principal = event.get("userIdentity", {}).get("arn") or event.get("userIdentity", {}).get("principalId") or "UnknownPrincipal"
                region = event.get("awsRegion", "unknown-region")
                event_name = event.get("eventName", "UnknownEvent")
                event_time = event.get("eventTime", "")

                finding = {
                    "timestamp": event_time or datetime.utcnow().isoformat() + "Z",
                    "severity": sev,
                    "reason": reason,
                    "principal": principal,
                    "eventName": event_name,
                    "region": region,
                    "source": str(f.name),
                }
                report["findings"].append(finding)
                report["summary"][sev] += 1

                # Also stream to log file
                now_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                log_finding(log_fp, now_ts, sev, reason, event)

        ts_done = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_fp.write(f"{ts_done} - [*] Analysis complete. Files={report['summary']['FILES_SCANNED']} "
                     f"Events={report['summary']['TOTAL_EVENTS']} "
                     f"Critical={report['summary']['CRITICAL']} "
                     f"High={report['summary']['HIGH']} "
                     f"Medium={report['summary']['MEDIUM']}\n")

    # Write JSON report
    with open(JSON_REPORT, "w", encoding="utf-8") as jf:
        json.dump(report, jf, indent=2)

    return report


if __name__ == "__main__":
    print("[*] Scanning CloudTrail logs...")
    results = analyze()
    print("[*] Done.")
    print("Summary:", results["summary"])
    print(f"Report written to: {JSON_REPORT}")
    print(f"Log written to:    {LOG_FILE}")
