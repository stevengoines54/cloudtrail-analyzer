# AWS CloudTrail Log Analyzer

This Python tool scans AWS CloudTrail logs and flags high-risk IAM actions. It categorizes findings into severity levels (CRITICAL, HIGH, MEDIUM, LOW) and outputs structured reports.

## Features
- Parses AWS CloudTrail logs in JSON format
- Detects risky IAM and service-level actions
- Assigns severity levels to findings
- Outputs:
  - JSON report (`cloudtrail_findings.json`)
  - Log file with timestamped findings (`cloudtrail_findings.log`)
- Modular and easy to extend for custom rules

## Usage
```bash
python cloudtrail_analyzer.py
