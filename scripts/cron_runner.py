"""
cron_runner.py — Scheduled compliance monitor pipeline runner.
Polls S3 for new compliance findings dropped by Lambda ingestor.
Fires every 6 hours via cron.
"""
import boto3
import json
import os
import datetime
import sys

sys.path.insert(0, os.path.join(os.path.expanduser("~"), "grc-compliance-monitor"))
from dotenv import load_dotenv
load_dotenv(dotenv_path=os.path.join(os.path.expanduser("~"), "grc-compliance-monitor", ".env"))

from monitor.monitor import run_monitor

s3 = boto3.client("s3", region_name=os.getenv("AWS_REGION", "us-east-1"))
S3_BUCKET = os.getenv("S3_DATA_LAKE_BUCKET")
PREFIX = os.getenv("COMPLIANCE_SOURCE_PREFIX", "source=compliance-monitor")


def fetch_recent_findings(hours_back: int = 7) -> list:
    cutoff = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=hours_back)
    findings = []
    paginator = s3.get_paginator("list_objects_v2")
    pages = paginator.paginate(Bucket=S3_BUCKET, Prefix=PREFIX)
    for page in pages:
        for obj in page.get("Contents", []):
            if obj["LastModified"].replace(tzinfo=datetime.timezone.utc) >= cutoff:
                body = s3.get_object(Bucket=S3_BUCKET, Key=obj["Key"])["Body"].read()
                try:
                    finding = json.loads(body)
                    findings.append(finding)
                except json.JSONDecodeError:
                    print(f"[WARN] Skipping malformed JSON: {obj['Key']}")
    return findings


if __name__ == "__main__":
    print(f"[CRON] Starting run at {datetime.datetime.now(datetime.UTC).isoformat()}")
    findings = fetch_recent_findings()
    if not findings:
        print("[CRON] No new findings in S3. Exiting.")
    else:
        print(f"[CRON] {len(findings)} findings fetched from S3.")
        run_monitor(findings, mock=False)
