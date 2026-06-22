"""
ingestor.py — Lambda function. Receives EventBridge Config drift events, writes to S3.
"""
import boto3
import json
import os
import datetime
import uuid

s3 = boto3.client("s3")
S3_BUCKET = os.getenv("S3_DATA_LAKE_BUCKET", "YOUR_S3_BUCKET")
PREFIX = os.getenv("COMPLIANCE_SOURCE_PREFIX", "source=compliance-monitor")


def lambda_handler(event, context):
    print(f"[INGESTOR] Event received: {json.dumps(event)}")

    finding = {
        "config_rule": event.get("detail", {}).get("configRuleName", "unknown"),
        "resource_id": event.get("detail", {}).get("resourceId", "unknown"),
        "resource_type": event.get("detail", {}).get("resourceType", "unknown"),
        "compliance_type": event.get("detail", {}).get("newEvaluationResult", {}).get("complianceType", "NON_COMPLIANT"),
        "annotation": event.get("detail", {}).get("newEvaluationResult", {}).get("annotation", ""),
        "event_time": event.get("time", datetime.datetime.utcnow().isoformat())
    }

    key = f"{PREFIX}/year={datetime.datetime.utcnow().strftime('%Y')}/month={datetime.datetime.utcnow().strftime('%m')}/{uuid.uuid4()}.json"

    s3.put_object(
        Bucket=S3_BUCKET,
        Key=key,
        Body=json.dumps(finding),
        ContentType="application/json"
    )

    print(f"[INGESTOR] Written to s3://{S3_BUCKET}/{key}")
    return {"statusCode": 200, "body": f"Finding written: {key}"}
