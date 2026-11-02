"""
monitor.py — Core compliance monitor pipeline.
Wraps findings in <compliance_context> XML, invokes Bedrock, parses recommendations.
ThreadPoolExecutor for concurrent inference.
"""
import boto3
import json
import os
import re
import sqlite3
import uuid
import datetime
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import sys
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=REPO_ROOT / ".env")

sys.path.insert(0, str(REPO_ROOT))
from scripts.init_db import migrate_finding_key

AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
BEDROCK_MODEL_ID = os.getenv("BEDROCK_MODEL_ID", "us.anthropic.claude-sonnet-4-6")
SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN")
DB_PATH = REPO_ROOT / "db" / "compliance_findings.db"

bedrock = boto3.client("bedrock-runtime", region_name=AWS_REGION)
sns = boto3.client("sns", region_name=AWS_REGION)


def _sanitize_input(text: str) -> str:
    """Strip common prompt injection patterns from raw finding text."""
    patterns = [
        r"ignore previous instructions",
        r"disregard.*instructions",
        r"you are now",
        r"act as",
        r"jailbreak",
    ]
    for p in patterns:
        text = re.sub(p, "[REDACTED]", text, flags=re.IGNORECASE)
    return text


def _build_prompt(finding: dict) -> str:
    """Wrap finding in <compliance_context> XML to isolate from prompt injection."""
    sanitized = _sanitize_input(json.dumps(finding))
    return f"""You are a PCI DSS compliance analyst. Analyze the following AWS Config finding and provide a risk narrative.

<compliance_context>
{sanitized}
</compliance_context>

Respond in this exact format:
RISK_LEVEL: [CRITICAL|HIGH|MEDIUM|LOW]
NARRATIVE: [2-3 sentence risk narrative suitable for QSA audit package]
RECOMMENDATION: [Specific remediation action]"""


def _parse_recommendation(response_text: str) -> dict:
    """
    Extract structured fields from Bedrock response via regex.
    RISK_LEVEL is anchored to the start of a line (re.MULTILINE) so a stray
    "RISK_LEVEL: CRITICAL"-shaped phrase embedded later in free-form
    NARRATIVE/RECOMMENDATION text (e.g. "...this would not be a
    RISK_LEVEL: CRITICAL finding...") can't be mismatched as the real
    field -- only the model's actual structured field line matches.
    """
    risk_match = re.search(r"^RISK_LEVEL:\s*(CRITICAL|HIGH|MEDIUM|LOW)", response_text, re.MULTILINE)
    narrative_match = re.search(r"NARRATIVE:\s*(.+?)(?=RECOMMENDATION:|$)", response_text, re.DOTALL)
    rec_match = re.search(r"RECOMMENDATION:\s*(.+?)$", response_text, re.DOTALL)

    return {
        "risk_level": risk_match.group(1) if risk_match else "UNKNOWN",
        "ai_narrative": narrative_match.group(1).strip() if narrative_match else response_text[:500],
        "recommendation": rec_match.group(1).strip() if rec_match else ""
    }


def _invoke_bedrock(finding: dict) -> dict:
    """Invoke Bedrock with compliance context prompt."""
    prompt = _build_prompt(finding)
    body = json.dumps({
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": 1000,
        "messages": [{"role": "user", "content": prompt}]
    })

    invoke_kwargs = {"modelId": BEDROCK_MODEL_ID, "body": body}
    guardrail_id = os.getenv("GUARDRAIL_ID")
    if guardrail_id and guardrail_id != "your-bedrock-guardrail-id":
        invoke_kwargs["guardrailIdentifier"] = guardrail_id
        invoke_kwargs["guardrailVersion"] = os.getenv("GUARDRAIL_VERSION", "DRAFT")

    response = bedrock.invoke_model(**invoke_kwargs)
    response_body = json.loads(response["body"].read())

    if response_body.get("amazon-bedrock-guardrailAction") == "INTERVENED":
        parsed = {
            "risk_level": "UNKNOWN",
            "ai_narrative": "Bedrock Guardrail intervened on this response — see AWS console for details.",
            "recommendation": "",
        }
        parsed["config_rule"] = finding.get("config_rule", "unknown")
        parsed["resource_id"] = finding.get("resource_id", "")
        parsed["resource_type"] = finding.get("resource_type", "")
        parsed["compliance_type"] = finding.get("compliance_type", "")
        parsed["raw_finding"] = json.dumps(finding)
        return parsed

    text = response_body["content"][0]["text"]
    parsed = _parse_recommendation(text)
    parsed["config_rule"] = finding.get("config_rule", "unknown")
    parsed["resource_id"] = finding.get("resource_id", "")
    parsed["resource_type"] = finding.get("resource_type", "")
    parsed["compliance_type"] = finding.get("compliance_type", "")
    parsed["raw_finding"] = json.dumps(finding)
    return parsed


# Fields the ingestor copies from the source event. They are fixed once the
# finding is written to S3, so re-reading the same object yields the same key.
# Model output (risk level, narrative) and run-specific values are not used.
_IDENTITY_FIELDS = (
    "config_rule", "resource_id", "resource_type",
    "compliance_type", "annotation", "event_time",
)


def _identity_values(finding: dict) -> list:
    """The identity fields as strings, with None and a missing field both as ''."""
    values = []
    for f in _IDENTITY_FIELDS:
        v = finding.get(f)
        values.append("" if v is None else str(v))
    return values


def _finding_key(finding: dict, run_id: str = None) -> str:
    """Deterministic identity key for a finding.

    The field values are serialised as a JSON list in a fixed order, so values
    that differ only in where a field boundary falls give different keys.
    In mock mode run_id is passed so repeated runs of the same mock findings
    are stored again each time.
    """
    identity = _identity_values(finding)
    if run_id:
        identity.insert(0, run_id)
    return hashlib.sha256(json.dumps(identity).encode("utf-8")).hexdigest()


def _already_stored(key: str) -> bool:
    conn = sqlite3.connect(DB_PATH)
    try:
        row = conn.execute(
            "SELECT 1 FROM compliance_findings WHERE finding_key = ?", (key,)
        ).fetchone()
    finally:
        conn.close()
    return row is not None


def _write_to_db(result: dict) -> int:
    """Persist finding to SQLite. Returns the number of rows inserted (0 if the key is already stored)."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute("""
        INSERT OR IGNORE INTO compliance_findings
        (config_rule, resource_id, resource_type, compliance_type, risk_level, ai_narrative, raw_finding, finding_key)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        result["config_rule"],
        result["resource_id"],
        result["resource_type"],
        result["compliance_type"],
        result["risk_level"],
        result["ai_narrative"],
        result["raw_finding"],
        result["finding_key"]
    ))
    inserted = cur.rowcount
    conn.commit()
    conn.close()
    return inserted


def _send_sns_alert(result: dict):
    """Publish CRITICAL findings to SNS."""
    if result.get("risk_level") == "CRITICAL":
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"[CRITICAL] Compliance Finding: {result['config_rule']}",
            Message=json.dumps(result, indent=2)
        )
        print(f"[SNS] Alert sent for {result['config_rule']}")


def run_monitor(findings: list, mock: bool = False) -> dict:
    """Main pipeline entry point. Processes findings concurrently."""
    run_id = str(uuid.uuid4())
    start = time.time()
    processed = 0
    errors = 0
    skipped = 0

    print(f"[MONITOR] Run {run_id} started — {len(findings)} findings")

    conn = sqlite3.connect(DB_PATH)
    migrate_finding_key(conn)
    conn.close()

    # Skip findings already stored (or repeated in this batch) before any Bedrock call.
    to_process = []
    seen = set()
    for f in findings:
        if not any(_identity_values(f)):
            print("[WARN] Finding has no identity fields; not sent to Bedrock and not stored")
            errors += 1
            continue
        key = _finding_key(f, run_id if mock else None)
        if key in seen or _already_stored(key):
            skipped += 1
            continue
        seen.add(key)
        to_process.append((f, key))

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {executor.submit(_invoke_bedrock, f): key for f, key in to_process}
        for future in as_completed(futures):
            try:
                result = future.result()
                result["finding_key"] = futures[future]
                if _write_to_db(result) == 0:
                    skipped += 1
                    continue
                if not mock:
                    _send_sns_alert(result)
                print(f"[MONITOR] {result['config_rule']} → {result['risk_level']}")
                processed += 1
            except Exception as e:
                print(f"[ERROR] {e}")
                errors += 1

    print(f"[MONITOR] Findings: {processed} new, {skipped} skipped (already stored), {errors} failed")

    duration = round(time.time() - start, 2)

    # Log pipeline run
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        INSERT OR REPLACE INTO pipeline_runs
        (run_id, trigger_source, findings_processed, duration_seconds, status)
        VALUES (?, ?, ?, ?, ?)
    """, (run_id, "mock" if mock else "lambda", processed, duration, "SUCCESS" if errors == 0 else "PARTIAL"))
    conn.commit()
    conn.close()

    print(f"[MONITOR] Run complete — {processed} processed, {errors} errors, {duration}s")
    return {"run_id": run_id, "processed": processed, "errors": errors, "duration": duration}


if __name__ == "__main__":
    import sys
    mock = "--mock" in sys.argv
    findings_path = str(REPO_ROOT / "db")
    import glob
    files = sorted(glob.glob(f"{findings_path}/mock_findings_*.json"))
    if not files:
        print("[ERROR] No mock findings found. Run generate_mock_findings.py first.")
        sys.exit(1)
    with open(files[-1]) as f:
        findings = json.load(f)
    run_monitor(findings, mock=mock)
