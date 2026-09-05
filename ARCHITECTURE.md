# Architecture — GRC P2 Compliance Monitor

## Overview

GRC P2 is a five-layer AI-powered compliance narrative pipeline targeting PCI DSS Req 6.4.3 (script integrity) and Req 10.4.1.1 (automated audit log review). Each layer has a single responsibility. Findings flow downward through the stack; no layer reads from a layer below it.

---

## Layer 1 — Event Ingestion (EventBridge → Lambda)

**Component:** Amazon EventBridge rule `org-compliance-drift` → Lambda `compliance-monitor-ingestor`
**Trigger:** AWS Config compliance change events (`aws.config` source)
**Lambda runtime:** python3.12 · 30s timeout · 128MB memory
**IAM role:** `compliance-monitor-lambda-role` — `compliance-monitor-lambda-s3-scoped` (customer-managed, scoped to `org-siem-logs-<account-id>` only — see SECURITY.md) + AWSLambdaBasicExecutionRole

EventBridge is the authoritative trigger for the compliance pipeline. The rule fires on every `Config Rules Compliance Change` event without manual intervention — satisfying Req 10.4.1.1's automated review language. The Lambda function parses the EventBridge payload, extracts the Config rule name, resource ID, resource type, and compliance type, then writes a structured finding JSON to S3.

**S3 write path:**
```
source=compliance-monitor/year=YYYY/month=MM/<uuid>.json
```

**Lambda payload mapping:**

| EventBridge field | Finding field |
|---|---|
| `detail.configRuleName` | `config_rule` |
| `detail.resourceId` | `resource_id` |
| `detail.resourceType` | `resource_type` |
| `detail.newEvaluationResult.complianceType` | `compliance_type` |
| `detail.newEvaluationResult.annotation` | `annotation` |
| `time` | `event_time` |

---

## Layer 2 — Data Lake (S3)

**Bucket:** `org-siem-logs` (shared with P3 and P4)
**P2 prefix:** `source=compliance-monitor/`
**Partitioning:** `year=YYYY/month=MM/`

S3 is the durable intermediate store between Lambda ingest and the monitor pipeline. The `cron_runner.py` scheduler polls S3 every 6 hours with a 7-hour lookback window — the overlap prevents gaps at cron boundaries without producing duplicates (handled by `INSERT OR REPLACE` idempotency in Layer 4).

**Cross-project S3 prefix isolation:**

| Project | Prefix |
|---|---|
| P3 (SIEM) | `source=okta/` · `source=okta-errors/` |
| P4 (IAM Auditor) | `source=iam-auditor/` |
| P2 (Compliance Monitor) | `source=compliance-monitor/` |

---

## Layer 3 — AI Pipeline (monitor.py)

**Component:** `monitor/monitor.py`
**Execution model:** `ThreadPoolExecutor(max_workers=4)` — parallel Bedrock calls per finding
**Entry point:** `run_monitor(findings: list, mock: bool) -> dict`

### Data flow within the pipeline

```
run_monitor(findings)
        │
        ├── ThreadPoolExecutor.submit(_invoke_bedrock, finding) × N
        │
        ▼
_invoke_bedrock(finding)
        │
        ├── _sanitize_input()       ← strips injection patterns
        ├── _build_prompt()         ← wraps in <compliance_context> XML
        │
        ▼
Bedrock: invoke_model()
        us.anthropic.claude-sonnet-4-6
        max_tokens: 1000
        RISK_LEVEL / NARRATIVE / RECOMMENDATION response
        │
        ▼
_parse_recommendation()             ← regex extraction
        │
        ▼
_write_to_db()                      ← SQLite INSERT
_send_sns_alert()                   ← CRITICAL findings only
```

### Input hardening

`_sanitize_input(text)` strips the following patterns before any content reaches the Bedrock prompt:
- `ignore previous instructions`
- `disregard.*instructions`
- `you are now`
- `act as`
- `jailbreak`

### Prompt structure

`_build_prompt(finding)` wraps the sanitized finding JSON in `<compliance_context>` XML tags. This delimiter pattern implements the Req 6.4.3 script integrity control — raw Config payloads from external sources are treated as untrusted data and isolated from the prompt instruction context.

```
You are a PCI DSS compliance analyst. Analyze the following AWS Config finding...

<compliance_context>
{sanitized_finding_json}
</compliance_context>

Respond in this exact format:
RISK_LEVEL: [CRITICAL|HIGH|MEDIUM|LOW]
NARRATIVE: [2-3 sentence risk narrative suitable for QSA audit package]
RECOMMENDATION: [Specific remediation action]
```

### Output parsing

`_parse_recommendation(response_text)` uses `re.search()` to extract `RISK_LEVEL`, `NARRATIVE`, and `RECOMMENDATION` from the Bedrock response. Regex anchoring on the field names prevents false positives from free-form narrative text.

### Error handling

If Bedrock inference fails for any finding, the `ThreadPoolExecutor` future catches the exception, logs the error, and increments the `errors` counter. The pipeline run completes with status `PARTIAL` rather than aborting. Failed findings are not silently dropped — the error is logged to `pipeline_runs`.

### Guardrail

Bedrock Guardrail `IAMAuditorGuardrail` (PII blocking only) is available at `GUARDRAIL_ID` in `.env` and is now applied at the `invoke_model` level (see CHANGELOG) — the original "silently empty responses" issue was traced to a now-removed topic policy on the guardrail itself, not the PII-blocking policy; retested and confirmed active via `trace='ENABLED'` inspection. `_sanitize_input()` remains the prompt injection mitigation.

---

## Layer 4 — Evidence Store (SQLite)

**File:** `db/compliance_findings.db` (gitignored)
**Tables:** `compliance_findings`, `pipeline_runs`
**Write pattern:** `INSERT` (findings) + `INSERT OR REPLACE` (pipeline runs by `run_id`)

### Schema

```sql
CREATE TABLE compliance_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    config_rule TEXT NOT NULL,
    resource_id TEXT,
    resource_type TEXT,
    compliance_type TEXT,
    risk_level TEXT,
    ai_narrative TEXT,
    raw_finding TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE pipeline_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT UNIQUE,
    trigger_source TEXT,
    findings_processed INTEGER DEFAULT 0,
    duration_seconds REAL,
    status TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

`pipeline_runs` uses `INSERT OR REPLACE` on `run_id` (UNIQUE constraint) — if `cron_runner.py` re-processes the same S3 objects within the overlap window, the run record is updated rather than duplicated. Finding rows are always inserted fresh; the AI narrative may differ between runs due to Bedrock non-determinism.

---

## Layer 5 — Control Plane (Flask + SNS)

**Component:** `dashboard.py`
**Port:** `5002`
**Host:** `0.0.0.0` (LAN reachable)

### Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Reviewer UI — renders last 50 findings with risk badges |
| `GET` | `/api/findings` | Returns last 50 findings as JSON |
| `GET` | `/api/runs` | Returns last 20 pipeline runs as JSON |
| `GET` | `/health` | Returns `{"status": "ok", "port": 5002}` |

The dashboard reads from SQLite at request time only. It never calls Bedrock, Lambda, or S3 — consistent with the P1 architectural constraint that the control plane is a read-only view over the evidence store.

### SNS alerting

`_send_sns_alert(result)` publishes to `okta-siem-alerts` when `risk_level == "CRITICAL"`. Subject format: `[CRITICAL] Compliance Finding: {config_rule}`. Payload is the full structured result as JSON. The SNS topic is shared with P1 (REVOKE alerts) and P4 (IAM audit findings).

---

## Cron Scheduler

**Component:** `scripts/cron_runner.py`
**Schedule:** `0 */6 * * *` — fires at 00:00, 06:00, 12:00, 18:00
**Lookback window:** 7 hours (1-hour overlap prevents boundary gaps)
**Log:** `logs/cron.log`

The scheduler polls S3 for objects under `source=compliance-monitor/` modified within the lookback window. It passes the collected findings to `run_monitor(findings, mock=False)`, which triggers live Bedrock inference and SNS alerting. The `mock=False` flag is the only difference from the smoke test path — all other pipeline logic is identical.

**Cron registration:**
```
0 */6 * * * cd /home/your-username/grc-compliance-monitor && /home/your-username/grc-compliance-monitor/venv/bin/python scripts/cron_runner.py >> logs/cron.log 2>&1
```

---

## Cross-Cutting Concerns

### Path management

All module-level paths use `os.path.join(os.path.expanduser("~"), "grc-compliance-monitor", ...)` for portability. `load_dotenv()` uses this pattern to ensure `.env` resolution regardless of working directory — critical for cron execution where `$HOME` may not be set as expected.

### Secret management

All credentials and configuration are in `.env` (gitignored). `.env.example` contains only placeholder values. No credentials appear in source files.

### P1 infrastructure reuse

| Resource | Shared with | Notes |
|---|---|---|
| `GRCPlatformPolicy` | P1 | P2 extends to v2 with EventBridge, Lambda, Config, S3, Glue, Athena permissions |
| `okta-siem-alerts` SNS topic | P1, P3, P4 | P2 publishes CRITICAL findings |
| `org-siem-logs` S3 bucket | P3, P4 | P2 writes under `source=compliance-monitor/` prefix |
| `IAMAuditorGuardrail` | P4 | Reused; PII-only scope confirmed correct for P2 |
| `okta_siem_db` Glue database | P3, P4 | P2 compliance findings available for Athena cross-join |
| Athena workgroup `primary` | P3, P4 | Cross-project queries confirmed working |

### P4 Athena cross-join

P2 compliance findings and P4 IAM audit logs share the `okta_siem_db` Glue database. Athena can join the two datasets for unified security posture analysis — for example, correlating a NON_COMPLIANT MFA Config finding with the specific IAM users audited in P4.

---

## Architectural Constraints (Do Not Violate)

| Constraint | Reason |
|---|---|
| Dashboard never calls Bedrock or Lambda at read time | Prevents timeout risk on reviewer UI; evidence is pre-computed at campaign launch |
| `_sanitize_input()` always runs before `_build_prompt()` | Prompt injection from Config payloads is an untrusted external source vector |
| `verify=False` is never used in any AWS SDK call | Not applicable here (no self-signed certs), but inherited constraint from P1 for consistency |
| `.env` is never committed | AWS credentials, SNS ARN, and guardrail ID must not appear in source control |
| Lambda role is scoped to `compliance-monitor-lambda-role` ARN | `GRCP2IAMPassRole` in `GRCPlatformPolicy` is resource-scoped to this role ARN only |
