# Architecture — grc-compliance-monitor

## Overview

grc-compliance-monitor is a five-layer AI-powered compliance narrative pipeline targeting PCI DSS Req 6.4.3 (script integrity) and Req 10.4.1.1 (automated audit log review). Each layer has a single responsibility. Findings flow downward through the stack; no layer reads from a layer below it.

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

**Bucket:** `org-siem-logs` (shared with okta-aws-siem-stage2 and iam-auditor-ai)
**grc-compliance-monitor prefix:** `source=compliance-monitor/`
**Partitioning:** `year=YYYY/month=MM/`

S3 is the durable intermediate store between Lambda ingest and the monitor pipeline. The `cron_runner.py` scheduler polls S3 every 6 hours with a 7-hour lookback window — the overlap prevents gaps at cron boundaries. Layer 4 describes how findings and run records are written.

**Cross-project S3 prefix isolation:**

| Project | Prefix |
|---|---|
| okta-aws-siem-stage2 (SIEM) | `source=okta/` · `source=okta-errors/` |
| iam-auditor-ai (IAM Auditor) | `source=iam-auditor/` |
| grc-compliance-monitor (Compliance Monitor) | `source=compliance-monitor/` |

---

## Layer 3 — AI Pipeline (monitor.py)

**Component:** `monitor/monitor.py`
**Execution model:** `ThreadPoolExecutor(max_workers=4)` — parallel Bedrock calls per finding
**Entry point:** `run_monitor(findings: list, mock: bool) -> dict`

### Data flow within the pipeline

```
run_monitor(findings)
        │
        ├── _finding_key() per finding; keys already in compliance_findings
        │   are skipped here, before any Bedrock call
        │
        ├── ThreadPoolExecutor.submit(_invoke_bedrock, finding) × N
        │
        ▼
_invoke_bedrock(finding)
        │
        ├── _build_prompt()         ← wraps in <compliance_context> XML
        │       └── _sanitize_input()   ← strips injection patterns
        │
        ▼
Bedrock: invoke_model()
        us.anthropic.claude-sonnet-4-6
        max_tokens: 1000
        RISK_LEVEL / NARRATIVE / RECOMMENDATION response
        (Guardrail INTERVENED → risk_level UNKNOWN, parsing skipped)
        │
        ▼
_parse_recommendation()             ← regex extraction
        │
        ▼
result returns to run_monitor(), which calls:
        ├── _write_to_db()          ← SQLite INSERT OR IGNORE; returns rows inserted
        └── _send_sns_alert()       ← CRITICAL findings newly inserted in this run only (skipped with --mock)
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

`_parse_recommendation(response_text)` uses `re.search()` to extract `RISK_LEVEL`, `NARRATIVE`, and `RECOMMENDATION` from the Bedrock response. `RISK_LEVEL` is anchored to the start of a line (`re.MULTILINE`) so a phrase inside free-form narrative text is not matched as the field.

### Error handling

If Bedrock inference fails for any finding, the `ThreadPoolExecutor` future catches the exception, logs the error, and increments the `errors` counter. The pipeline run completes with status `PARTIAL` rather than aborting. Failed findings are not silently dropped — the error is printed to the run output and the run is recorded in `pipeline_runs` with status `PARTIAL`.

### Guardrail

Bedrock Guardrail `IAMAuditorGuardrail` (PII blocking only) is available at `GUARDRAIL_ID` in `.env` and is now applied at the `invoke_model` level (see CHANGELOG) — the original "silently empty responses" issue was traced to a now-removed topic policy on the guardrail itself, not the PII-blocking policy; retested and confirmed active via `trace='ENABLED'` inspection. `_sanitize_input()` remains the prompt injection mitigation.

---

## Layer 4 — Evidence Store (SQLite)

**File:** `db/compliance_findings.db` (gitignored)
**Tables:** `compliance_findings`, `pipeline_runs`
**Write pattern:** `INSERT OR IGNORE` (findings, keyed by `finding_key`) + `INSERT OR REPLACE` (pipeline runs by `run_id`)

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
    finding_key TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX idx_compliance_findings_finding_key ON compliance_findings (finding_key);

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

`pipeline_runs` is written with `INSERT OR REPLACE` on `run_id`, and `monitor/monitor.py` generates a new uuid `run_id` for each run, so each run writes its own row. `finding_key` is a SHA-256 hash of the JSON list of the finding's source fields (`config_rule`, `resource_id`, `resource_type`, `compliance_type`, `annotation`, `event_time`) in that order, with a missing or null field treated as an empty string; it holds no run-specific or model-generated value. A finding whose six fields are all empty is logged with a `[WARN]` line, counted as failed, and neither sent to Bedrock nor stored. A finding whose key is already stored is skipped before the Bedrock call, so the 7h lookback overlapping the 6h cron cadence does not store a finding twice or alert on it twice. Rows written before `finding_key` existed keep a NULL key; `run_monitor()` and `scripts/init_db.py` add the column and index to an existing database in place. In `--mock` mode the key includes the `run_id`, so each mock run adds its rows.

---

## Layer 5 — Control Plane (Flask + SNS)

**Component:** `dashboard.py`
**Port:** `5002`
**Host:** `127.0.0.1` by default; `DASHBOARD_HOST` overrides it (a non-loopback value exposes the unauthenticated dashboard to every host that can reach the port)

### Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Reviewer UI — renders last 50 findings with risk badges |
| `GET` | `/api/findings` | Returns last 50 findings as JSON |
| `GET` | `/api/runs` | Returns last 20 pipeline runs as JSON |
| `GET` | `/health` | Returns `{"status": "ok", "port": 5002}` |

The dashboard reads from SQLite at request time only. It never calls Bedrock, Lambda, or S3 — consistent with the grc-access-ai architectural constraint that the control plane is a read-only view over the evidence store.

### SNS alerting

`_send_sns_alert(result)` publishes to `okta-siem-alerts` when `risk_level == "CRITICAL"`. Subject format: `[CRITICAL] Compliance Finding: {config_rule}`. Payload is the full structured result as JSON. The SNS topic is shared with grc-access-ai (REVOKE alerts) and iam-auditor-ai (IAM audit findings).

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

Module-level paths are resolved relative to each file's own location (`Path(__file__).resolve().parent`). `load_dotenv()` uses `REPO_ROOT / ".env"` so `.env` resolves regardless of working directory — critical for cron execution.

### Secret management

All credentials and configuration are in `.env` (gitignored). `.env.example` contains only placeholder values. No credentials appear in source files.

### grc-access-ai infrastructure reuse

| Resource | Shared with | Notes |
|---|---|---|
| `GRCPlatformPolicy` | grc-access-ai | grc-compliance-monitor extends to v2 with EventBridge, Lambda, Config, S3, Glue, Athena permissions |
| `okta-siem-alerts` SNS topic | grc-access-ai, okta-aws-siem, okta-aws-siem-stage2, iam-auditor-ai | grc-compliance-monitor publishes CRITICAL findings |
| `org-siem-logs` S3 bucket | okta-aws-siem-stage2, iam-auditor-ai | grc-compliance-monitor writes under `source=compliance-monitor/` prefix |
| `IAMAuditorGuardrail` | iam-auditor-ai | Reused; PII-only scope confirmed correct for grc-compliance-monitor |
| `okta_siem_db` Glue database | okta-aws-siem-stage2, iam-auditor-ai | Not used for compliance findings; they live in local SQLite (see README Known Limitations) |
| Athena workgroup `primary` | okta-aws-siem-stage2, iam-auditor-ai | No query reads this repo's findings; see RUNBOOK.md |

### Athena cross-join

Compliance findings live in local SQLite (`db/compliance_findings.db`) and are not in the `okta_siem_db` Glue database, so no Athena join against the iam-auditor-ai audit logs exists today. See README Known Limitations and RUNBOOK.md.

---

## Architectural Constraints (Do Not Violate)

| Constraint | Reason |
|---|---|
| Dashboard never calls Bedrock or Lambda at read time | Prevents timeout risk on reviewer UI; evidence is pre-computed by the pipeline run |
| `_sanitize_input()` always runs before `_build_prompt()` | Prompt injection from Config payloads is an untrusted external source vector |
| `verify=False` is never used in any AWS SDK call | Not applicable here (no self-signed certs), but inherited constraint from grc-access-ai for consistency |
| `.env` is never committed | AWS credentials, SNS ARN, and guardrail ID must not appear in source control |
| Lambda role is scoped to `compliance-monitor-lambda-role` ARN | The PassRole statement in `GRCPlatformPolicy` is resource-scoped to this role ARN only |
