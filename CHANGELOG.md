# Changelog

All notable changes to this project are documented in this file.
This project follows [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

### Fixed
- Findings read twice in the 7h lookback / 6h cron overlap were stored twice, cost a second Bedrock call, and could send a second SNS alert. Each finding now has a deterministic `finding_key` (hash of its source fields) with a unique index; findings whose key is stored are skipped before Bedrock, inserts use `INSERT OR IGNORE`, and SNS is sent once per newly inserted CRITICAL finding. `run_monitor()` and `scripts/init_db.py` add the column to existing databases in place; `--mock` runs still add rows each run. Findings with no identity fields are rejected and counted as failed.
- `dashboard.py` used `os.path` before `import os` — reproducible `NameError` on every startup. Fixed import order and replaced the `~/grc-compliance-monitor`-hardcoded path assumption (in `dashboard.py`, `monitor/monitor.py`, `scripts/cron_runner.py`) with paths resolved relative to each file's own location.
- Rebuilt `lambda/ingestor.zip` — the real AWS account ID had been fixed in `ingestor.py`'s source but the packaged zip was never rebuilt, so the real value was still shipping in the tracked build artifact.
- Purged the real AWS account ID and local username from git history via `git filter-repo` — INC-002 documented this exposure (a committed `.env`, `db/compliance_findings.db`, and a `.pyc` file, all in the initial commit) but its own assessment declined a history rewrite based on an incomplete review that missed the account ID appearing in the DB's AI-generated narrative text.
- Bedrock Guardrail (`IAMAuditorGuardrail`) re-enabled on `invoke_model` — the original removal reason (empty text on full payloads, inherited from the same iam-auditor-ai finding) traced to the guardrail's now-already-removed topic policy, not the PII-blocking policy; retested against a realistic finding and via `trace='ENABLED'` inspection confirming the sensitive-information policy is actively applied, no regression of the original bug.
- Corrected `compliance_findings` Glue-table claims in README/RUNBOOK.md — no such Glue table exists in this portfolio; findings live in local SQLite only. RUNBOOK's cross-join query is now explicitly marked not-currently-runnable rather than presented as ready to execute.
- `_parse_recommendation()`'s RISK_LEVEL match is now anchored to the start of a line (`re.MULTILINE`) — README claimed "regex anchoring... filters LLM negation strings" but the original regex was a plain unanchored search, so a phrase like "...this would not be a RISK_LEVEL: CRITICAL finding..." inside the model's own NARRATIVE text could in principle be mismatched as the real field. Added a regression test for exactly this case.
- Added `tests/test_monitor.py` — real pytest coverage for `_sanitize_input`, `_build_prompt`, and `_parse_recommendation`, including the anchoring fix above (13 tests). Previously referenced in the repo-structure tree but never existed.

---

## [1.0.0] — 2026-06-22

### Added
- Lambda ingestor (`lambda/ingestor.py`) — `lambda_handler()` entry point; parses EventBridge Config drift payload; writes structured finding JSON to S3 under `source=compliance-monitor/year=/month=/` partition path
- EventBridge rule `org-compliance-drift` — triggers on `aws.config` source with `Config Rules Compliance Change` detail type; wired to Lambda via `put-targets`; Lambda resource policy grants EventBridge invoke permission
- Monitor pipeline (`monitor/monitor.py`) — `run_monitor()` entry point; `ThreadPoolExecutor(max_workers=4)` for concurrent Bedrock inference; `_sanitize_input()` strips injection patterns; `_build_prompt()` wraps findings in `<compliance_context>` XML; `_parse_recommendation()` extracts `RISK_LEVEL`, `NARRATIVE`, `RECOMMENDATION` via regex
- Input hardening — `_sanitize_input()` strips five injection pattern classes (`ignore previous instructions`, `disregard.*instructions`, `you are now`, `act as`, `jailbreak`) before Bedrock invocation
- Output parsing — `_parse_recommendation()` with regex anchoring on field names; prevents false positives from free-form narrative text
- SQLite schema (`scripts/init_db.py`) — `compliance_findings` and `pipeline_runs` tables; `INSERT OR REPLACE` idempotency on `run_id`; idempotent (`CREATE TABLE IF NOT EXISTS`)
- Mock findings generator (`scripts/generate_mock_findings.py`) — three representative Config findings (restricted-ssh, s3-bucket-public-read-prohibited, mfa-enabled-for-iam-console-access) for local smoke testing without Lambda invocation
- Cron scheduler (`scripts/cron_runner.py`) — polls S3 for findings in the last 7 hours; passes to `run_monitor()`; fires every 6 hours via cron with 1-hour overlap window at boundary
- Flask dashboard (`dashboard.py`) — `GET /`, `GET /api/findings`, `GET /api/runs`, `GET /health`; reads SQLite only at request time; risk-level CSS badges; 30-second auto-refresh
- `GRCPlatformPolicy` extended to v2 — added new EventBridge, Lambda, Config, IAM PassRole, S3 write, Glue, Athena and CloudWatch statement blocks; all grc-access-ai statements preserved
- Lambda execution role `compliance-monitor-lambda-role` — trust policy scoped to `lambda.amazonaws.com`; attached `AmazonS3FullAccess` and `AWSLambdaBasicExecutionRole`
- `.env.example` — safe configuration template with placeholder values for all 8 keys
- `requirements.txt` — pinned Python dependencies
- `README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `INCIDENTS.md`, `LICENSE.md`, `RUNBOOK.md`, `SECURITY.md`, `CONTRIBUTING.md`

### Fixed
- VM clock skew (`SignatureDoesNotMatch`) — AWS rejected all API calls due to ~24-minute system clock drift; resolved by disabling NTP, setting system time to local timezone value matching AWS UTC expectation, re-enabling NTP (see `INCIDENTS.md` — INC-001)
- `venv/` committed to initial push — `.gitignore` was not staged before `git add -A`; resolved by `git rm -r --cached venv/` + updated `.gitignore`; venv files removed from tracking in follow-up commit
- `.env` and `*.db` committed to initial push — `.gitignore` patterns not applied before first push; removed via `git rm --cached` in follow-up commit; `.gitignore` updated with explicit `.env`, `*.db`, `db/mock_findings_*.json` patterns
- Hardcoded `<your-username>` username in module paths — `load_dotenv()`, `sys.path.insert()`, `DB_PATH`, and `findings_path` used absolute `/home/<your-username>/` paths; replaced with `os.path.join(os.path.expanduser("~"), ...)` for portability
- AWS account ID in `lambda/ingestor.py` — S3 bucket name containing account ID was hardcoded as fallback default; replaced with `YOUR_S3_BUCKET` placeholder
- AWS account ID in `scripts/generate_mock_findings.py` — mock resource ID contained real account ID; replaced with `your-org-siem-logs-bucket` placeholder
- `datetime.datetime.utcnow()` deprecation — replaced with `datetime.datetime.now(datetime.UTC)` in `scripts/cron_runner.py`; remaining instance in `generate_mock_findings.py` flagged as technical debt

### Decisions
- Reused iam-auditor-ai guardrail `IAMAuditorGuardrail` instead of creating a new one — PII-only scope was already confirmed correct during the iam-auditor-ai build; avoids duplicate infrastructure; guardrail ID added to `.env` for future production enforcement
- Guardrail not applied at `invoke_model` level — consistent with the iam-auditor-ai finding that guardrail silently returns empty responses on full payloads; `_sanitize_input()` is the current prompt injection mitigation; flagged for re-evaluation before production deployment

### Security
- `.env` gitignored — no credentials in source control; `.env.example` contains placeholders only
- Account ID scrubbed from all Python source files before public push (later found incomplete — see [Unreleased]: the packaged Lambda zip and git history still had it, both fixed)
- `venv/` removed from git tracking — packages are not source artifacts; `requirements.txt` is the reproducible install specification
- Lambda resource policy scoped to EventBridge rule ARN only — `events.amazonaws.com` principal with `ArnLike` condition on `org-compliance-drift` rule
