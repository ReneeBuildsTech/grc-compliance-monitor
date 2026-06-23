# Changelog

All notable changes to this project are documented in this file.
This project follows [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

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
- `GRCPlatformPolicy` extended to v2 — added `GRCP2EventBridge`, `GRCP2Lambda`, `GRCP2Config`, `GRCP2IAMPassRole`, `GRCP2S3Write`, `GRCP2Glue`, `GRCP2Athena`, `GRCP2CloudWatch` statement blocks; all P1 statements preserved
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
- Reused P4 guardrail `IAMAuditorGuardrail` instead of creating a new one — PII-only scope was already confirmed correct during P4 build; avoids duplicate infrastructure; guardrail ID added to `.env` for future production enforcement
- Guardrail not applied at `invoke_model` level — consistent with P4 finding that guardrail silently returns empty responses on full payloads; `_sanitize_input()` is the current prompt injection mitigation; flagged for re-evaluation before production deployment

### Security
- `.env` gitignored — no credentials in source control; `.env.example` contains placeholders only
- Account ID scrubbed from all Python source files before public push
- `venv/` removed from git tracking — packages are not source artifacts; `requirements.txt` is the reproducible install specification
- Lambda resource policy scoped to EventBridge rule ARN only — `events.amazonaws.com` principal with `ArnLike` condition on `org-compliance-drift` rule
