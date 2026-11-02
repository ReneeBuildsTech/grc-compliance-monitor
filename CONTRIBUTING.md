# Contributing — grc-compliance-monitor

This is a portfolio project maintained by a single operator. External contributions are welcome but scope is intentionally narrow.

---

## What's in scope

- Bug fixes in `monitor/monitor.py`, `dashboard.py`, or `scripts/init_db.py`
- Additional input sanitization patterns for `_sanitize_input()`
- Improvements to the Flask dashboard UI
- Documentation corrections

## What's out of scope

- Changes to AWS account identifiers, ARNs, or region configuration
- Dependency upgrades without accompanying test evidence
- New AWS service integrations not aligned with the existing pipeline
- Changes to the SQLite schema without a corresponding migration script
- Modifications to the `<compliance_context>` XML prompt structure without documented security review

---

## Process

1. Open an issue describing the change before submitting a PR
2. Fork the repo and create a branch from `main`
3. Keep changes minimal and focused — one concern per PR
4. Do not commit `.env`, `db/compliance_findings.db`, `db/mock_findings_*.json`, or any file under `logs/`
5. Open a pull request against `main` with a clear description of what changed and why

---

## Local Setup

```bash
git clone https://github.com/ReneeBuildsTech/grc-compliance-monitor.git
cd grc-compliance-monitor
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
mkdir -p db logs
python3 scripts/init_db.py
python3 scripts/generate_mock_findings.py
python3 monitor/monitor.py --mock
```

## Running Tests

The tests in `tests/test_monitor.py` do not call AWS.

```bash
pip install pytest
python -m pytest -q
```

---

## Code Style

- Python: follow PEP 8; 4-space indentation; descriptive variable names
- No `print` statements in library modules — use `logging`; print only in smoke test scripts and CLI entry points
- Resolve paths relative to the file (`Path(__file__).resolve().parent`) — never hardcode usernames or absolute home paths
- New sanitization patterns in `_sanitize_input()` must include a comment explaining the injection vector they target
- Any new Bedrock invocation path must pass through `_sanitize_input()` before prompt construction

---

## Author

[ReneeBuilds.com](https://reneebuilds.com) — [GitHub: ReneeBuildsTech](https://github.com/ReneeBuildsTech)
