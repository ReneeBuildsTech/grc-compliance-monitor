"""
dashboard.py — Flask dashboard for compliance findings on port 5002.
"""
import sys
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT))

import sqlite3
from flask import Flask, jsonify, render_template_string
from dotenv import load_dotenv

load_dotenv(dotenv_path=REPO_ROOT / ".env")

app = Flask(__name__)
FLASK_PORT = int(os.getenv("FLASK_PORT", 5002))
DASHBOARD_HOST = os.getenv("DASHBOARD_HOST", "127.0.0.1")
DB_PATH = REPO_ROOT / "db" / "compliance_findings.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>grc-compliance-monitor — Compliance Monitor</title>
    <style>
        body { font-family: monospace; background: #0d1117; color: #c9d1d9; padding: 2rem; }
        h1 { color: #58a6ff; }
        table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
        th { background: #161b22; color: #58a6ff; padding: 8px; text-align: left; }
        td { padding: 8px; border-bottom: 1px solid #21262d; }
        .CRITICAL { color: #ff7b72; font-weight: bold; }
        .HIGH { color: #f0883e; }
        .MEDIUM { color: #e3b341; }
        .LOW { color: #3fb950; }
    </style>
    <script>setTimeout(() => location.reload(), 30000);</script>
</head>
<body>
    <h1>grc-compliance-monitor — Compliance Monitor</h1>
    <p>PCI DSS Req 6.4.3 + Req 10.4.1.1 | Port 5002 | Auto-refresh 30s</p>
    <table>
        <tr>
            <th>Config Rule</th><th>Resource</th><th>Risk</th>
            <th>Narrative</th><th>Timestamp</th>
        </tr>
        {% for row in findings %}
        <tr>
            <td>{{ row.config_rule }}</td>
            <td>{{ row.resource_id }}</td>
            <td class="{{ row.risk_level }}">{{ row.risk_level }}</td>
            <td>{{ row.ai_narrative[:120] }}...</td>
            <td>{{ row.created_at }}</td>
        </tr>
        {% endfor %}
    </table>
</body>
</html>
"""


@app.route("/")
def index():
    conn = get_db()
    findings = conn.execute(
        "SELECT * FROM compliance_findings ORDER BY created_at DESC LIMIT 50"
    ).fetchall()
    conn.close()
    return render_template_string(TEMPLATE, findings=findings)


@app.route("/api/findings")
def api_findings():
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM compliance_findings ORDER BY created_at DESC LIMIT 50"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/runs")
def api_runs():
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM pipeline_runs ORDER BY created_at DESC LIMIT 20"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/health")
def health():
    return jsonify({"status": "ok", "port": FLASK_PORT})


if __name__ == "__main__":
    if DASHBOARD_HOST not in ("127.0.0.1", "localhost", "::1"):
        print("[WARN] Dashboard is bound to a non-loopback address and has no authentication")
    app.run(host=DASHBOARD_HOST, port=FLASK_PORT, debug=False)
