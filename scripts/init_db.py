"""
init_db.py — Initialize compliance_findings.db with required tables.
"""
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "../db/compliance_findings.db")

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS compliance_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            config_rule TEXT NOT NULL,
            resource_id TEXT,
            resource_type TEXT,
            compliance_type TEXT,
            risk_level TEXT,
            ai_narrative TEXT,
            raw_finding TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS pipeline_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT UNIQUE,
            trigger_source TEXT,
            findings_processed INTEGER DEFAULT 0,
            duration_seconds REAL,
            status TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()
    print(f"[DB] Initialized: {os.path.abspath(DB_PATH)}")

if __name__ == "__main__":
    init_db()
