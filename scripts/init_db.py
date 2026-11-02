"""
init_db.py — Initialize compliance_findings.db with required tables.
"""
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "../db/compliance_findings.db")

def migrate_finding_key(conn):
    """Add finding_key and its UNIQUE index to an existing compliance_findings table.

    Safe to run repeatedly. Existing rows keep a NULL finding_key (SQLite allows
    many NULLs in a unique index); no rows are changed or removed.
    """
    columns = [row[1] for row in conn.execute("PRAGMA table_info(compliance_findings)")]
    if "finding_key" not in columns:
        conn.execute("ALTER TABLE compliance_findings ADD COLUMN finding_key TEXT")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_compliance_findings_finding_key "
        "ON compliance_findings (finding_key)"
    )
    conn.commit()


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
            finding_key TEXT,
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
    migrate_finding_key(conn)
    conn.close()
    print(f"[DB] Initialized: {os.path.abspath(DB_PATH)}")

if __name__ == "__main__":
    init_db()
