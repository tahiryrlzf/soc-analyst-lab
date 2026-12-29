import os
import sqlite3

from app.config import DB_PATH
from app.constants import MAX_LOGS_PER_INCIDENT
from app.services.parsing import parse_log
from app.utils.common import now_utc


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def log_event(conn, incident_id: int, actor: str, action: str, details: str = ""):
    conn.execute(
        "INSERT INTO incident_events (incident_id, created_at, actor, action, details) VALUES (?, ?, ?, ?, ?)",
        (incident_id, now_utc(), actor, action, details),
    )


def insert_log(conn, incident_id: int, ts: str, raw: str, user: str, port: str, failure: str):
    conn.execute(
        """
        INSERT INTO incident_logs (incident_id, created_at, raw_text, targeted_user, ssh_port, failure_type)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (incident_id, ts, raw, user, port, failure),
    )
    conn.execute(
        """
        DELETE FROM incident_logs
        WHERE incident_id = ?
          AND id NOT IN (
              SELECT id FROM incident_logs WHERE incident_id = ? ORDER BY id DESC LIMIT ?
          )
        """,
        (incident_id, incident_id, MAX_LOGS_PER_INCIDENT),
    )


def upsert_summary_event(conn, incident_id: int, occ: int, first_ts: str, last_ts: str, ip: str):
    action = "Alertes répétées"
    details = f"{occ} alertes entre {first_ts} et {last_ts} (IP {ip})."
    row = conn.execute(
        "SELECT id FROM incident_events WHERE incident_id=? AND action=? ORDER BY id DESC LIMIT 1",
        (incident_id, action),
    ).fetchone()
    if row:
        conn.execute(
            "UPDATE incident_events SET details=?, created_at=? WHERE id=?",
            (details, last_ts, row["id"]),
        )
    else:
        log_event(conn, incident_id, "Shuffle SOAR", action, details)


def get_counts(conn):
    all_rows = conn.execute("SELECT status, severity FROM incidents").fetchall()
    return {
        "total": len(all_rows),
        "open": sum(1 for r in all_rows if r["status"] == "open"),
        "closed": sum(1 for r in all_rows if r["status"] == "closed"),
        "high_crit": sum(1 for r in all_rows if r["severity"] in {"high", "critical"}),
        "allowlist": conn.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0],
    }


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT,
            last_seen TEXT DEFAULT '',
            closed_at TEXT DEFAULT '',
            ip TEXT,
            country TEXT,
            isp TEXT,
            rule_description TEXT,
            rule_id TEXT DEFAULT '',
            rule_level INTEGER DEFAULT 0,
            agent_name TEXT DEFAULT '',
            severity TEXT DEFAULT 'medium',
            severity_reason TEXT DEFAULT '',
            severity_locked INTEGER DEFAULT 0,
            tlp TEXT DEFAULT 'AMBER',
            pap TEXT DEFAULT 'AMBER',
            assignee TEXT DEFAULT 'Analyste SOC N1',
            raw_text TEXT DEFAULT '',
            targeted_user TEXT DEFAULT '',
            ssh_port TEXT DEFAULT '',
            failure_type TEXT DEFAULT '',
            login_success INTEGER DEFAULT -1,
            abuse_checked INTEGER DEFAULT 1,
            abuse_score INTEGER DEFAULT 0,
            abuse_reports INTEGER DEFAULT 0,
            otx_pulses INTEGER DEFAULT -1,
            rep_source TEXT DEFAULT '',
            analyst_notes TEXT DEFAULT '',
            resolution_status TEXT DEFAULT '',
            resolution_summary TEXT DEFAULT '',
            status TEXT DEFAULT 'open',
            occurrences INTEGER DEFAULT 1,
            containment_status TEXT DEFAULT 'Aucun'
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            done INTEGER DEFAULT 0,
            created_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            created_at TEXT,
            actor TEXT,
            action TEXT,
            details TEXT DEFAULT ''
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            created_at TEXT,
            raw_text TEXT DEFAULT '',
            targeted_user TEXT DEFAULT '',
            ssh_port TEXT DEFAULT '',
            failure_type TEXT DEFAULT ''
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_logs_incident ON incident_logs (incident_id)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS allowlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cidr TEXT NOT NULL UNIQUE,
            label TEXT DEFAULT '',
            added_by TEXT DEFAULT '',
            created_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS containment_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            tool TEXT NOT NULL,
            server TEXT DEFAULT '',
            action TEXT NOT NULL,
            details TEXT DEFAULT '',
            created_at TEXT
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_containment_events_ip ON containment_events (ip)")

    existing_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(incidents)").fetchall()
    }
    migrations = {
        "closed_at": "ALTER TABLE incidents ADD COLUMN closed_at TEXT DEFAULT ''",
        "severity": "ALTER TABLE incidents ADD COLUMN severity TEXT DEFAULT 'medium'",
        "tlp": "ALTER TABLE incidents ADD COLUMN tlp TEXT DEFAULT 'AMBER'",
        "pap": "ALTER TABLE incidents ADD COLUMN pap TEXT DEFAULT 'AMBER'",
        "assignee": "ALTER TABLE incidents ADD COLUMN assignee TEXT DEFAULT 'Analyste SOC N1'",
        "analyst_notes": "ALTER TABLE incidents ADD COLUMN analyst_notes TEXT DEFAULT ''",
        "resolution_status": "ALTER TABLE incidents ADD COLUMN resolution_status TEXT DEFAULT ''",
        "resolution_summary": "ALTER TABLE incidents ADD COLUMN resolution_summary TEXT DEFAULT ''",
        "occurrences": "ALTER TABLE incidents ADD COLUMN occurrences INTEGER DEFAULT 1",
        "last_seen": "ALTER TABLE incidents ADD COLUMN last_seen TEXT DEFAULT ''",
        "abuse_score": "ALTER TABLE incidents ADD COLUMN abuse_score INTEGER DEFAULT 0",
        "abuse_reports": "ALTER TABLE incidents ADD COLUMN abuse_reports INTEGER DEFAULT 0",
        "abuse_checked": "ALTER TABLE incidents ADD COLUMN abuse_checked INTEGER DEFAULT 1",
        "severity_reason": "ALTER TABLE incidents ADD COLUMN severity_reason TEXT DEFAULT ''",
        "severity_locked": "ALTER TABLE incidents ADD COLUMN severity_locked INTEGER DEFAULT 0",
        "targeted_user": "ALTER TABLE incidents ADD COLUMN targeted_user TEXT DEFAULT ''",
        "ssh_port": "ALTER TABLE incidents ADD COLUMN ssh_port TEXT DEFAULT ''",
        "failure_type": "ALTER TABLE incidents ADD COLUMN failure_type TEXT DEFAULT ''",
        "login_success": "ALTER TABLE incidents ADD COLUMN login_success INTEGER DEFAULT -1",
        "rule_id": "ALTER TABLE incidents ADD COLUMN rule_id TEXT DEFAULT ''",
        "rule_level": "ALTER TABLE incidents ADD COLUMN rule_level INTEGER DEFAULT 0",
        "agent_name": "ALTER TABLE incidents ADD COLUMN agent_name TEXT DEFAULT ''",
        "containment_status": "ALTER TABLE incidents ADD COLUMN containment_status TEXT DEFAULT 'Aucun'",
        "fail2ban_status": "ALTER TABLE incidents ADD COLUMN fail2ban_status TEXT DEFAULT 'Aucun'",
        "otx_pulses": "ALTER TABLE incidents ADD COLUMN otx_pulses INTEGER DEFAULT -1",
        "rep_source": "ALTER TABLE incidents ADD COLUMN rep_source TEXT DEFAULT ''",
    }
    for col, sql in migrations.items():
        if col not in existing_cols:
            conn.execute(sql)

    conn.execute("""
        UPDATE incidents
        SET containment_status = 'Aucun'
        WHERE containment_status LIKE '%Fail2ban%'
           OR containment_status LIKE 'Confié%'
           OR containment_status LIKE 'Confie%'
    """)

    old_rows = conn.execute(
        "SELECT id, raw_text FROM incidents WHERE (targeted_user IS NULL OR targeted_user = '') AND raw_text <> ''"
    ).fetchall()
    for row in old_rows:
        info = parse_log(row["raw_text"])
        if info["user"] or info["port"] or info["failure"]:
            conn.execute(
                "UPDATE incidents SET targeted_user=?, ssh_port=?, failure_type=? WHERE id=?",
                (info["user"], info["port"], info["failure"], row["id"]),
            )

    conn.commit()
    conn.close()
