"""
database.py
SQLite schema for the two tables that matter for auditability:
  - events:      the single source of truth, one row per normalized log line
  - detections:  one row per Sigma rule match, always pointing back to
                 the exact event that triggered it
  - incidents:   one row per correlated group of detections (see
                 correlation.py) - this is the unit the LLM/report/Q&A
                 layer actually operates on

Nothing in this file has any AI in it on purpose. This is the ground
truth everything else gets checked against.
"""

import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    host TEXT,
    user TEXT,
    event_id INTEGER,
    process_name TEXT,
    parent_process TEXT,
    command_line TEXT,
    source_log TEXT
);

CREATE TABLE IF NOT EXISTS detections (
    detection_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL,
    rule_name TEXT NOT NULL,
    technique_id TEXT,
    technique_name TEXT,
    severity TEXT,
    matched_at TEXT,
    FOREIGN KEY (event_id) REFERENCES events(id)
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
    detection_ids TEXT NOT NULL,
    hosts TEXT,
    users TEXT,
    start_time TEXT,
    end_time TEXT,
    pattern_label TEXT,
    report TEXT
);
"""


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


def get_connection(db_path: str = "soc.db") -> sqlite3.Connection:
    # check_same_thread=False: fine for a single-process hackathon demo,
    # would need a real connection pool for anything beyond that.
    return sqlite3.connect(db_path, check_same_thread=False)
