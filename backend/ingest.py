"""
ingest.py
Step 1 (Log Ingestion) + Step 2 (Normalizer).

Reads raw Windows EVTX files and converts them into our unified event
schema: timestamp, host, user, event_id, process_name, parent_process,
command_line. This unified schema is the ONLY thing every later stage
depends on - if you add a second log source later, normalize_events()
(or a sibling function) is the only place that needs new logic.

Also ships load_mock_events(): a small, believable credential-dumping +
lateral-movement scenario, already normalized, so you can build and
demo the rest of the pipeline before you've sourced a real EVTX file
(e.g. from the EVTX-ATTACK-SAMPLES GitHub repo).
"""

import sqlite3
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta

import Evtx.Evtx as evtx

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _extract_event_data(root: ET.Element) -> dict:
    """Pull EventID, TimeCreated, Computer, and all <Data Name=..> fields
    out of one EVTX record's XML into a flat dict."""
    data: dict = {}
    system = root.find(f"{NS}System")
    if system is not None:
        eid_el = system.find(f"{NS}EventID")
        if eid_el is not None and eid_el.text:
            data["event_id"] = int(eid_el.text)
        time_el = system.find(f"{NS}TimeCreated")
        if time_el is not None:
            data["timestamp"] = time_el.get("SystemTime")
        comp_el = system.find(f"{NS}Computer")
        if comp_el is not None:
            data["host"] = comp_el.text

    event_data = root.find(f"{NS}EventData")
    if event_data is not None:
        for d in event_data.findall(f"{NS}Data"):
            name = d.get("Name")
            if name:
                data[name] = d.text
    return data


def parse_evtx(filepath: str) -> list[dict]:
    """Parse a raw .evtx file into a list of flat dicts, one per record."""
    records = []
    with evtx.Evtx(filepath) as log:
        for record in log.records():
            try:
                root = ET.fromstring(record.xml())
                records.append(_extract_event_data(root))
            except ET.ParseError:
                continue  # skip a malformed record rather than crash the whole ingest
    return records


def normalize_events(raw_events: list[dict], source_log: str = "windows") -> list[dict]:
    """Translate whatever field names a raw event happens to use into our
    unified schema. Windows uses different field names depending on the
    event type (e.g. TargetUserName on a logon event, SubjectUserName on
    a process-creation event) - this is where that gets flattened out."""
    normalized = []
    for raw in raw_events:
        normalized.append({
            "timestamp": raw.get("timestamp"),
            "host": raw.get("host") or raw.get("Computer"),
            "user": raw.get("TargetUserName") or raw.get("SubjectUserName") or raw.get("user"),
            "event_id": raw.get("event_id"),
            "process_name": raw.get("NewProcessName") or raw.get("Image") or raw.get("process_name"),
            "parent_process": raw.get("ParentProcessName") or raw.get("ParentImage") or raw.get("parent_process"),
            "command_line": raw.get("CommandLine") or raw.get("command_line"),
            "source_log": source_log,
        })
    return normalized


def load_mock_events() -> list[dict]:
    """
    A believable, already-normalized scenario: an attacker dumps
    credentials on WIN-DC01 with Mimikatz, then ~6 minutes later uses
    those credentials to RDP into WIN-FILE02 and deletes shadow copies -
    a classic credential-theft -> lateral-movement -> impact chain.
    Everything downstream can be built and demoed against this before
    you plug in a real EVTX file.
    """
    base = datetime(2026, 7, 30, 14, 32, 0)
    return [
        {
            "timestamp": base.isoformat(),
            "host": "WIN-DC01", "user": "jdoe", "event_id": 4688,
            "process_name": "C:\\Windows\\Temp\\mimikatz.exe",
            "parent_process": "C:\\Windows\\System32\\cmd.exe",
            "command_line": "mimikatz.exe privilege::debug sekurlsa::logonpasswords",
            "source_log": "windows",
        },
        {
            "timestamp": (base + timedelta(seconds=20)).isoformat(),
            "host": "WIN-DC01", "user": "jdoe", "event_id": 4624,
            "process_name": None, "parent_process": None,
            "command_line": None, "source_log": "windows",
        },
        {
            "timestamp": (base + timedelta(minutes=6)).isoformat(),
            "host": "WIN-FILE02", "user": "jdoe", "event_id": 4624,
            "process_name": None, "parent_process": None,
            "command_line": "logon type 10 (RemoteInteractive)",
            "source_log": "windows",
        },
        {
            "timestamp": (base + timedelta(minutes=6, seconds=40)).isoformat(),
            "host": "WIN-FILE02", "user": "jdoe", "event_id": 4688,
            "process_name": "C:\\Windows\\System32\\vssadmin.exe",
            "parent_process": "C:\\Windows\\System32\\cmd.exe",
            "command_line": "vssadmin delete shadows /all /quiet",
            "source_log": "windows",
        },
    ]


def save_events(conn: sqlite3.Connection, events: list[dict]) -> list[int]:
    """Insert normalized events into the `events` table, return their new IDs."""
    cur = conn.cursor()
    ids = []
    for e in events:
        cur.execute(
            """INSERT INTO events (timestamp, host, user, event_id, process_name,
                                    parent_process, command_line, source_log)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (e["timestamp"], e["host"], e["user"], e["event_id"], e["process_name"],
             e["parent_process"], e["command_line"], e["source_log"]),
        )
        ids.append(cur.lastrowid)
    conn.commit()
    return ids
