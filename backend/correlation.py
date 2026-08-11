"""
correlation.py
The deterministic correlation step between detection (step 3) and the
timeline/report (steps 4-5) - this is what turns "5 separate Sigma
matches" into "1 incident".

A single Sigma rule match only tells you about ONE moment. A real
incident is usually a sequence: credential theft, then lateral
movement, then impact. Sigma's own "correlation rules" feature exists
for exactly this, but (see detection.py) currently only converts to
Splunk/Elasticsearch queries - there's no SQLite backend, so a proper
implementation is out of scope for a hackathon.

This is the lightweight, fully-explainable substitute: group
detections that (a) share a host or user and (b) fall within a time
window of the group's start into a single incident. It's deliberately
simple - readable top to bottom in two minutes - and, just as
importantly, it keeps the LLM OUT of deciding what counts as related.
Detection and correlation both stay deterministic; the LLM's only job
(agent.py) is to explain what this layer already decided.
"""

import json
import sqlite3
from datetime import datetime, timedelta

# Recognized technique-pair patterns -> human-readable incident label.
# Purely cosmetic, but it's also literally your "why AI on top of Sigma"
# talking point made concrete: Sigma tells you WHAT matched, this table
# (still 100% deterministic, no LLM) is what starts telling you WHY it
# matters together. Extend this as you add more rules.
KNOWN_CHAINS = {
    ("T1003", "T1021"): "Credential theft -> lateral movement (remote services)",
    ("T1003", "T1078"): "Credential theft -> lateral movement (valid accounts)",
    ("T1003", "T1490"): "Credential theft -> impact (recovery inhibited)",
    ("T1021", "T1490"): "Lateral movement -> impact (recovery inhibited)",
}


def _label_for(technique_ids: list) -> str:
    prefixes = [t.split(".")[0] for t in technique_ids if t]
    for (a, b), label in KNOWN_CHAINS.items():
        if a in prefixes and b in prefixes:
            return label
    if len(set(prefixes)) == 1 and prefixes:
        return f"Repeated {prefixes[0]} activity"
    return "Related activity (pattern not yet catalogued)"


def correlate_detections(detections: list[dict], window_minutes: int = 15) -> list[dict]:
    """
    detections: list of dicts, each with at least
                {detection_id, technique_id, timestamp, host, user}
                (main.py joins detections+events before calling this).
    Returns a list of incident dicts.

    Note on the window: it's measured from the START of the current
    group, not a sliding window off the last event. That's a simple,
    deliberate choice for a hackathon - tune it if a real chain in your
    demo data runs longer than window_minutes.
    """
    if not detections:
        return []

    ordered = sorted(detections, key=lambda d: d["timestamp"])
    incidents = []
    open_group = [ordered[0]]

    def _close(group):
        hosts = sorted({g["host"] for g in group if g["host"]})
        users = sorted({g["user"] for g in group if g["user"]})
        techniques = [g["technique_id"] for g in group]
        incidents.append({
            "detection_ids": [g["detection_id"] for g in group],
            "hosts": hosts,
            "users": users,
            "start_time": group[0]["timestamp"],
            "end_time": group[-1]["timestamp"],
            "pattern_label": _label_for(techniques),
        })

    for current in ordered[1:]:
        last = open_group[-1]
        same_thread = (current["host"] and current["host"] == last["host"]) or \
                      (current["user"] and current["user"] == last["user"])
        within_window = (
            datetime.fromisoformat(current["timestamp"])
            - datetime.fromisoformat(open_group[0]["timestamp"])
        ) <= timedelta(minutes=window_minutes)

        if same_thread and within_window:
            open_group.append(current)
        else:
            _close(open_group)
            open_group = [current]

    _close(open_group)
    return incidents


def save_incidents(conn: sqlite3.Connection, incidents: list[dict]) -> list[int]:
    cur = conn.cursor()
    ids = []
    for inc in incidents:
        cur.execute(
            """INSERT INTO incidents (detection_ids, hosts, users, start_time,
                                       end_time, pattern_label, report)
               VALUES (?, ?, ?, ?, ?, ?, NULL)""",
            (json.dumps(inc["detection_ids"]), json.dumps(inc["hosts"]),
             json.dumps(inc["users"]), inc["start_time"], inc["end_time"],
             inc["pattern_label"]),
        )
        ids.append(cur.lastrowid)
    conn.commit()
    return ids
