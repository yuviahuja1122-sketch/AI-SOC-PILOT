"""
detection.py
Step 3: the deterministic detection layer. No LLM involved anywhere in
this file - this is what you point to when a judge asks how you avoid
hallucinated ATT&CK mappings.

This deliberately does NOT depend on the real `pysigma` library.
pySigma compiles Sigma rules into queries for a specific backend
(Splunk, Elasticsearch, ...) - there is no ready-made SQLite backend,
and Sigma's "correlation rules" (matching a *sequence* of events, not
just one) currently only convert for Splunk and Elasticsearch ES|QL.
Building a custom pySigma backend is realistic future work, not a
48-hour task.

Instead, this reads standard Sigma YAML files and interprets a small,
well-defined subset of the spec directly against our normalized
`events` table:
  - a single `selection` block
  - `field: value` (exact match, case-insensitive) and
    `field|contains: value` (substring match)
  - implicit AND across every field in the selection
  - `condition: selection` (nothing fancier than that)

The rule files themselves are still valid Sigma YAML - if you outgrow
this matcher, the same files can be run through a real pySigma backend
later without being rewritten.
"""

import os
import sqlite3

import yaml


def load_rules(rules_dir: str) -> list[dict]:
    """Load every .yml/.yaml file in rules_dir as a parsed Sigma rule dict."""
    rules = []
    for fname in sorted(os.listdir(rules_dir)):
        if fname.endswith((".yml", ".yaml")):
            with open(os.path.join(rules_dir, fname)) as f:
                rules.append(yaml.safe_load(f))
    return rules


def _field_matches(event: dict, field: str, expected) -> bool:
    """Evaluate one `field: value` or `field|contains: value` condition
    from a Sigma selection block against one normalized event dict."""
    contains = field.endswith("|contains")
    key = field[: -len("|contains")] if contains else field
    actual = event.get(key)
    if actual is None:
        return False
    actual = str(actual).lower()

    values = expected if isinstance(expected, list) else [expected]
    for v in values:
        v = str(v).lower()
        if contains and v in actual:
            return True
        if not contains and v == actual:
            return True
    return False


def _rule_matches(event: dict, rule: dict) -> bool:
    selection = rule.get("detection", {}).get("selection", {})
    if not selection:
        return False
    return all(_field_matches(event, field, expected) for field, expected in selection.items())


def _technique_id_from_tags(tags: list) -> str | None:
    """Sigma rules tag ATT&CK techniques as e.g. 'attack.t1003.001'.
    This is the free MITRE mapping the rule gives you - no LLM required."""
    for tag in tags or []:
        if str(tag).lower().startswith("attack.t"):
            return tag.split(".", 1)[1].upper()
    return None


def run_detections(events: list[dict], rules: list[dict]) -> list[dict]:
    """
    events: rows read back FROM the database, so each dict must include
            its own `id` (the events.id primary key) alongside the
            normalized fields.
    Returns a list of detection dicts ready for save_detections().
    """
    detections = []
    for event in events:
        for rule in rules:
            if _rule_matches(event, rule):
                detections.append({
                    "event_id": event["id"],
                    "rule_name": rule.get("title", "unnamed rule"),
                    "technique_id": _technique_id_from_tags(rule.get("tags", [])),
                    "technique_name": rule.get("technique_name"),
                    "severity": rule.get("level", "medium"),
                    "matched_at": event["timestamp"],
                })
    return detections


def save_detections(conn: sqlite3.Connection, detections: list[dict]) -> list[int]:
    cur = conn.cursor()
    ids = []
    for d in detections:
        cur.execute(
            """INSERT INTO detections (event_id, rule_name, technique_id,
                                        technique_name, severity, matched_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (d["event_id"], d["rule_name"], d["technique_id"],
             d["technique_name"], d["severity"], d["matched_at"]),
        )
        ids.append(cur.lastrowid)
    conn.commit()
    return ids
