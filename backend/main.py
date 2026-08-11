"""
main.py
FastAPI wiring for the whole pipeline. Endpoints are deliberately split
to match the architecture stages, so you can trigger and show each one
independently - useful when explaining to judges that detection/
correlation are deterministic and only report/ask touch the LLM.

Run from inside backend/:
    uvicorn main:app --reload
"""

import json
import os
import sqlite3
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import agent
import correlation
import database
import detection
import ingest
import knowledge

load_dotenv()

DB_PATH = os.environ.get("DB_PATH", "soc.db")
RULES_DIR = os.environ.get("RULES_DIR", "../data/sigma_rules")

app = FastAPI(title="AI SOC Pilot")
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)

db_conn = database.get_connection(DB_PATH)
chroma_client = knowledge.get_client()
chroma_collection = knowledge.get_or_create_collection(chroma_client)


@app.on_event("startup")
def startup() -> None:
    database.init_db(db_conn)
    knowledge.seed_if_empty(chroma_collection)


class AskRequest(BaseModel):
    question: str


@app.post("/ingest")
def ingest_logs(use_mock: bool = True, file: Optional[UploadFile] = File(None)):
    """Steps 1+2. Set use_mock=false and attach a real .evtx file once
    you have one (e.g. from the EVTX-ATTACK-SAMPLES repo)."""
    if use_mock or file is None:
        normalized = ingest.load_mock_events()
    else:
        tmp_path = f"/tmp/{file.filename}"
        with open(tmp_path, "wb") as f:
            f.write(file.file.read())
        raw = ingest.parse_evtx(tmp_path)
        normalized = ingest.normalize_events(raw)

    ids = ingest.save_events(db_conn, normalized)
    return {"events_ingested": len(ids), "event_ids": ids}


@app.post("/detect")
def run_detect():
    """Step 3. Deterministic Sigma-style matching - no LLM involved."""
    cur = db_conn.cursor()
    cur.execute(
        "SELECT id, timestamp, host, user, event_id, process_name, "
        "parent_process, command_line, source_log FROM events"
    )
    cols = [c[0] for c in cur.description]
    events = [dict(zip(cols, row)) for row in cur.fetchall()]

    rules = detection.load_rules(RULES_DIR)
    detections = detection.run_detections(events, rules)
    ids = detection.save_detections(db_conn, detections)
    return {"detections_found": len(ids), "detection_ids": ids}


@app.post("/correlate")
def run_correlate():
    """Step 4 groundwork. Groups detections into incidents deterministically."""
    cur = db_conn.cursor()
    cur.execute(
        """SELECT d.detection_id, d.technique_id, e.timestamp, e.host, e.user
           FROM detections d JOIN events e ON d.event_id = e.id"""
    )
    detections = [
        {"detection_id": r[0], "technique_id": r[1], "timestamp": r[2], "host": r[3], "user": r[4]}
        for r in cur.fetchall()
    ]
    incidents = correlation.correlate_detections(detections)
    ids = correlation.save_incidents(db_conn, incidents)
    return {"incidents_found": len(ids), "incident_ids": ids}


@app.get("/incidents")
def list_incidents():
    cur = db_conn.cursor()
    cur.execute("SELECT incident_id, hosts, users, start_time, end_time, pattern_label FROM incidents")
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def _get_incident_and_detections(incident_id: int):
    cur = db_conn.cursor()
    cur.execute(
        "SELECT incident_id, detection_ids, hosts, users, start_time, end_time, "
        "pattern_label, report FROM incidents WHERE incident_id = ?",
        (incident_id,),
    )
    row = cur.fetchone()
    if not row:
        raise HTTPException(404, "incident not found")
    incident = {
        "incident_id": row[0], "detection_ids": json.loads(row[1]),
        "hosts": json.loads(row[2]), "users": json.loads(row[3]),
        "start_time": row[4], "end_time": row[5],
        "pattern_label": row[6], "report": row[7],
    }

    placeholders = ",".join("?" for _ in incident["detection_ids"])
    cur.execute(
        f"""SELECT d.detection_id, d.rule_name, d.technique_id, d.severity,
                   e.timestamp, e.host, e.user, e.process_name, e.command_line
            FROM detections d JOIN events e ON d.event_id = e.id
            WHERE d.detection_id IN ({placeholders})
            ORDER BY e.timestamp""",
        incident["detection_ids"],
    )
    cols = [c[0] for c in cur.description]
    detections = [dict(zip(cols, r)) for r in cur.fetchall()]
    return incident, detections


@app.get("/incidents/{incident_id}/report")
def get_report(incident_id: int):
    """Step 5. Generates (and caches) the LLM narrative report."""
    incident, detections = _get_incident_and_detections(incident_id)
    if incident["report"]:
        return {"report": incident["report"], "cached": True}

    report_text = agent.generate_report(incident, detections, db_conn, chroma_collection)
    db_conn.execute("UPDATE incidents SET report = ? WHERE incident_id = ?", (report_text, incident_id))
    db_conn.commit()
    return {"report": report_text, "cached": False}


@app.get("/incidents/{incident_id}/timeline")
def get_timeline(incident_id: int):
    """Structured timeline + a ready-to-render Mermaid sequence diagram."""
    incident, detections = _get_incident_and_detections(incident_id)

    lines = ["sequenceDiagram"]
    for d in detections:
        actor = (d["host"] or "unknown-host").replace("-", "_")
        lines.append(f'    Note over {actor}: {d["rule_name"]} ({d["technique_id"]})')
    mermaid_code = "\n".join(lines)

    return {"detections": detections, "mermaid": mermaid_code}


@app.post("/incidents/{incident_id}/ask")
def ask(incident_id: int, body: AskRequest):
    """Step 6. Q&A - every factual claim in the answer must come from a
    tool call against the database, never from the model's memory."""
    _get_incident_and_detections(incident_id)  # 404s cleanly if it doesn't exist
    answer = agent.answer_question(body.question, incident_id, db_conn, chroma_collection)
    return {"answer": answer}
