"""
agent.py
Steps 5 and 6: the Investigation Agent (report writer) and the Q&A
tool-calling layer, both built on LangChain's ChatGroq wrapper.

Design principle carried through this whole file: the LLM is NEVER the
source of truth. It only ever sees data that steps 3/4 (deterministic
Sigma matching + correlation) already produced, and every claim it
makes in the Q&A flow must come from an actual tool call against the
database - never from memory of the report it wrote earlier. This is
what lets "why do you think this is ransomware, show evidence" be
answered honestly instead of plausibly.

We call LangChain's Groq wrapper directly and hand-roll the tool-
calling loop ourselves rather than reaching for LangChain's
AgentExecutor/LangGraph. For a small, fixed set of tools like this,
hand-rolling it is easier to debug live in front of judges and easier
for the whole team to actually understand - which matters more than
framework polish for a hackathon.

Requires GROQ_API_KEY to be set in the environment (see .env.example).
"""

import json
import os

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from langchain_groq import ChatGroq

# Check console.groq.com/docs/models for the current recommended model -
# names get superseded. 70B-class models are noticeably more reliable at
# tool-calling than 8B ones, which matters a lot for the Q&A flow.
MODEL_NAME = os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")

REPORT_SYSTEM_PROMPT = """You are a SOC investigation assistant. You are
given a structured incident: a list of Sigma rule detections that have
ALREADY been correlated by deterministic logic, plus a knowledge search
tool. Write a short incident report with three sections: Root Cause,
Attack Timeline, and Suggested Remediation. Only state facts that are
present in the data you were given - never invent hosts, users, or
techniques that are not in the input. Cite detection IDs inline like
(detection #4) wherever you state a specific fact. Call search_knowledge
at least once per technique_id to ground your remediation section
instead of inventing advice."""

QA_SYSTEM_PROMPT = """You are a SOC investigation assistant answering a
follow-up question about ONE incident. You have tools to look up the
exact raw evidence behind any detection and to search a knowledge base
for technique/remediation context. ALWAYS call get_evidence before
making a factual claim about what happened - never answer from memory
of the report alone. If the evidence does not support a claim, say so
plainly instead of guessing."""


def _make_tools(db_conn, chroma_collection):
    """Tools are closures over the current request's DB connection and
    Chroma collection, so each call gets correctly-scoped, live tools."""

    @tool
    def get_evidence(detection_id: int) -> str:
        """Return the exact raw log evidence (timestamp, host, user,
        process, command line, matched rule) behind one detection_id."""
        cur = db_conn.cursor()
        cur.execute(
            """SELECT d.detection_id, d.rule_name, d.technique_id, d.severity,
                      e.timestamp, e.host, e.user, e.process_name,
                      e.parent_process, e.command_line
               FROM detections d JOIN events e ON d.event_id = e.id
               WHERE d.detection_id = ?""",
            (detection_id,),
        )
        row = cur.fetchone()
        if not row:
            return json.dumps({"error": f"no detection with id {detection_id}"})
        keys = ["detection_id", "rule_name", "technique_id", "severity",
                "timestamp", "host", "user", "process_name",
                "parent_process", "command_line"]
        return json.dumps(dict(zip(keys, row)))

    @tool
    def get_incident_timeline(incident_id: int) -> str:
        """Return the detection IDs belonging to one incident, in order."""
        cur = db_conn.cursor()
        cur.execute("SELECT detection_ids FROM incidents WHERE incident_id = ?", (incident_id,))
        row = cur.fetchone()
        if not row:
            return json.dumps({"error": f"no incident with id {incident_id}"})
        return json.dumps({"detection_ids": json.loads(row[0])})

    @tool
    def search_knowledge(query: str) -> str:
        """Search the knowledge base (ATT&CK technique descriptions,
        NIST-style guidance, best practices) for context relevant to
        `query`. Use this to ground remediation advice - do not invent it."""
        results = chroma_collection.query(query_texts=[query], n_results=3)
        docs = results["documents"][0] if results["documents"] else []
        return json.dumps(docs)

    return [get_evidence, get_incident_timeline, search_knowledge]


def _run_tool_loop(llm, tools, messages: list, max_turns: int = 5) -> str:
    """The manual agent loop: ask the model, execute any tool calls it
    requests, feed results back as ToolMessages, repeat until it answers
    in plain text (or we hit max_turns, so a stuck loop can't hang a demo)."""
    llm_with_tools = llm.bind_tools(tools)
    tools_by_name = {t.name: t for t in tools}

    for _ in range(max_turns):
        ai_msg = llm_with_tools.invoke(messages)
        messages.append(ai_msg)

        if not ai_msg.tool_calls:
            return ai_msg.content

        for call in ai_msg.tool_calls:
            fn = tools_by_name[call["name"]]
            result = fn.invoke(call["args"])
            messages.append(ToolMessage(content=str(result), tool_call_id=call["id"]))

    return "I wasn't able to finish gathering evidence in time - try a narrower question."


def generate_report(incident: dict, detections: list, db_conn, chroma_collection) -> str:
    """
    incident: the incident row (hosts, users, pattern_label, start/end time)
    detections: the joined detection+evidence rows for this incident -
                small and pre-filtered by correlation.py, never the raw
                events table. This is the fix for "lost in the middle":
                the model only ever sees the slice that already matters.
    """
    llm = ChatGroq(model=MODEL_NAME, temperature=0)
    tools = _make_tools(db_conn, chroma_collection)

    incident_summary = json.dumps({
        "pattern_label": incident["pattern_label"],
        "hosts": incident["hosts"],
        "users": incident["users"],
        "start_time": incident["start_time"],
        "end_time": incident["end_time"],
        "detections": detections,
    }, default=str)

    messages: list = [
        SystemMessage(content=REPORT_SYSTEM_PROMPT),
        HumanMessage(content=f"Incident data:\n{incident_summary}\n\nWrite the report."),
    ]
    return _run_tool_loop(llm, tools, messages)


def answer_question(question: str, incident_id: int, db_conn, chroma_collection) -> str:
    llm = ChatGroq(model=MODEL_NAME, temperature=0)
    tools = _make_tools(db_conn, chroma_collection)

    messages: list = [
        SystemMessage(content=QA_SYSTEM_PROMPT),
        HumanMessage(content=f"This question is about incident_id={incident_id}. "
                              f"Question: {question}"),
    ]
    return _run_tool_loop(llm, tools, messages)
