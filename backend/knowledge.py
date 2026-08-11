"""
knowledge.py
The RAG layer - and THE ONLY place vector search belongs in this system.

Do not put raw log events in here. Events are exact, structured,
timestamped facts - SQLite (database.py/events table) answers "what
happened and when" with WHERE clauses and joins, which a vector
database structurally cannot do (it has no notion of "5 minutes after
X"; it only knows what's semantically similar).

ChromaDB is for the opposite kind of question: "what does this MEAN /
what should we DO about it" - matching a detected technique to
explanatory text (ATT&CK-style descriptions) and grounded remediation
advice (NIST-style guidance, best practices) that the LLM can pull from
instead of inventing. It's also your answer if a judge asks "what about
attacks that don't match an exact Sigma rule" - this is where you'd
route an unmatched/anomalous event to find the closest known technique
by description similarity, clearly flagged as a lower-confidence
suggestion rather than a rule-confirmed match.

The starter documents below are short, original summaries written for
this project - NOT copied from MITRE or NIST text. Treat them as
placeholders: swap in your own properly-sourced material (real ATT&CK
technique pages, your org's actual playbooks) before this is anything
more than a demo.
"""

import chromadb

COLLECTION_NAME = "soc_knowledge"

STARTER_DOCS = [
    {
        "id": "attck-t1003.001",
        "category": "attck_technique",
        "text": (
            "T1003.001 - OS Credential Dumping: LSASS Memory. Attackers "
            "read the memory of the LSASS process to recover cached "
            "credentials, often using tools like Mimikatz. Command-line "
            "flags referencing 'sekurlsa' or a request for debug "
            "privilege on an unusual process are strong indicators. "
            "Recommended response: isolate the affected host, rotate any "
            "credentials that were logged in during the exposure window, "
            "and review LSASS protection settings such as Credential "
            "Guard or running LSASS as a protected process."
        ),
    },
    {
        "id": "attck-t1021",
        "category": "attck_technique",
        "text": (
            "T1021 - Remote Services. After obtaining valid credentials, "
            "attackers commonly reuse them to log into additional hosts "
            "via RDP, SMB, or WinRM, moving laterally through the "
            "network. A remote interactive logon shortly after a "
            "credential-access event on a different host is a common "
            "pattern. Recommended response: force a credential reset for "
            "the affected account, restrict lateral RDP/SMB traffic "
            "between workstations, and require multi-factor "
            "authentication for privileged accounts."
        ),
    },
    {
        "id": "attck-t1490",
        "category": "attck_technique",
        "text": (
            "T1490 - Inhibit System Recovery. Deleting Volume Shadow "
            "Copies, commonly via 'vssadmin delete shadows', removes a "
            "victim's ability to restore encrypted files and is a "
            "frequent step immediately before ransomware detonates. "
            "Recommended response: treat this as a near-certain "
            "precursor to encryption, isolate the host immediately, and "
            "verify offline or immutable backups are intact."
        ),
    },
    {
        "id": "nist-800-61-containment",
        "category": "nist_guidance",
        "text": (
            "General incident containment guidance, paraphrased from "
            "common NIST-aligned practice: prioritize short-term "
            "containment to stop immediate spread, such as network "
            "isolation of the affected host; preserve evidence before "
            "remediation, such as memory or disk artifacts and relevant "
            "log exports; then move to eradication, removing attacker "
            "access and patching the entry vector, before returning the "
            "host to production."
        ),
    },
    {
        "id": "best-practice-credential-hygiene",
        "category": "best_practice",
        "text": (
            "Credential hygiene best practice: after any suspected "
            "credential-dumping event, treat every credential that was "
            "resident on that host as compromised, not only the account "
            "named in the alert. Rotate passwords and any cached "
            "authentication tickets for all recently-logged-in accounts "
            "on that host."
        ),
    },
]


def get_client(path: str = "./chroma_store"):
    return chromadb.PersistentClient(path=path)


def get_or_create_collection(client):
    return client.get_or_create_collection(name=COLLECTION_NAME)


def seed_if_empty(collection) -> None:
    """Load the starter corpus exactly once (idempotent - safe to call
    on every startup)."""
    if collection.count() > 0:
        return
    collection.add(
        ids=[d["id"] for d in STARTER_DOCS],
        documents=[d["text"] for d in STARTER_DOCS],
        metadatas=[{"category": d["category"]} for d in STARTER_DOCS],
    )


def retrieve_context(collection, query: str, top_k: int = 3) -> list[str]:
    """Return the top_k most relevant knowledge snippets for a query."""
    results = collection.query(query_texts=[query], n_results=top_k)
    return results["documents"][0] if results["documents"] else []
