# AI SOC Pilot — MVP

## What this is

Deterministic detection first, LLM second. Raw logs get normalized into
SQLite, matched against Sigma-style rules (which carry MITRE ATT&CK IDs
in their own metadata — no LLM guessing involved), grouped into
incidents by a small deterministic correlation function, and only *then*
handed to a Groq-hosted LLM to narrate into a report and answer
follow-up questions — every answer backed by a real database lookup.

## Structure

```
ai-soc-pilot/
├── requirements.txt
├── .env.example
├── data/
│   ├── sigma_rules/           # Sample Sigma YAML rules (add more here)
│   │   ├── credential_dumping_mimikatz.yml
│   │   └── shadow_copy_deletion.yml
│   └── knowledge/             # (reserved — starter docs currently live
│                               #  inline in backend/knowledge.py)
├── backend/
│   ├── database.py            # SQLite schema: events, detections, incidents
│   ├── ingest.py               # Step 1+2: EVTX parsing + normalization
│   ├── detection.py            # Step 3: deterministic Sigma-style matcher
│   ├── correlation.py          # Step 4: groups detections into incidents
│   ├── knowledge.py            # ChromaDB RAG layer (ATT&CK/NIST/best-practice text)
│   ├── agent.py                 # Steps 5+6: Groq LLM report + tool-calling Q&A
│   └── main.py                  # FastAPI routes wiring it all together
└── frontend/
    └── App.jsx                  # React template: timeline, report, chat
```

## Backend setup

```bash
cd ai-soc-pilot
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example backend/.env    # then edit backend/.env and add your real GROQ_API_KEY

cd backend
uvicorn main:app --reload
```

The API is now at `http://localhost:8000` (interactive docs at `/docs`).

**First run, no real EVTX file needed yet:**

```bash
curl -X POST "http://localhost:8000/ingest?use_mock=true"
curl -X POST "http://localhost:8000/detect"
curl -X POST "http://localhost:8000/correlate"
curl "http://localhost:8000/incidents"
```

This runs the whole deterministic pipeline against the built-in mock
scenario (credential dumping on `WIN-DC01` → lateral movement + shadow
copy deletion on `WIN-FILE02`) and should return one correlated
incident. `GET /incidents/{id}/report` and `POST /incidents/{id}/ask`
are the two endpoints that call Groq — try those once your API key is
in place.

**Switching to a real EVTX file later:** grab a sample from the
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
repo, then `POST /ingest?use_mock=false` with the file attached as
multipart form data.

## Frontend setup

This template assumes Vite + React + Tailwind. If you haven't scaffolded
that yet:

```bash
npm create vite@latest soc-frontend -- --template react
cd soc-frontend
npm install -D tailwindcss postcss autoprefixer
npx tailwindcss init -p
npm install mermaid
```

Then drop `App.jsx` in as `src/App.jsx` (make sure Tailwind's content
paths in `tailwind.config.js` include `./src/**/*.{js,jsx}`), and set
`VITE_API_BASE` in a `.env` file if your backend isn't on
`localhost:8000`.

```bash
npm run dev
```

## Notes on scope, honestly

- **Not using the real `pysigma` library on purpose.** See the comment
  at the top of `detection.py` — pySigma's correlation-rule execution
  currently only converts to Splunk/Elasticsearch queries, so there's
  no off-the-shelf way to run it against SQLite anyway. The hand-rolled
  matcher here reads real Sigma YAML syntax (a subset of it), so the
  same rule files stay compatible with a real pySigma backend later.
- **The correlation window in `correlation.py` is a simple, tunable
  heuristic**, not a general-purpose algorithm — it's meant to be
  readable end to end, not exhaustive. Good enough for one demo
  scenario; extend `KNOWN_CHAINS` as you add more rules.
- **`knowledge.py`'s starter documents are original placeholder text**,
  not copied from MITRE/NIST — swap in your own properly-sourced
  material before this is more than a demo.
- **Groq model name**: set `GROQ_MODEL` in `.env` if
  `llama-3.3-70b-versatile` has been superseded by the time you read
  this — check `console.groq.com/docs/models`.
