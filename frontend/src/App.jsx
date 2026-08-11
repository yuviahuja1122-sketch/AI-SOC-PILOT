import { useState, useEffect, useCallback } from "react";
import mermaid from "mermaid";
import {
  Shield,
  Activity,
  AlertTriangle,
  Cpu,
  Sparkles,
  Play,
} from "lucide-react";

const API_BASE =
  import.meta.env.VITE_API_BASE || "http://127.0.0.1:8000";

mermaid.initialize({
  startOnLoad: false,
  theme: "dark",
});

const severityStyle = {
  critical:
    "bg-red-500/15 border border-red-500/30 text-red-300",
  high:
    "bg-orange-500/15 border border-orange-500/30 text-orange-300",
  medium:
    "bg-cyan-500/15 border border-cyan-500/30 text-cyan-300",
  low:
    "bg-slate-700 border border-slate-600 text-slate-300",
};

function GlassCard({ children, className = "" }) {
  return (
    <div
      className={`rounded-2xl border border-cyan-500/10 bg-slate-900/60 backdrop-blur-xl shadow-[0_0_40px_rgba(0,255,255,.04)] ${className}`}
    >
      {children}
    </div>
  );
}

function StatCard({
  title,
  value,
  icon,
  color = "text-cyan-300",
}) {
  return (
    <GlassCard className="p-5 transition duration-300 hover:scale-[1.02]">
      <div className="flex items-center justify-between">

        <div>

          <p className="uppercase tracking-[0.25em] text-xs text-slate-500">

            {title}

          </p>

          <h2 className={`mt-4 text-4xl font-bold ${color}`}>
            {value}
          </h2>

        </div>

        <div className="rounded-xl bg-cyan-500/10 p-3">

          {icon}

        </div>

      </div>
    </GlassCard>
  );
}

function SeverityBadge({ severity }) {
  return (
    <span
      className={`rounded-full px-3 py-1 text-xs font-semibold capitalize ${
        severityStyle[severity] || severityStyle.low
      }`}
    >
      {severity}
    </span>
  );
}

function IncidentList({
  incidents,
  selectedId,
  onSelect,
}) {
  return (
    <div className="w-80 border-r border-cyan-500/10 overflow-y-auto">

      <div className="p-5 border-b border-cyan-500/10">

        <h3 className="text-xs uppercase tracking-[0.3em] text-slate-500">

          Incidents

        </h3>

      </div>

      {incidents.length === 0 && (

        <div className="p-6 text-slate-500">

          No incidents yet.

        </div>

      )}

      {incidents.map((inc) => (

        <button
          key={inc.incident_id}
          onClick={() => onSelect(inc.incident_id)}
          className={`w-full text-left border-b border-slate-800 p-5 transition hover:bg-cyan-500/5 ${
            selectedId === inc.incident_id
              ? "bg-cyan-500/10"
              : ""
          }`}
        >

          <div className="font-semibold">

            {inc.pattern_label}

          </div>

          <div className="mt-2 text-xs text-slate-500">

            {JSON.parse(inc.hosts).join(", ")}

          </div>

        </button>

      ))}

    </div>
  );
}
//dadddddddddddddddddddddddddddddddddd




function Timeline({ mermaidCode }) {
  const [svg, setSvg] = useState("");

  useEffect(() => {
    if (!mermaidCode) {
      setSvg("");
      return;
    }

    mermaid
      .render(`timeline-${Date.now()}`, mermaidCode)
      .then(({ svg }) => setSvg(svg));
  }, [mermaidCode]);

  return (
    <GlassCard className="p-6">

      <div className="flex items-center gap-3 mb-5">

        <Activity className="text-cyan-400" size={20} />

        <h2 className="font-semibold text-xl">
          Attack Timeline
        </h2>

      </div>

      {svg ? (
        <div
          className="overflow-x-auto"
          dangerouslySetInnerHTML={{ __html: svg }}
        />
      ) : (
        <div className="py-20 text-center text-slate-500">
          Run the pipeline to generate an attack chain.
        </div>
      )}

    </GlassCard>
  );
}

function ReportPanel({ report, detections }) {
  return (
    <div className="space-y-6">

      <GlassCard className="p-6">

        <div className="flex items-center gap-3 mb-5">

          <Shield className="text-cyan-400" size={20} />

          <h2 className="text-xl font-semibold">
            AI Incident Report
          </h2>

        </div>

        <pre className="whitespace-pre-wrap leading-7 text-slate-300 font-sans">
          {report || "No report generated."}
        </pre>

      </GlassCard>

      <GlassCard className="p-6">

        <div className="flex items-center gap-3 mb-5">

          <AlertTriangle
            className="text-orange-400"
            size={20}
          />

          <h2 className="font-semibold text-xl">
            Detection Evidence
          </h2>

        </div>

        <div className="space-y-3">

          {detections.map((d) => (

            <div
              key={d.detection_id}
              className="rounded-xl border border-cyan-500/10 bg-slate-900/60 p-4 flex items-center justify-between"
            >

              <div>

                <div className="font-semibold">

                  {d.rule_name}

                </div>

                <div className="text-sm text-slate-500 mt-1">

                  {d.technique_id}

                </div>

              </div>

              <SeverityBadge severity={d.severity} />

            </div>

          ))}

        </div>

      </GlassCard>

    </div>
  );
}

function ChatBox({ incidentId }) {
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);

  const ask = useCallback(async () => {

    if (!input.trim() || !incidentId) return;

    const question = input;

    setMessages((m) => [
      ...m,
      {
        role: "user",
        text: question,
      },
    ]);

    setInput("");

    setBusy(true);

    try {

      const res = await fetch(
        `${API_BASE}/incidents/${incidentId}/ask`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            question,
          }),
        }
      );

      const data = await res.json();

      setMessages((m) => [
        ...m,
        {
          role: "assistant",
          text: data.answer,
        },
      ]);

    } catch {

      setMessages((m) => [
        ...m,
        {
          role: "assistant",
          text: "Backend unavailable.",
        },
      ]);

    } finally {

      setBusy(false);

    }

  }, [input, incidentId]);

  return (
    <GlassCard className="p-6 h-[420px] flex flex-col">

      <div className="flex items-center gap-3 mb-5">

        <Sparkles className="text-cyan-400" size={20} />

        <h2 className="font-semibold text-xl">
          AI Investigator
        </h2>

      </div>

      <div className="flex-1 overflow-y-auto space-y-4">

        {messages.map((m, i) => (

          <div
            key={i}
            className={`rounded-xl p-4 ${
              m.role === "assistant"
                ? "bg-cyan-500/10"
                : "bg-slate-800"
            }`}
          >

            <div className="text-xs uppercase text-slate-500 mb-2">

              {m.role}

            </div>

            {m.text}

          </div>

        ))}

        {busy && (
          <div className="text-cyan-400 animate-pulse">
            Thinking...
          </div>
        )}

      </div>

      <div className="mt-5 flex gap-3">

        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) =>
            e.key === "Enter" && ask()
          }
          className="flex-1 rounded-xl border border-cyan-500/20 bg-slate-900 px-4 py-3 outline-none focus:border-cyan-400"
          placeholder="Ask the AI investigator..."
        />

        <button
          onClick={ask}
          disabled={busy}
          className="rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-900 px-6 flex items-center gap-2 font-semibold"
        >
          <Play size={18} />
          Ask
        </button>

      </div>

    </GlassCard>
  );
}
//dadadadadadadadad

export default function App() {

  const [incidents, setIncidents] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [report, setReport] = useState("");
  const [timelineData, setTimelineData] = useState({
    detections: [],
    mermaid: "",
  });

  const [running, setRunning] = useState(false);

  const loadIncidents = useCallback(async () => {

    const res = await fetch(`${API_BASE}/incidents`);
    const data = await res.json();

    setIncidents(data);

    if (data.length && selectedId === null) {
      setSelectedId(data[0].incident_id);
    }

  }, [selectedId]);

  useEffect(() => {

    loadIncidents();

  }, []);

  useEffect(() => {

    if (!selectedId) return;

    fetch(`${API_BASE}/incidents/${selectedId}/timeline`)
      .then(r => r.json())
      .then(setTimelineData);

    fetch(`${API_BASE}/incidents/${selectedId}/report`)
      .then(r => r.json())
      .then(d => setReport(d.report));

  }, [selectedId]);

  const runPipeline = async () => {

    setRunning(true);

    try {

      await fetch(`${API_BASE}/ingest?use_mock=true`, {
        method: "POST",
      });

      await fetch(`${API_BASE}/detect`, {
        method: "POST",
      });

      await fetch(`${API_BASE}/correlate`, {
        method: "POST",
      });

      await loadIncidents();

    } finally {

      setRunning(false);

    }

  };

  return (
    <div className="min-h-screen relative overflow-hidden bg-slate-950 text-slate-100">

  {/* Background */}

  <div className="absolute inset-0 bg-slate-950"></div>

  <div className="absolute inset-0 bg-[radial-gradient(circle_at_top,rgba(6,182,212,0.15),transparent_60%)]"></div>

  <div className="absolute inset-0 opacity-20 bg-[linear-gradient(rgba(255,255,255,0.03)_1px,transparent_1px),linear-gradient(90deg,rgba(255,255,255,0.03)_1px,transparent_1px)] bg-[size:40px_40px]"></div>

  <div className="relative z-10 flex flex-col h-screen">

    {/* Header */}

    <header className="backdrop-blur-xl border-b border-cyan-500/10 bg-slate-950/70">

      <div className="flex items-center justify-between px-8 py-5">

        <div className="flex items-center gap-4">

          <div className="rounded-2xl bg-cyan-500/10 p-3">

            <Shield size={34} className="text-cyan-300"/>

          </div>

          <div>

            <h1 className="text-3xl font-bold">
              AI SOC Copilot
            </h1>

            <p className="text-cyan-300 text-sm">
              Enterprise Security Operations Platform
            </p>

          </div>

        </div>

        <div className="flex gap-4 items-center">

          <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/20 px-4 py-2">

            <span className="text-emerald-400">
              ● Backend Online
            </span>

          </div>

          <button

            onClick={runPipeline}

            disabled={running}

            className="rounded-xl bg-cyan-500 px-6 py-3 text-slate-900 font-semibold hover:bg-cyan-400 transition"

          >

            {running ? "Running..." : "Run Pipeline"}

          </button>

        </div>

      </div>

    </header>

    {/* Dashboard */}

    <div className="grid grid-cols-5 gap-5 p-6">

      <StatCard

        title="Incidents"

        value={incidents.length}

        icon={<Activity className="text-cyan-300"/>}

      />

      <StatCard

        title="Critical"

        value={timelineData.detections.filter(d=>d.severity==="critical").length}

        color="text-red-400"

        icon={<AlertTriangle className="text-red-400"/>}

      />

      <StatCard

        title="High"

        value={timelineData.detections.filter(d=>d.severity==="high").length}

        color="text-orange-400"

        icon={<AlertTriangle className="text-orange-400"/>}

      />

      <StatCard

        title="Techniques"

        value={timelineData.detections.length}

        icon={<Cpu className="text-cyan-300"/>}

      />

      <StatCard

        title="AI"

        value="ONLINE"

        color="text-emerald-400"

        icon={<Sparkles className="text-emerald-400"/>}

      />

    </div>

    {/* Main */}

    <div className="flex flex-1 overflow-hidden">

      <IncidentList

        incidents={incidents}

        selectedId={selectedId}

        onSelect={setSelectedId}

      />

      <main className="flex-1 overflow-y-auto p-6 space-y-6">

        <Timeline

          mermaidCode={timelineData.mermaid}

        />

        <ReportPanel

          report={report}

          detections={timelineData.detections}

        />

        <ChatBox

          incidentId={selectedId}

        />

            </main>

    </div>

  </div>

</div>

  );
}

