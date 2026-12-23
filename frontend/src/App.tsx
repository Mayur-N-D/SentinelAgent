import { useEffect, useState } from "react";
import { metricCards } from "./metrics";
import { LiveMonitor } from "./LiveMonitor";
import { IncidentTimeline, TimelineItem } from "./IncidentTimeline";
import { GeoMap, GeoIpEntry } from "./GeoMap";
import { PlaybooksPanel } from "./PlaybooksPanel";
import { NetworkScanner } from "./NetworkScanner";
type Persona = {
  name: string;
  operator_id: string;
  role: string;
  api_key: string;
};
type Incident = {
  id: string;
  title: string;
  severity: string;
  status: string;
  score: number;
  source_ip: string;
};
const api = async (path: string, key?: string, init: RequestInit = {}) => {
  const r = await fetch("/api/v1" + path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(key ? { "X-Operator-Key": key } : {}),
      ...(init.headers || {}),
    },
  });
  if (!r.ok)
    throw new Error(
      (await r.json().catch(() => ({ detail: r.statusText }))).detail ||
        r.statusText,
    );
  return r.status === 204 ? null : r.json();
};
export default function App() {
  const [demo, setDemo] = useState(false),
    [personas, setPersonas] = useState<Persona[]>([]),
    [key, setKey] = useState(sessionStorage.getItem("operatorKey") || ""),
    [me, setMe] = useState<any>(null),
    [incidents, setIncidents] = useState<Incident[]>([]),
    [selected, setSelected] = useState<Incident | null>(null),
    [investigation, setInvestigation] = useState<any>(null),
    [actions, setActions] = useState<any[]>([]),
    [metrics, setMetrics] = useState<any>(null),
    [readiness, setReadiness] = useState<any>(null),
    [similar, setSimilar] = useState<any[]>([]),
    [notice, setNotice] = useState(""),
    [simStatus, setSimStatus] = useState<{
      running: boolean;
      events_generated: number;
      incidents_created: number;
    }>({ running: false, events_generated: 0, incidents_created: 0 }),
    [activeTab, setActiveTab] = useState<
      "monitor" | "incidents" | "timeline" | "playbooks" | "scanner"
    >("monitor"),
    [timelineData, setTimelineData] = useState<{
      lanes: string[];
      items: TimelineItem[];
      geo_ips: GeoIpEntry[];
    } | null>(null),
    [aiReport, setAiReport] = useState<any>(null),
    [aiLoading, setAiLoading] = useState(false),
    [emailSending, setEmailSending] = useState(false),
    [emailFeedback, setEmailFeedback] = useState<{
      type: "success" | "error";
      message: string;
    } | null>(null);
  const refresh = async (k = key) => {
    if (!k) return;
    try {
      const [list, stats, ready, sim] = await Promise.all([
        api("/incidents", k),
        api("/metrics", k),
        api("/readiness", k),
        api("/demo/simulation/status", k).catch(() => ({
          running: false,
          events_generated: 0,
          incidents_created: 0,
        })),
      ]);
      setIncidents(list);
      setMetrics(stats);
      setReadiness(ready);
      setSimStatus(sim);
      if (selected) {
        const [inv, acts] = await Promise.all([
          api("/investigations/by-incident/" + selected.id, k),
          api("/incidents/" + selected.id + "/response-actions", k),
        ]);
        setInvestigation(inv);
        setActions(acts);
      }
    } catch (e: any) {
      setNotice(e.message);
    }
  };
  useEffect(() => {
    api("/demo/config")
      .then(async (x) => {
        setDemo(x.demo_mode);
        if (x.demo_mode) setPersonas(await api("/demo/personas"));
      })
      .catch(() => setDemo(false));
  }, []);
  useEffect(() => {
    if (key) {
      api("/auth/me", key)
        .then(setMe)
        .catch(() => {
          setKey("");
          sessionStorage.removeItem("operatorKey");
        });
    }
  }, [key]);
  useEffect(() => {
    if (!key) return;
    refresh();
    const timer = setInterval(() => {
      if (!document.hidden) refresh();
    }, 2000);
    return () => clearInterval(timer);
  }, [key, selected?.id]);
  const login = (p: Persona) => {
    sessionStorage.setItem("operatorKey", p.api_key);
    setKey(p.api_key);
    setMe({ name: p.name, role: p.role, operator_id: p.operator_id });
  };
  const logout = () => {
    sessionStorage.removeItem("operatorKey");
    setKey("");
    setMe(null);
    setSelected(null);
  };
  const downloadReport = async (format: "markdown" | "csv") => {
    if (!selected) return;
    try {
      const r = await fetch(
        `/api/v1/incidents/${selected.id}/report?format=${format}`,
        { headers: { "X-Operator-Key": key } },
      );
      if (!r.ok) throw new Error("Report export failed");
      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `incident-${selected.id}.${format === "markdown" ? "md" : "csv"}`;
      a.click();
      URL.revokeObjectURL(url);
      setNotice(`${format.toUpperCase()} incident report exported.`);
    } catch (e: any) {
      setNotice(e.message);
    }
  };
  const runAttack = async () => {
    try {
      const r = await api("/demo/simulate-attack", key, {
        method: "POST",
        body: JSON.stringify({ scenario: "brute_force", intensity: 140 }),
      });
      setNotice(
        `Generated ${r.events_generated} SSH events${r.incident ? " — incident detected" : ""}`,
      );
      await refresh();
    } catch (e: any) {
      setNotice(e.message);
    }
  };
  const toggleSimulation = async () => {
    try {
      const path = simStatus.running
        ? "/demo/simulation/stop"
        : "/demo/simulation/start";
      const res = await api(path, key, {
        method: "POST",
        body: simStatus.running
          ? undefined
          : JSON.stringify({ interval_seconds: 1.0 }),
      });
      setSimStatus(res);
      setNotice(
        res.running ? "Live simulation started." : "Live simulation stopped.",
      );
      await refresh();
    } catch (e: any) {
      setNotice(e.message);
    }
  };
  const investigate = async (i: Incident) => {
    setSelected(i);
    setActions([]);
    setAiReport(null);
    setEmailFeedback(null);
    setNotice("");
    try {
      let x = await api("/investigations/by-incident/" + i.id, key);
      if (!x) x = await api("/investigations/" + i.id, key, { method: "POST" });
      setInvestigation(x);
      setActions(await api("/incidents/" + i.id + "/response-actions", key));
      const [tl, rep] = await Promise.all([
        api("/incidents/" + i.id + "/timeline", key),
        api("/incidents/" + i.id + "/ai-report", key).catch(() => null),
      ]);
      setTimelineData(tl);
      setAiReport(rep);
    } catch (e: any) {
      setNotice(e.message);
    }
  };
  const generateAiReport = async () => {
    if (!selected) return;
    setAiLoading(true);
    setNotice("");
    try {
      const rep = await api("/incidents/" + selected.id + "/ai-report", key, {
        method: "POST",
      });
      setAiReport(rep);
      setNotice(
        `AI report generated via ${rep.provider.toUpperCase()} (${rep.model})`,
      );
    } catch (e: any) {
      setNotice(e.message);
    } finally {
      setAiLoading(false);
    }
  };
  const sendReportToAdmin = async () => {
    if (!selected) return;
    setEmailSending(true);
    setEmailFeedback(null);
    try {
      const res = await api(
        "/incidents/" + selected.id + "/report/email",
        key,
        { method: "POST" },
      );
      const msg = res?.message || "Incident report sent to admin.";
      setEmailFeedback({ type: "success", message: msg });
      setNotice(msg);
    } catch (e: any) {
      const msg = e?.message || "Failed to send incident report email.";
      setEmailFeedback({ type: "error", message: msg });
    } finally {
      setEmailSending(false);
    }
  };
  if (!key)
    return (
      <main className="login">
        <div className="brand">
          SENTINEL<span>AGENT</span>
        </div>
        <h1>Security operations, with human control.</h1>
        <p>
          Cybersecurity Incident Detection, Investigation &amp; Response System
        </p>
        {demo ? (
          <section className="cards">
            {personas.map((p) => (
              <button
                className="persona"
                key={p.operator_id}
                onClick={() => login(p)}
              >
                <b>Enter as {p.name}</b>
                <small>
                  {p.role.toUpperCase()} · {p.operator_id}
                </small>
              </button>
            ))}
          </section>
        ) : (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const v = (
                e.currentTarget.elements.namedItem("key") as HTMLInputElement
              ).value;
              sessionStorage.setItem("operatorKey", v);
              setKey(v);
            }}
          >
            <input name="key" type="password" placeholder="Operator API key" />
            <button>Connect operator</button>
          </form>
        )}
      </main>
    );
  return (
    <div className="shell">
      <header>
        <div className="brand">
          SENTINEL<span>AGENT</span>
        </div>
        <div className="user">
          <span>
            {me?.name} · {me?.role} · {me?.operator_id}
          </span>
          <span
            className={
              readiness?.worker?.ready && readiness?.mitre?.ready
                ? "readybadge"
                : "warnbadge"
            }
          >
            {readiness?.worker?.ready && readiness?.mitre?.ready
              ? "SYSTEM READY"
              : "CHECK READINESS"}
          </span>
          {demo && (
            <select
              value={me?.operator_id || ""}
              onChange={(e) => {
                const p = personas.find(
                  (x) => x.operator_id === e.target.value,
                );
                if (p) login(p);
              }}
            >
              {personas.map((p) => (
                <option key={p.operator_id} value={p.operator_id}>
                  {p.name} — {p.role}
                </option>
              ))}
            </select>
          )}
          <button className="secondary" onClick={logout}>
            Disconnect
          </button>
        </div>
      </header>
      <main>
        <div className="welcome">
          <div>
            <div className="eyebrow">SECURITY OPERATIONS CENTER</div>
            <h1>Incident overview</h1>
            <p>
              Monitor detections, investigate evidence and coordinate safe
              response.
            </p>
          </div>
          <div className="welcome-actions">
            <span className={`simbadge ${simStatus.running ? "running" : ""}`}>
              {simStatus.running
                ? `● SIMULATING · ${simStatus.events_generated} events`
                : `○ SIM IDLE${simStatus.events_generated ? ` · ${simStatus.events_generated} sent` : ""}`}
            </span>
            <button
              className={simStatus.running ? "secondary" : ""}
              onClick={toggleSimulation}
              disabled={!demo || !["analyst", "admin"].includes(me?.role)}
            >
              {simStatus.running
                ? "Stop Live Simulation"
                : "Start Live Simulation"}
            </button>
            <button
              onClick={runAttack}
              disabled={!demo || !["analyst", "admin"].includes(me?.role)}
            >
              Run demo detection
            </button>
          </div>
        </div>
        {notice && <div className="notice">{notice}</div>}
        {metrics && (
          <div className="metricstrip">
            {metricCards(metrics).map((card) => (
              <div key={card.label}>
                <b>{card.value}</b>
                <small>{card.label}</small>
              </div>
            ))}
          </div>
        )}
        <div className="workspace">
          <aside className="sidebar">
            <button
              type="button"
              className={activeTab === "monitor" ? "tabbtn active" : "tabbtn"}
              onClick={() => setActiveTab("monitor")}
            >
              Live Monitor
            </button>
            <button
              type="button"
              className={activeTab === "incidents" ? "tabbtn active" : "tabbtn"}
              onClick={() => setActiveTab("incidents")}
            >
              Incidents &amp; Response
            </button>
            <button
              type="button"
              className={activeTab === "timeline" ? "tabbtn active" : "tabbtn"}
              onClick={() => setActiveTab("timeline")}
            >
              Timeline &amp; Geo Map
            </button>
            <button
              type="button"
              className={activeTab === "playbooks" ? "tabbtn active" : "tabbtn"}
              onClick={() => setActiveTab("playbooks")}
            >
              Response Playbooks
            </button>
            <button
              type="button"
              className={activeTab === "scanner" ? "tabbtn active" : "tabbtn"}
              onClick={() => setActiveTab("scanner")}
            >
              Network Scanner
            </button>
          </aside>
          <div className="workspace-content">
            {activeTab === "monitor" && (
              <LiveMonitor
                apiKey={key}
                onIncidentDetected={() => refresh(key)}
              />
            )}
            {activeTab === "scanner" && (
              <NetworkScanner
                apiKey={key}
                role={me?.role || ""}
                onNotice={setNotice}
              />
            )}
            {activeTab === "playbooks" && (
              <PlaybooksPanel
                apiKey={key}
                role={me?.role || ""}
                operatorId={me?.operator_id || ""}
                selectedIncident={selected}
                onNotice={setNotice}
              />
            )}
            {activeTab === "timeline" &&
              (selected && timelineData ? (
                <div className="timeline-tab">
                  <IncidentTimeline
                    lanes={timelineData.lanes}
                    items={timelineData.items}
                    incidentTitle={selected.title}
                  />
                  <GeoMap geoIps={timelineData.geo_ips} />
                </div>
              ) : (
                <section className="panel">
                  <p className="muted">
                    Select an incident in Incidents &amp; Response to view its
                    Chronicle timeline and geographic IP map.
                  </p>
                </section>
              ))}
            {activeTab === "incidents" && (
              <div className="grid">
                <section className="panel">
                  <div className="panelhead">
                    <h2>Detected incidents</h2>
                    <span className="live">● LIVE · 2s</span>
                  </div>
                  {incidents.length === 0 ? (
                    <p className="muted">
                      No incidents yet. Run the demo detection to generate
                      synthetic SSH telemetry.
                    </p>
                  ) : (
                    incidents.map((i) => (
                      <button
                        className={
                          "incident " + (selected?.id === i.id ? "active" : "")
                        }
                        key={i.id}
                        onClick={() => investigate(i)}
                      >
                        <div>
                          <b>{i.title}</b>
                          <small>
                            {i.source_ip} · {i.status}
                          </small>
                        </div>
                        <span className={"severity " + i.severity}>
                          {i.severity}
                        </span>
                      </button>
                    ))
                  )}
                </section>
                <section className="panel">
                  <h2>Investigation</h2>
                  {selected ? (
                    <>
                      <h3>{selected.title}</h3>
                      <p className="muted">Incident {selected.id}</p>
                      {investigation ? (
                        <>
                          <p>{investigation.summary}</p>
                          <pre>
                            {JSON.stringify(investigation.findings, null, 2)}
                          </pre>
                          <button
                            onClick={async () => {
                              try {
                                const r = await api(
                                  "/response/" + selected.id + "/proposals",
                                  key,
                                  {
                                    method: "POST",
                                    body: JSON.stringify({
                                      action:
                                        "Temporarily block suspicious source IP",
                                      rationale:
                                        "Contain repeated suspicious SSH authentication attempts while preserving analyst oversight.",
                                      risk: "medium",
                                      impact:
                                        "May temporarily interrupt SSH access from the flagged source IP; analyst can review and reverse the simulated decision.",
                                    }),
                                  },
                                );
                                setNotice("Response proposal created: " + r.id);
                                await refresh();
                              } catch (e: any) {
                                setNotice(e.message);
                              }
                            }}
                            disabled={!["analyst", "admin"].includes(me?.role)}
                          >
                            Propose response
                          </button>
                          <div className="reporttools">
                            <button
                              onClick={generateAiReport}
                              disabled={
                                aiLoading ||
                                !["analyst", "admin"].includes(me?.role)
                              }
                            >
                              {aiLoading
                                ? "Generating AI Report…"
                                : aiReport
                                  ? "Regenerate AI Report"
                                  : "Generate AI Report"}
                            </button>
                            <button
                              onClick={sendReportToAdmin}
                              disabled={
                                emailSending ||
                                !["analyst", "admin"].includes(me?.role)
                              }
                            >
                              {emailSending
                                ? "Sending Report…"
                                : "Send Report to Admin"}
                            </button>
                            <button
                              className="secondary"
                              onClick={() => downloadReport("markdown")}
                            >
                              Export Markdown report
                            </button>
                            <button
                              className="secondary"
                              onClick={() => downloadReport("csv")}
                            >
                              Export CSV report
                            </button>
                          </div>
                          {emailFeedback && (
                            <div
                              className={`email-feedback ${emailFeedback.type}`}
                              role={
                                emailFeedback.type === "error"
                                  ? "alert"
                                  : "status"
                              }
                            >
                              {emailFeedback.message}
                            </div>
                          )}
                          {aiReport && (
                            <div className="aireport">
                              <div className="aireport-head">
                                <b>AI Incident Report</b>
                                <span className="aibadge">
                                  {aiReport.provider.toUpperCase()} ·{" "}
                                  {aiReport.model}
                                </span>
                              </div>
                              <p>
                                <b>Summary:</b>{" "}
                                {aiReport.report_data.incident_summary}
                              </p>
                              <p>
                                <b>What Happened:</b>{" "}
                                {aiReport.report_data.what_happened}
                              </p>
                              <p>
                                <b>ML Analysis:</b>{" "}
                                {aiReport.report_data.ml_analysis}
                              </p>
                              <p>
                                <b>Risk Assessment:</b>{" "}
                                {aiReport.report_data.risk_assessment}
                              </p>
                              <p>
                                <b>Conclusion:</b>{" "}
                                {aiReport.report_data.conclusion}
                              </p>
                              {aiReport.report_data.triggered_rules?.length >
                                0 && (
                                <div>
                                  <b>Triggered Rules:</b>
                                  <ul>
                                    {aiReport.report_data.triggered_rules.map(
                                      (r: string, idx: number) => (
                                        <li key={idx}>{r}</li>
                                      ),
                                    )}
                                  </ul>
                                </div>
                              )}
                              {aiReport.report_data.relevant_mitre_techniques
                                ?.length > 0 && (
                                <div>
                                  <b>MITRE ATT&amp;CK:</b>
                                  <ul>
                                    {aiReport.report_data.relevant_mitre_techniques.map(
                                      (m: string, idx: number) => (
                                        <li key={idx}>{m}</li>
                                      ),
                                    )}
                                  </ul>
                                </div>
                              )}
                              {aiReport.report_data
                                .recommended_investigation_steps?.length >
                                0 && (
                                <div>
                                  <b>Recommended Steps:</b>
                                  <ul>
                                    {aiReport.report_data.recommended_investigation_steps.map(
                                      (s: string, idx: number) => (
                                        <li key={idx}>{s}</li>
                                      ),
                                    )}
                                  </ul>
                                </div>
                              )}
                              {aiReport.report_data.missing_information
                                ?.length > 0 && (
                                <div className="aimissing">
                                  <b>Missing Information / Gaps:</b>
                                  <ul>
                                    {aiReport.report_data.missing_information.map(
                                      (g: string, idx: number) => (
                                        <li key={idx}>{g}</li>
                                      ),
                                    )}
                                  </ul>
                                </div>
                              )}
                            </div>
                          )}
                          <h3>Similar historical incidents</h3>
                          {similar.length ? (
                            <ul className="similar">
                              {similar.map((x) => (
                                <li key={x.id}>
                                  <b>{x.title}</b>
                                  <small>
                                    {x.severity} · {x.status} · similarity{" "}
                                    {Math.round(x.similarity * 100)}%
                                  </small>
                                </li>
                              ))}
                            </ul>
                          ) : (
                            <p className="muted">
                              No comparable historical incidents found.
                            </p>
                          )}
                          <h3>Response workflow</h3>
                          <div className="stepper">
                            <span>✓ Detect</span>
                            <span>✓ Investigate</span>
                            <span className={actions.length ? "current" : ""}>
                              Propose
                            </span>
                            <span>Approve</span>
                            <span>Simulate</span>
                            <span>Verify</span>
                            <span>Audit</span>
                          </div>
                          {actions.map((a) => (
                            <article className="action" key={a.id}>
                              <b>{a.action}</b>
                              <p className="muted">
                                Risk: {a.risk} · Impact:{" "}
                                {a.impact || "Not specified"}
                              </p>
                              <small>
                                {a.status.toUpperCase()} · proposed by{" "}
                                {a.proposed_by}
                                {a.approved_by
                                  ? " · approved by " + a.approved_by
                                  : ""}
                              </small>
                              {a.ledger && (
                                <p className="muted">
                                  SIMULATION ONLY · {a.ledger.rule_id} ·{" "}
                                  {a.ledger.target_ip}
                                  <br />
                                  SHA-256: {a.ledger.payload_sha256}
                                </p>
                              )}
                              <div className="actions">
                                {a.status === "proposed" &&
                                  ["approver", "admin"].includes(me?.role) &&
                                  a.proposed_by !== me?.operator_id && (
                                    <button
                                      onClick={async () => {
                                        try {
                                          await api(
                                            "/response/actions/" +
                                              a.id +
                                              "/approve",
                                            key,
                                            { method: "POST" },
                                          );
                                          await refresh();
                                        } catch (e: any) {
                                          setNotice(e.message);
                                        }
                                      }}
                                    >
                                      Approve
                                    </button>
                                  )}
                                {a.status === "approved" &&
                                  ["approver", "admin"].includes(me?.role) && (
                                    <button
                                      onClick={async () => {
                                        try {
                                          await api(
                                            "/response/actions/" +
                                              a.id +
                                              "/execute",
                                            key,
                                            { method: "POST" },
                                          );
                                          await refresh();
                                        } catch (e: any) {
                                          setNotice(e.message);
                                        }
                                      }}
                                    >
                                      Simulate response
                                    </button>
                                  )}
                                {a.status === "simulated" && (
                                  <>
                                    <button
                                      onClick={async () => {
                                        try {
                                          await api(
                                            "/response/actions/" +
                                              a.id +
                                              "/verify",
                                            key,
                                            { method: "POST" },
                                          );
                                          await refresh();
                                        } catch (e: any) {
                                          setNotice(e.message);
                                        }
                                      }}
                                    >
                                      Verify
                                    </button>
                                    <button
                                      className="secondary"
                                      onClick={async () => {
                                        try {
                                          const r = await api(
                                            "/response/actions/" +
                                              a.id +
                                              "/replay",
                                            key,
                                            { method: "POST" },
                                          );
                                          setNotice(
                                            `Attack replay: ${r.attempted} attempts, ${r.intercepted} intercepted`,
                                          );
                                        } catch (e: any) {
                                          setNotice(e.message);
                                        }
                                      }}
                                    >
                                      Replay attack
                                    </button>
                                  </>
                                )}
                                {a.status === "verified" && (
                                  <button
                                    onClick={async () => {
                                      try {
                                        const r = await api(
                                          "/response/actions/" +
                                            a.id +
                                            "/reconcile",
                                          key,
                                          { method: "POST" },
                                        );
                                        setNotice(
                                          "Reconciliation complete: incident " +
                                            r.incident_status,
                                        );
                                        await refresh();
                                      } catch (e: any) {
                                        setNotice(e.message);
                                      }
                                    }}
                                  >
                                    Reconcile incident
                                  </button>
                                )}
                              </div>
                            </article>
                          ))}
                          <button
                            className="secondary"
                            onClick={async () => {
                              try {
                                const r = await api(
                                  "/demo/audit/tamper-attempt/" + selected.id,
                                  key,
                                  { method: "POST" },
                                );
                                setNotice(
                                  r.blocked
                                    ? "Blocked by database immutability: " +
                                        r.error
                                    : r.error,
                                );
                              } catch (e: any) {
                                setNotice(e.message);
                              }
                            }}
                            disabled={
                              !demo || !["admin", "approver"].includes(me?.role)
                            }
                          >
                            Try to tamper with audit
                          </button>
                        </>
                      ) : (
                        <p className="muted">Preparing investigation…</p>
                      )}
                    </>
                  ) : (
                    <p className="muted">
                      Select an incident to inspect evidence and findings.
                    </p>
                  )}
                </section>
              </div>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}
