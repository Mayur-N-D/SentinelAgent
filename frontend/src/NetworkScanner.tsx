import { useEffect, useMemo, useState } from 'react';

type ScanProfile = {
  id: string;
  name: string;
  description: string;
  timeout_seconds: number;
};

type ScannerConfig = {
  available: boolean;
  nmap_version: string | null;
  reason?: string;
  profiles: ScanProfile[];
  allowed_targets: string[];
  max_timeout_seconds: number;
};

type ScanPort = {
  port: number;
  protocol: string;
  state: string;
  service: string;
  product: string;
  version: string;
};

type ScanHost = {
  host: string;
  hostname: string;
  state: string;
  ports: ScanPort[];
};

type NetworkScan = {
  id: string;
  target: string;
  profile: string;
  status: 'pending' | 'running' | 'completed' | 'failed' | 'timeout' | string;
  nmap_version: string | null;
  hosts_found: number;
  open_ports_count: number;
  results: ScanHost[];
  summary: string;
  error_message: string | null;
  duration_seconds: number | null;
  started_by: string;
  started_at: string | null;
  completed_at: string | null;
  created_at: string | null;
};

type PortRow = ScanPort & {
  host: string;
  hostname: string;
  hostState: string;
};

function statusBadgeClass(status: string): string {
  if (status === 'completed') return 'scan-status completed';
  if (status === 'running' || status === 'pending') return 'scan-status running';
  if (status === 'timeout') return 'scan-status timeout';
  return 'scan-status failed';
}

function portStateKind(state: string): 'open' | 'closed' | 'filtered' | 'other' {
  const s = (state || '').toLowerCase();
  if (s === 'open') return 'open';
  if (s === 'closed') return 'closed';
  if (s.includes('filtered')) return 'filtered';
  return 'other';
}

function isSensitiveServicePort(port: number): boolean {
  return [21, 22, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 6379, 9200, 27017].includes(
    port
  );
}

function formatTime(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString();
}

export function NetworkScanner({
  apiKey,
  role,
  onNotice,
}: {
  apiKey: string;
  role: string;
  onNotice: (msg: string) => void;
}) {
  const [config, setConfig] = useState<ScannerConfig | null>(null);
  const [scans, setScans] = useState<NetworkScan[]>([]);
  const [selected, setSelected] = useState<NetworkScan | null>(null);
  const [target, setTarget] = useState('127.0.0.1');
  const [profile, setProfile] = useState('quick');
  const [starting, setStarting] = useState(false);
  const [portFilter, setPortFilter] = useState<'all' | 'open' | 'closed' | 'filtered'>('all');
  const [search, setSearch] = useState('');
  const [expandedHosts, setExpandedHosts] = useState<Record<string, boolean>>({});
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(
    null
  );
  const [elapsedSec, setElapsedSec] = useState<number>(0);

  const canScan = ['analyst', 'admin'].includes(role);

  const loadConfig = async () => {
    try {
      const r = await fetch('/api/v1/scanner/config', {
        headers: { 'X-Operator-Key': apiKey },
      });
      if (!r.ok) return;
      const cfg: ScannerConfig = await r.json();
      setConfig(cfg);
      if (cfg.allowed_targets.length > 0 && !cfg.allowed_targets.includes(target)) {
        setTarget(cfg.allowed_targets[0]);
      }
      if (cfg.profiles.length > 0 && !cfg.profiles.some((p) => p.id === profile)) {
        setProfile(cfg.profiles[0].id);
      }
    } catch {
      // Handled gracefully by UI state
    }
  };

  const loadScans = async (selectId?: string) => {
    try {
      const r = await fetch('/api/v1/scanner/scans?limit=50', {
        headers: { 'X-Operator-Key': apiKey },
      });
      if (!r.ok) return;
      const list: NetworkScan[] = await r.json();
      setScans(list);
      const targetId = selectId || selected?.id;
      if (targetId) {
        const found = list.find((s) => s.id === targetId);
        if (found) setSelected(found);
      } else if (list.length > 0) {
        setSelected(list[0]);
      }
    } catch {
      // Ignore transient refresh failures
    }
  };

  useEffect(() => {
    if (!apiKey) return;
    loadConfig();
    loadScans();
  }, [apiKey]);

  const hasRunning = scans.some((s) => s.status === 'running' || s.status === 'pending');

  useEffect(() => {
    if (!apiKey || !hasRunning) return;
    const timer = setInterval(() => {
      if (!document.hidden) loadScans();
    }, 2000);
    return () => clearInterval(timer);
  }, [apiKey, hasRunning, selected?.id]);

  // Live elapsed timer for the currently selected running scan
  const isSelectedRunning = selected?.status === 'running' || selected?.status === 'pending';
  useEffect(() => {
    if (!isSelectedRunning || !selected?.started_at) {
      setElapsedSec(0);
      return;
    }
    const startMs = new Date(selected.started_at).getTime();
    const tick = () => setElapsedSec(Math.max(0, Math.round((Date.now() - startMs) / 1000)));
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [isSelectedRunning, selected?.started_at]);

  // Auto-expand the first host when switching scans
  useEffect(() => {
    if (!selected?.results?.length) {
      setExpandedHosts({});
      return;
    }
    setExpandedHosts({ [selected.results[0].host]: true });
  }, [selected?.id]);

  const activeProfile = config?.profiles.find((p) => p.id === profile);
  const selectedProfileMeta = config?.profiles.find((p) => p.id === selected?.profile);

  const startScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canScan) return;
    setStarting(true);
    setFeedback(null);
    try {
      const r = await fetch('/api/v1/scanner/scans', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Operator-Key': apiKey,
        },
        body: JSON.stringify({ target: target.trim(), profile }),
      });
      const data = await r.json().catch(() => ({ detail: r.statusText }));
      if (!r.ok) throw new Error(data.detail || r.statusText);
      const msg = `Scan started against ${data.target} (${data.profile}).`;
      setFeedback({ type: 'success', message: msg });
      onNotice(msg);
      setSelected(data);
      setPortFilter('all');
      setSearch('');
      await loadScans(data.id);
    } catch (err: any) {
      setFeedback({ type: 'error', message: err?.message || 'Failed to start scan.' });
    } finally {
      setStarting(false);
    }
  };

  const selectScan = async (scan: NetworkScan) => {
    setSelected(scan);
    setPortFilter('all');
    try {
      const r = await fetch(`/api/v1/scanner/scans/${scan.id}`, {
        headers: { 'X-Operator-Key': apiKey },
      });
      if (r.ok) {
        const fresh: NetworkScan = await r.json();
        setSelected(fresh);
      }
    } catch {
      // Keep cached scan entry
    }
  };

  const toggleHost = (hostIp: string) => {
    setExpandedHosts((prev) => ({ ...prev, [hostIp]: !prev[hostIp] }));
  };

  // Flatten and summarize all port rows for the selected scan
  const { allPorts, counts, uniqueServices } = useMemo(() => {
    const rows: PortRow[] = [];
    const c = { open: 0, closed: 0, filtered: 0, other: 0 };
    const services = new Set<string>();
    for (const h of selected?.results || []) {
      for (const p of h.ports || []) {
        rows.push({
          ...p,
          host: h.host,
          hostname: h.hostname,
          hostState: h.state,
        });
        const kind = portStateKind(p.state);
        c[kind] += 1;
        if (p.service && kind === 'open') services.add(p.service);
      }
    }
    return { allPorts: rows, counts: c, uniqueServices: Array.from(services).sort() };
  }, [selected]);

  const filteredPorts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allPorts.filter((row) => {
      if (portFilter !== 'all' && portStateKind(row.state) !== portFilter) return false;
      if (!q) return true;
      return (
        row.host.toLowerCase().includes(q) ||
        row.hostname.toLowerCase().includes(q) ||
        String(row.port).includes(q) ||
        row.service.toLowerCase().includes(q) ||
        row.product.toLowerCase().includes(q) ||
        row.protocol.toLowerCase().includes(q) ||
        row.state.toLowerCase().includes(q)
      );
    });
  }, [allPorts, portFilter, search]);

  const liveProgressPct = isSelectedRunning
    ? null
    : selected?.status === 'completed'
    ? 100
    : selected?.status === 'failed' || selected?.status === 'timeout'
    ? 100
    : 0;

  return (
    <div className="scanner-tab">
      {/* === 1. Scan Control Console === */}
      <section className="panel scanner-console">
        <div className="scanner-console-head">
          <div>
            <div className="eyebrow">ACTIVE RECONNAISSANCE · AUTHORIZED LAB SCOPE</div>
            <h2 className="scanner-title">Network Port Scanner</h2>
            <p className="muted scanner-policy">
              Controlled Nmap TCP connect scanning restricted to localhost and explicitly authorized
              lab hosts. Predefined safe profiles only — arbitrary arguments are blocked.
            </p>
          </div>
          <div className="scanner-engine-status">
            <span className={`scanner-engine-pill ${config?.available ? 'ready' : 'offline'}`}>
              <span className={`radar-dot ${config?.available ? 'ready' : 'offline'}`} />
              {config?.available
                ? `NMAP v${config.nmap_version || 'READY'}`
                : config
                ? 'ENGINE OFFLINE'
                : 'CHECKING ENGINE'}
            </span>
            {config && (
              <small className="muted">Max timeout {config.max_timeout_seconds}s</small>
            )}
          </div>
        </div>

        {config && !config.available && (
          <div className="email-feedback error" role="alert">
            {config.reason || 'Nmap executable is not available on the backend.'}
          </div>
        )}

        <form className="scanner-form" onSubmit={startScan}>
          <label className="scanner-field">
            <span>Target Host / IP</span>
            <input
              className="scanner-input mono"
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="127.0.0.1"
              required
              disabled={!canScan || starting}
            />
          </label>

          <label className="scanner-field">
            <span>Predefined Scan Profile</span>
            <select
              className="scanner-select"
              value={profile}
              onChange={(e) => setProfile(e.target.value)}
              disabled={!canScan || starting}
            >
              {(config?.profiles || []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} · max {p.timeout_seconds}s
                </option>
              ))}
            </select>
          </label>

          <div className="scanner-submit">
            <button
              className="scanner-launch-btn"
              type="submit"
              disabled={!canScan || starting || (config !== null && !config.available)}
            >
              {starting || isSelectedRunning ? (
                <span className="btn-inline">
                  <span className="btn-spinner" />
                  {starting ? 'Launching…' : 'Scan Running'}
                </span>
              ) : (
                '▶ Start Scan'
              )}
            </button>
          </div>
        </form>

        <div className="scanner-controls-footer">
          {config && config.allowed_targets.length > 0 && (
            <div className="scanner-chips">
              <span className="scanner-chip-label">Authorized targets:</span>
              {config.allowed_targets.map((t) => (
                <button
                  key={t}
                  type="button"
                  className={`scanner-chip mono ${target === t ? 'active' : ''}`}
                  onClick={() => setTarget(t)}
                  disabled={!canScan || starting}
                >
                  {t}
                </button>
              ))}
            </div>
          )}

          {activeProfile && (
            <div className="scanner-profile-bar">
              <span className="scanner-profile-tag">{activeProfile.id}</span>
              <span className="muted">{activeProfile.description}</span>
              <span className="scanner-timeout-pill">⏱ {activeProfile.timeout_seconds}s limit</span>
            </div>
          )}
        </div>

        {!canScan && (
          <div className="scanner-readonly-note">
            Read-only operator role ({role.toUpperCase()}): only Analyst and Admin accounts can
            launch scans.
          </div>
        )}

        {feedback && (
          <div
            className={`email-feedback ${feedback.type}`}
            role={feedback.type === 'error' ? 'alert' : 'status'}
          >
            {feedback.message}
          </div>
        )}
      </section>

      {/* === 2. Live Scan Status Monitor === */}
      <section className={`panel scanner-livebar ${isSelectedRunning ? 'is-running' : ''}`}>
        <div className="scanner-livebar-top">
          <div className="scanner-livebar-state">
            <span
              className={`radar-dot ${
                isSelectedRunning
                  ? 'scanning'
                  : selected?.status === 'completed'
                  ? 'ready'
                  : selected?.status === 'timeout'
                  ? 'warn'
                  : selected?.status === 'failed'
                  ? 'offline'
                  : 'idle'
              }`}
            />
            <div>
              <div className="scanner-live-label">
                {selected ? (
                  <>
                    <span className={statusBadgeClass(selected.status)}>
                      {selected.status.toUpperCase()}
                    </span>
                    <span className="mono scanner-live-target">{selected.target}</span>
                    <span className="scanner-profile-tag">
                      {selectedProfileMeta?.name || selected.profile}
                    </span>
                  </>
                ) : (
                  <>
                    <span className="scan-status idle">IDLE</span>
                    <span className="muted">No scan selected</span>
                  </>
                )}
              </div>
              <p className="scanner-live-msg mono">
                {isSelectedRunning
                  ? `[LIVE] Active TCP connect scan in progress · elapsed ${elapsedSec}s…`
                  : selected
                  ? selected.error_message || selected.summary
                  : '[READY] Choose an authorized target and profile above to start a scan.'}
              </p>
            </div>
          </div>

          {selected && (
            <div className="scanner-live-meta">
              <small className="muted">
                Operator: <b>{selected.started_by}</b>
              </small>
              <small className="muted">Started: {formatTime(selected.started_at)}</small>
            </div>
          )}
        </div>

        <div className="scanner-progress-track" aria-label="Scan progress">
          {liveProgressPct === null ? (
            <div className="scanner-progress-sweep" />
          ) : (
            <div
              className={`scanner-progress-fill ${selected?.status || 'idle'}`}
              style={{ width: `${liveProgressPct}%` }}
            />
          )}
        </div>
      </section>

      {/* === 3. Host Summary KPI Strip === */}
      <section className="scanner-kpis">
        <div className="scanner-kpi">
          <small>HOSTS DETECTED</small>
          <b>{selected ? selected.hosts_found : 0}</b>
          <span className="muted">Responsive targets</span>
        </div>
        <div className="scanner-kpi kpi-open">
          <small>OPEN PORTS</small>
          <b>{selected ? counts.open : 0}</b>
          <span className="muted">Accepting connections</span>
        </div>
        <div className="scanner-kpi kpi-filtered">
          <small>FILTERED / CLOSED</small>
          <b>{selected ? counts.filtered + counts.closed : 0}</b>
          <span className="muted">
            {counts.filtered} filtered · {counts.closed} closed
          </span>
        </div>
        <div className="scanner-kpi kpi-services">
          <small>SERVICES FOUND</small>
          <b>{uniqueServices.length}</b>
          <div className="scanner-kpi-tags">
            {uniqueServices.length > 0 ? (
              uniqueServices.slice(0, 4).map((svc) => (
                <span className="service-pill" key={svc}>
                  {svc}
                </span>
              ))
            ) : (
              <span className="muted">None detected</span>
            )}
          </div>
        </div>
        <div className="scanner-kpi">
          <small>SCAN DURATION</small>
          <b>
            {isSelectedRunning
              ? `${elapsedSec}s`
              : selected?.duration_seconds != null
              ? `${selected.duration_seconds}s`
              : '—'}
          </b>
          <span className="muted">
            {selected?.nmap_version ? `Nmap ${selected.nmap_version}` : 'TCP connect'}
          </span>
        </div>
      </section>

      {/* === 4. Main Results & History Workspace === */}
      <div className="scanner-workspace">
        {/* Left column: Results table + Expandable Host Details */}
        <div className="scanner-main-col">
          {/* Filterable Port Results Table */}
          <section className="panel scanner-panel">
            <div className="scanner-section-head">
              <div>
                <h2>Port Discovery Table</h2>
                <small className="muted">
                  Showing {filteredPorts.length} of {allPorts.length} discovered port entry(ies)
                </small>
              </div>
              <div className="scanner-toolbar">
                <input
                  className="scanner-search"
                  type="text"
                  placeholder="Filter IP, port, service…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                <div className="scanner-filter-pills">
                  <button
                    type="button"
                    className={`filterbtn ${portFilter === 'all' ? 'active' : ''}`}
                    onClick={() => setPortFilter('all')}
                  >
                    All ({allPorts.length})
                  </button>
                  <button
                    type="button"
                    className={`filterbtn pill-open ${portFilter === 'open' ? 'active' : ''}`}
                    onClick={() => setPortFilter('open')}
                  >
                    Open ({counts.open})
                  </button>
                  <button
                    type="button"
                    className={`filterbtn pill-closed ${portFilter === 'closed' ? 'active' : ''}`}
                    onClick={() => setPortFilter('closed')}
                  >
                    Closed ({counts.closed})
                  </button>
                  <button
                    type="button"
                    className={`filterbtn pill-filtered ${portFilter === 'filtered' ? 'active' : ''}`}
                    onClick={() => setPortFilter('filtered')}
                  >
                    Filtered ({counts.filtered})
                  </button>
                </div>
              </div>
            </div>

            {!selected ? (
              <div className="scanner-empty">
                <p>No scan selected.</p>
                <small className="muted">Start a scan or pick a run from Scan History.</small>
              </div>
            ) : isSelectedRunning && allPorts.length === 0 ? (
              <div className="scanner-empty">
                <div className="btn-spinner large" />
                <p>Scanning {selected.target}…</p>
                <small className="muted">Open ports and detected services will appear shortly.</small>
              </div>
            ) : selected.error_message && allPorts.length === 0 ? (
              <div className="email-feedback error" role="alert">
                {selected.error_message}
              </div>
            ) : filteredPorts.length === 0 ? (
              <div className="scanner-empty">
                <p>No ports match the current view.</p>
                <small className="muted">
                  {allPorts.length === 0
                    ? 'The scan completed without reporting open ports for the selected profile.'
                    : 'Try clearing the search query or switching the status filter to All.'}
                </small>
              </div>
            ) : (
              <div className="scanner-table-wrap">
                <table className="scanner-table">
                  <thead>
                    <tr>
                      <th>IP Address</th>
                      <th>Port</th>
                      <th>Protocol</th>
                      <th>Service</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredPorts.map((row) => {
                      const kind = portStateKind(row.state);
                      const sensitive = kind === 'open' && isSensitiveServicePort(row.port);
                      return (
                        <tr key={`${row.host}-${row.protocol}-${row.port}`} className={`row-${kind}`}>
                          <td>
                            <div className="cell-primary mono">{row.host}</div>
                            {row.hostname && <small className="cell-sub">{row.hostname}</small>}
                          </td>
                          <td>
                            <span className={`port-badge mono ${sensitive ? 'sensitive' : ''}`}>
                              {row.port}
                            </span>
                            {sensitive && (
                              <span className="exposure-tag" title="Common admin/DB/file-sharing port">
                                Key Service
                              </span>
                            )}
                          </td>
                          <td>
                            <span className="proto-badge mono">{row.protocol.toUpperCase()}</span>
                          </td>
                          <td>
                            <div className="cell-primary">{row.service || 'unknown'}</div>
                            {(row.product || row.version) && (
                              <small className="cell-sub">
                                {[row.product, row.version].filter(Boolean).join(' ')}
                              </small>
                            )}
                          </td>
                          <td>
                            <span className={`port-pill ${kind}`}>
                              <span className={`port-dot ${kind}`} />
                              {row.state.toUpperCase()}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Expandable Individual Host Details */}
          <section className="panel scanner-panel">
            <div className="panelhead">
              <h2>Host Breakdown &amp; Details</h2>
              <span className="muted">
                {selected?.results?.length || 0} host(s) · click to expand
              </span>
            </div>

            {!selected || !selected.results?.length ? (
              <p className="muted">
                Host details will populate here once a scan discovers responsive targets.
              </p>
            ) : (
              <div className="host-accordion-list">
                {selected.results.map((host) => {
                  const isOpen = !!expandedHosts[host.host];
                  const hOpen = host.ports.filter((p) => portStateKind(p.state) === 'open').length;
                  const hClosed = host.ports.filter((p) => portStateKind(p.state) === 'closed').length;
                  const hFiltered = host.ports.filter(
                    (p) => portStateKind(p.state) === 'filtered'
                  ).length;
                  const hServices = Array.from(
                    new Set(
                      host.ports
                        .filter((p) => portStateKind(p.state) === 'open' && p.service)
                        .map((p) => p.service)
                    )
                  );

                  return (
                    <div className={`host-card ${isOpen ? 'expanded' : ''}`} key={host.host}>
                      <button
                        type="button"
                        className="host-card-toggle"
                        aria-expanded={isOpen}
                        onClick={() => toggleHost(host.host)}
                      >
                        <div className="host-card-left">
                          <span className={`host-chevron ${isOpen ? 'open' : ''}`}>▸</span>
                          <div>
                            <div className="host-card-title">
                              <span className="mono">{host.host}</span>
                              {host.hostname && <small className="muted">({host.hostname})</small>}
                              <span className="scan-status completed">
                                {host.state.toUpperCase()}
                              </span>
                            </div>
                            <div className="host-card-services">
                              {hServices.length > 0 ? (
                                hServices.slice(0, 6).map((svc) => (
                                  <span className="service-pill" key={svc}>
                                    {svc}
                                  </span>
                                ))
                              ) : (
                                <small className="muted">No named open services</small>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="host-card-counts">
                          <span className="count-chip open">{hOpen} open</span>
                          {hClosed > 0 && <span className="count-chip closed">{hClosed} closed</span>}
                          {hFiltered > 0 && (
                            <span className="count-chip filtered">{hFiltered} filtered</span>
                          )}
                        </div>
                      </button>

                      {isOpen && (
                        <div className="host-card-body">
                          {host.ports.length === 0 ? (
                            <p className="muted">No port records captured for this host.</p>
                          ) : (
                            <div className="host-port-grid">
                              {host.ports.map((p) => {
                                const kind = portStateKind(p.state);
                                return (
                                  <div
                                    className={`host-port-item ${kind}`}
                                    key={`${host.host}-detail-${p.protocol}-${p.port}`}
                                  >
                                    <div className="host-port-top">
                                      <span className="mono host-port-num">
                                        {p.port}/{p.protocol}
                                      </span>
                                      <span className={`port-pill compact ${kind}`}>
                                        <span className={`port-dot ${kind}`} />
                                        {p.state.toUpperCase()}
                                      </span>
                                    </div>
                                    <div className="host-port-service">
                                      {p.service || 'unknown service'}
                                    </div>
                                    {(p.product || p.version) && (
                                      <small className="muted">
                                        {[p.product, p.version].filter(Boolean).join(' ')}
                                      </small>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>

        {/* Right column: Scan History */}
        <aside className="panel scanner-history-panel">
          <div className="panelhead">
            <h2>Scan History</h2>
            <span className={hasRunning ? 'live' : 'muted'}>
              {hasRunning ? '● LIVE · 2s' : `${scans.length} runs`}
            </span>
          </div>

          {scans.length === 0 ? (
            <div className="scanner-empty compact">
              <p className="muted">No scan history yet.</p>
            </div>
          ) : (
            <div className="scanner-history-list">
              {scans.map((s) => {
                const isActive = selected?.id === s.id;
                const dotKind =
                  s.status === 'completed'
                    ? 'ready'
                    : s.status === 'running' || s.status === 'pending'
                    ? 'scanning'
                    : s.status === 'timeout'
                    ? 'warn'
                    : 'offline';
                return (
                  <button
                    type="button"
                    key={s.id}
                    className={`history-card ${isActive ? 'active' : ''}`}
                    onClick={() => selectScan(s)}
                  >
                    <div className="history-card-top">
                      <div className="history-target">
                        <span className={`radar-dot small ${dotKind}`} />
                        <b className="mono">{s.target}</b>
                      </div>
                      <span className={statusBadgeClass(s.status)}>{s.status}</span>
                    </div>

                    <div className="history-card-mid">
                      <span className="scanner-profile-tag">{s.profile}</span>
                      <span className="muted">
                        {s.hosts_found} host(s) ·{' '}
                        <strong className={s.open_ports_count > 0 ? 'text-open' : ''}>
                          {s.open_ports_count} open
                        </strong>
                      </span>
                    </div>

                    <div className="history-card-foot">
                      <small className="muted">{formatTime(s.created_at)}</small>
                      <small className="history-cta">
                        {s.duration_seconds != null ? `${s.duration_seconds}s · ` : ''}
                        {isActive ? 'Viewing' : 'View →'}
                      </small>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
