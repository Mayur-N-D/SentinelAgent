import { useEffect, useRef, useState } from 'react';

export type LiveEvent = {
  id: string;
  event_type: string;
  source_ip: string;
  username?: string | null;
  action: string;
  outcome: string;
  severity: string;
  timestamp: string;
  is_malicious: boolean;
  detection_score: number;
  incident_id?: string | null;
};

export type EventStats = {
  window_minutes: number;
  total_events: number;
  malicious_events: number;
  incidents_created: number;
  events_per_minute: number;
  by_severity: Record<string, number>;
  by_event_type: Record<string, number>;
};

type ConnStatus = 'connecting' | 'connected' | 'reconnecting' | 'disconnected';

const TIME_WINDOWS = [
  { label: '5m', minutes: 5 },
  { label: '15m', minutes: 15 },
  { label: '1h', minutes: 60 },
  { label: '24h', minutes: 1440 },
];

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export function LiveMonitor({
  apiKey,
  onIncidentDetected,
}: {
  apiKey: string;
  onIncidentDetected?: () => void;
}) {
  const [windowMinutes, setWindowMinutes] = useState<number>(60);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [stats, setStats] = useState<EventStats | null>(null);
  const [liveIncidents, setLiveIncidents] = useState<number>(0);
  const [connStatus, setConnStatus] = useState<ConnStatus>('connecting');
  const retryDelayRef = useRef<number>(1000);
  const timerRef = useRef<number | null>(null);

  const fetchSnapshot = async (minutes: number) => {
    try {
      const headers = { 'X-Operator-Key': apiKey };
      const [evRes, stRes] = await Promise.all([
        fetch(`/api/v1/events?minutes=${minutes}&limit=60`, { headers }),
        fetch(`/api/v1/events/stats?minutes=${minutes}`, { headers }),
      ]);
      if (evRes.ok) {
        setEvents(await evRes.json());
      }
      if (stRes.ok) {
        const st: EventStats = await stRes.json();
        setStats(st);
        setLiveIncidents(st.incidents_created);
      }
    } catch {
      // Ignore transient fetch errors; SSE will continue
    }
  };

  useEffect(() => {
    if (!apiKey) return;
    fetchSnapshot(windowMinutes);
  }, [apiKey, windowMinutes]);

  useEffect(() => {
    if (!apiKey) return;
    let es: EventSource | null = null;
    let cancelled = false;

    const connect = () => {
      if (cancelled) return;
      setConnStatus((prev) => (prev === 'disconnected' ? 'connecting' : prev));
      es = new EventSource(`/api/v1/stream/events?api_key=${encodeURIComponent(apiKey)}`);

      es.addEventListener('connected', () => {
        retryDelayRef.current = 1000;
        setConnStatus('connected');
      });

      es.addEventListener('event.ingested', (e: MessageEvent) => {
        try {
          const ev: LiveEvent = JSON.parse(e.data);
          setEvents((prev) => [ev, ...prev].slice(0, 60));
          setStats((prev) => {
            if (!prev) return prev;
            const sev = ev.severity || 'info';
            return {
              ...prev,
              total_events: prev.total_events + 1,
              malicious_events: prev.malicious_events + (ev.is_malicious ? 1 : 0),
              by_severity: {
                ...prev.by_severity,
                [sev]: (prev.by_severity[sev] || 0) + 1,
              },
            };
          });
        } catch {
          // Ignore malformed event
        }
      });

      es.addEventListener('incident.detected', () => {
        setLiveIncidents((n) => n + 1);
        if (onIncidentDetected) onIncidentDetected();
      });

      es.onerror = () => {
        es?.close();
        if (cancelled) return;
        setConnStatus('reconnecting');
        const delay = retryDelayRef.current;
        retryDelayRef.current = Math.min(15000, delay * 2);
        timerRef.current = window.setTimeout(connect, delay);
      };
    };

    connect();

    return () => {
      cancelled = true;
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      es?.close();
      setConnStatus('disconnected');
    };
  }, [apiKey]);

  const maxSevCount = Math.max(
    1,
    ...SEVERITY_ORDER.map((s) => stats?.by_severity?.[s] || 0)
  );

  return (
    <section className="panel livemonitor">
      <div className="panelhead">
        <h2>Live event monitoring</h2>
        <div className="livecontrols">
          <div className="timefilters">
            {TIME_WINDOWS.map((w) => (
              <button
                key={w.minutes}
                type="button"
                className={windowMinutes === w.minutes ? 'filterbtn active' : 'filterbtn'}
                onClick={() => setWindowMinutes(w.minutes)}
              >
                {w.label}
              </button>
            ))}
          </div>
          <span className={`connstatus ${connStatus}`}>
            ● {connStatus.toUpperCase()}
          </span>
        </div>
      </div>

      <div className="livestats">
        <div>
          <b>{stats?.total_events ?? 0}</b>
          <small>Events ({windowMinutes}m)</small>
        </div>
        <div>
          <b>{stats?.malicious_events ?? 0}</b>
          <small>Malicious</small>
        </div>
        <div>
          <b>{liveIncidents}</b>
          <small>Live incidents</small>
        </div>
        <div>
          <b>{stats?.events_per_minute ?? 0}</b>
          <small>Events / min</small>
        </div>
      </div>

      <div className="livebody">
        <div className="sevchart">
          {SEVERITY_ORDER.map((sev) => {
            const count = stats?.by_severity?.[sev] || 0;
            const pct = Math.round((count / maxSevCount) * 100);
            return (
              <div className="sevrow" key={sev}>
                <span className={`severity ${sev}`}>{sev}</span>
                <div className="sevbar-track">
                  <div className={`sevbar-fill ${sev}`} style={{ width: `${pct}%` }} />
                </div>
                <small>{count}</small>
              </div>
            );
          })}
        </div>

        <div className="livefeed terminal">
          {events.length === 0 ? (
            <p className="terminal-muted">$ waiting for live telemetry stream...</p>
          ) : (
            events.map((ev) => {
              const ts = ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '--:--:--';
              return (
                <div className={`terminal-line ${ev.is_malicious ? 'malicious' : ''}`} key={ev.id}>
                  <span className="terminal-ts">[{ts}]</span>
                  <span className={`terminal-sev ${ev.severity}`}>{ev.severity.toUpperCase()}</span>
                  <span className="terminal-msg">
                    {ev.event_type}/{ev.action} src={ev.source_ip}
                    {ev.username ? ` user=${ev.username}` : ''} outcome={ev.outcome} score={ev.detection_score.toFixed(2)}
                  </span>
                </div>
              );
            })
          )}
        </div>
      </div>
    </section>
  );
}
