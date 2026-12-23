import { useMemo, useState } from 'react';

export type TimelineItem = {
  id: string;
  lane: string;
  category: string;
  title: string;
  severity: string;
  timestamp: string | null;
  source_ip: string | null;
  details: Record<string, any>;
};

const LANE_COLORS: Record<string, string> = {
  'Security Events': '#38bdf8',
  Detections: '#ef4444',
  'Incident Updates': '#a855f7',
  'Response Actions': '#22c55e',
};

export function IncidentTimeline({
  lanes,
  items,
  incidentTitle,
}: {
  lanes: string[];
  items: TimelineItem[];
  incidentTitle: string;
}) {
  const [search, setSearch] = useState('');
  const [selectedIdx, setSelectedIdx] = useState<number>(0);
  const [zoom, setZoom] = useState<number>(1);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (it) =>
        it.title.toLowerCase().includes(q) ||
        it.category.toLowerCase().includes(q) ||
        (it.source_ip || '').toLowerCase().includes(q) ||
        it.lane.toLowerCase().includes(q)
    );
  }, [items, search]);

  const activeItem = filtered[selectedIdx] || filtered[0] || null;

  const { minTs, spanMs } = useMemo(() => {
    const times = filtered
      .map((it) => (it.timestamp ? new Date(it.timestamp).getTime() : NaN))
      .filter((t) => !Number.isNaN(t));
    if (times.length === 0) return { minTs: Date.now(), spanMs: 60000 };
    const min = Math.min(...times);
    const max = Math.max(...times);
    return { minTs: min, spanMs: Math.max(1000, max - min) };
  }, [filtered]);

  const getPosPct = (ts: string | null) => {
    if (!ts) return 50;
    const t = new Date(ts).getTime();
    if (Number.isNaN(t)) return 50;
    return Math.min(96, Math.max(4, ((t - minTs) / spanMs) * 92 + 4));
  };

  const activePct = activeItem ? getPosPct(activeItem.timestamp) : null;

  return (
    <div className="chronicle-shell">
      <div className="chronicle-topbar">
        <div>
          <span className="eyebrow">INVESTIGATION TIMELINE</span>
          <h3>Chronicle · {incidentTitle}</h3>
        </div>
        <input
          className="chronicle-search"
          type="text"
          placeholder="Search actions, IPs, rules..."
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setSelectedIdx(0);
          }}
        />
        <div className="chronicle-controls">
          <button type="button" onClick={() => setZoom((z) => Math.max(1, z - 0.5))}>
            -
          </button>
          <button type="button" onClick={() => setZoom(1)}>
            Reset
          </button>
          <button type="button" onClick={() => setZoom((z) => Math.min(3, z + 0.5))}>
            +
          </button>
        </div>
      </div>

      <div className="chronicle-main">
        <div className="chronicle-canvas" style={{ minWidth: `${100 * zoom}%` }}>
          <div className="chronicle-axis">
            <span>{new Date(minTs).toLocaleTimeString()}</span>
            <span>{new Date(minTs + spanMs / 2).toLocaleTimeString()}</span>
            <span>{new Date(minTs + spanMs).toLocaleTimeString()}</span>
          </div>

          <div className="chronicle-lanes">
            {activePct !== null && (
              <div className="chronicle-playhead" style={{ left: `${activePct}%` }} />
            )}
            {lanes.map((lane) => {
              const laneItems = filtered.filter((it) => it.lane === lane);
              const color = LANE_COLORS[lane] || '#94a3b8';
              return (
                <div className="chronicle-lane" key={lane}>
                  <div className="lane-label">
                    <span className="lane-dot" style={{ background: color }} />
                    <span>{lane}</span>
                  </div>
                  <div className="lane-track">
                    {laneItems.map((it) => {
                      const idx = filtered.indexOf(it);
                      const left = getPosPct(it.timestamp);
                      const isSel = activeItem?.id === it.id;
                      return (
                        <button
                          key={it.id}
                          type="button"
                          title={`${it.title} (${it.timestamp || ''})`}
                          className={`lane-marker ${isSel ? 'selected' : ''}`}
                          style={{ left: `${left}%`, background: color }}
                          onClick={() => setSelectedIdx(idx)}
                        />
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="chronicle-scrubber">
            <button
              type="button"
              disabled={selectedIdx <= 0}
              onClick={() => setSelectedIdx((i) => Math.max(0, i - 1))}
            >
              ◀ Prev
            </button>
            <input
              type="range"
              min={0}
              max={Math.max(0, filtered.length - 1)}
              value={Math.min(selectedIdx, Math.max(0, filtered.length - 1))}
              onChange={(e) => setSelectedIdx(Number(e.target.value))}
            />
            <button
              type="button"
              disabled={selectedIdx >= filtered.length - 1}
              onClick={() => setSelectedIdx((i) => Math.min(filtered.length - 1, i + 1))}
            >
              Next ▶
            </button>
            <small>
              {filtered.length ? `${selectedIdx + 1} / ${filtered.length}` : '0 / 0'}
            </small>
          </div>
        </div>

        <aside className="chronicle-inspector">
          <div className="eyebrow">SELECTED EVENT</div>
          {activeItem ? (
            <>
              <h4>{activeItem.title}</h4>
              <span className={`severity ${activeItem.severity}`}>{activeItem.severity}</span>
              <p className="muted">
                {activeItem.lane} · {activeItem.category}
              </p>
              <p className="muted">
                {activeItem.timestamp
                  ? new Date(activeItem.timestamp).toLocaleString()
                  : 'No timestamp'}
              </p>
              {activeItem.source_ip && (
                <p className="muted">Source IP: {activeItem.source_ip}</p>
              )}
              <pre>{JSON.stringify(activeItem.details, null, 2)}</pre>
            </>
          ) : (
            <p className="muted">No matching events in timeline.</p>
          )}
        </aside>
      </div>
    </div>
  );
}
