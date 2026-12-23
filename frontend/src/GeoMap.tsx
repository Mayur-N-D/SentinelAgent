import { useState } from 'react';

export type GeoIpEntry = {
  ip: string;
  classification: string;
  geo_status: string;
  reason: string;
  lat: number | null;
  lon: number | null;
  country: string | null;
  city: string | null;
};

export function GeoMap({ geoIps }: { geoIps: GeoIpEntry[] }) {
  const [selectedIp, setSelectedIp] = useState<GeoIpEntry | null>(geoIps[0] || null);
  const plottable = geoIps.filter((g) => g.lat !== null && g.lon !== null);

  const project = (lat: number, lon: number) => ({
    x: ((lon + 180) / 360) * 720,
    y: ((90 - lat) / 180) * 320,
  });

  return (
    <section className="panel geomap-panel">
      <div className="panelhead">
        <h2>Source IP Geographic Mapping</h2>
        <span className="muted">
          {plottable.length} mapped · {geoIps.length - plottable.length} non-routable / unavailable
        </span>
      </div>

      <div className="geomap-grid">
        <div className="geomap-canvas">
          <svg viewBox="0 0 720 320" className="world-svg" role="img" aria-label="Source IP World Map">
            <rect width="720" height="320" fill="#020617" rx="8" />
            {[-60, -30, 0, 30, 60].map((lat) => {
              const y = ((90 - lat) / 180) * 320;
              return <line key={lat} x1="0" y1={y} x2="720" y2={y} stroke="#1e293b" strokeWidth="1" />;
            })}
            {[-120, -60, 0, 60, 120].map((lon) => {
              const x = ((lon + 180) / 360) * 720;
              return <line key={lon} x1={x} y1="0" x2={x} y2="320" stroke="#1e293b" strokeWidth="1" />;
            })}
            {/* Simplified continent silhouettes */}
            <path d="M90,65 L195,55 L220,110 L175,155 L145,140 L100,115 Z" fill="#0f172a" stroke="#334155" />
            <path d="M185,170 L245,175 L255,245 L215,285 L190,235 Z" fill="#0f172a" stroke="#334155" />
            <path d="M325,55 L410,50 L425,105 L350,110 L325,85 Z" fill="#0f172a" stroke="#334155" />
            <path d="M335,120 L420,120 L435,215 L375,245 L340,185 Z" fill="#0f172a" stroke="#334155" />
            <path d="M425,55 L605,55 L625,145 L515,165 L445,125 Z" fill="#0f172a" stroke="#334155" />
            <path d="M555,200 L635,200 L645,255 L565,260 Z" fill="#0f172a" stroke="#334155" />

            {plottable.map((g) => {
              const { x, y } = project(g.lat!, g.lon!);
              const isSel = selectedIp?.ip === g.ip;
              return (
                <g key={g.ip} onClick={() => setSelectedIp(g)} style={{ cursor: 'pointer' }}>
                  <circle cx={x} cy={y} r={isSel ? 8 : 5} fill="#ef4444" stroke="#f8fafc" strokeWidth="1.5" />
                  <text x={x + 10} y={y + 4} fill="#e2e8f0" fontSize="10">
                    {g.ip}
                  </text>
                </g>
              );
            })}
          </svg>
          {plottable.length === 0 && (
            <p className="muted geomap-note">
              No mappable public coordinates for this incident&apos;s IPs (private, reserved/RFC 5737, or GeoIP unavailable).
            </p>
          )}
        </div>

        <div className="geomap-list">
          {geoIps.map((g) => (
            <button
              key={g.ip}
              type="button"
              className={`geo-card ${selectedIp?.ip === g.ip ? 'active' : ''}`}
              onClick={() => setSelectedIp(g)}
            >
              <div className="geo-card-head">
                <b>{g.ip}</b>
                <span className={`geo-badge ${g.classification}`}>{g.classification.toUpperCase()}</span>
              </div>
              <small className="muted">
                {g.country || g.city ? `${g.city || ''} ${g.country || ''}` : g.reason}
              </small>
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}
