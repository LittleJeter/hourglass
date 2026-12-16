import type { DashboardPayload } from '../types/hourglass';
import { formatUtcClock } from '../utils/duration';

interface ChronometerDialProps {
  swimlane: DashboardPayload['swimlane'];
  leases: DashboardPayload['leases'];
  activities: DashboardPayload['activities'];
}

function polarToCartesian(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = ((angleDeg - 90) * Math.PI) / 180.0;
  return {
    x: cx + r * Math.cos(rad),
    y: cy + r * Math.sin(rad),
  };
}

function describeArc(cx: number, cy: number, r: number, startAngle: number, endAngle: number) {
  const clampedEnd = Math.max(startAngle + 3, Math.min(endAngle, startAngle + 355));
  const start = polarToCartesian(cx, cy, r, clampedEnd);
  const end = polarToCartesian(cx, cy, r, startAngle);
  const largeArcFlag = clampedEnd - startAngle <= 180 ? '0' : '1';
  return `M ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${r} ${r} 0 ${largeArcFlag} 0 ${end.x.toFixed(2)} ${end.y.toFixed(2)}`;
}

export function ChronometerDial({ swimlane, leases, activities }: ChronometerDialProps) {
  const cx = 120;
  const cy = 120;
  const outerR = 104;

  const startMs = new Date(swimlane.window_start).getTime();
  const endMs = new Date(swimlane.window_end).getTime();
  const spanMs = Math.max(1, endMs - startMs);

  // Map window [startMs, endMs] across a 300-degree chronometer sweep (-150deg to +150deg, leaving bottom 60deg for sub-dial label)
  const toAngle = (iso: string) => {
    const ms = new Date(iso).getTime();
    const frac = Math.max(0, Math.min(1, (ms - startMs) / spanMs));
    return -150 + frac * 300;
  };

  const nowAngle = toAngle(swimlane.now);
  const handTip = polarToCartesian(cx, cy, outerR - 8, nowAngle);
  const timedLeases = leases.filter((l) => l.starts_at && l.expires_at).slice(0, 4);

  // 31 bezel ticks across the 300-degree sweep
  const bezelTicks = Array.from({ length: 31 }, (_, i) => {
    const deg = -150 + i * 10;
    const major = i % 5 === 0;
    const p1 = polarToCartesian(cx, cy, outerR, deg);
    const p2 = polarToCartesian(cx, cy, outerR - (major ? 8 : 4), deg);
    return { deg, major, p1, p2 };
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
      <svg
        viewBox="0 0 240 240"
        role="img"
        aria-label="Radial JIT Lease Chronometer Dial"
        style={{ width: '100%', maxWidth: 236, height: 'auto', display: 'block' }}
      >
        {/* Dial Face & Outer Bezel Ring */}
        <circle
          cx={cx}
          cy={cy}
          r={outerR + 6}
          fill="var(--card-alt)"
          stroke="var(--border-strong)"
          strokeWidth="1.5"
        />
        <circle
          cx={cx}
          cy={cy}
          r={outerR - 10}
          fill="var(--card)"
          stroke="var(--border)"
          strokeWidth="1"
        />

        {/* 300-Degree Precision Bezel Ticks */}
        {bezelTicks.map((t) => (
          <line
            key={t.deg}
            x1={t.p1.x}
            y1={t.p1.y}
            x2={t.p2.x}
            y2={t.p2.y}
            stroke={t.major ? 'var(--text)' : 'var(--faint)'}
            strokeWidth={t.major ? 1.6 : 0.9}
          />
        ))}

        {/* Concentric Lease Arcs */}
        {timedLeases.map((ls, idx) => {
          const ringR = 84 - idx * 12;
          const endIso =
            ls.status === 'revoked' && ls.revoked_at ? ls.revoked_at : ls.expires_at!;
          const a1 = toAngle(ls.starts_at!);
          const a2 = toAngle(endIso);
          const color =
            ls.status === 'active'
              ? 'var(--emerald)'
              : ls.status === 'revoked'
                ? 'var(--crimson)'
                : 'var(--faint)';
          return (
            <g key={ls.lease_id}>
              <path
                d={describeArc(cx, cy, ringR, -150, 150)}
                fill="none"
                stroke="var(--border)"
                strokeWidth="5"
                strokeLinecap="round"
              />
              <path
                d={describeArc(cx, cy, ringR, a1, a2)}
                fill="none"
                stroke={color}
                strokeWidth="5.5"
                strokeDasharray={ls.status === 'active' ? undefined : '4 3'}
                strokeLinecap="round"
              />
            </g>
          );
        })}

        {/* CloudTrail Breach Diamonds, Clock-Skew Amber Dots, & Covered Dots on Outer Track */}
        {activities.map((ev) => {
          const ang = toAngle(ev.event_time);
          const isSkew = ev.verdict === 'BOUNDARY_CLOCK_SKEW';
          const isBreach = ev.verdict !== 'COVERED_BY_LEASE' && !isSkew;
          const pt = polarToCartesian(cx, cy, isBreach ? outerR - 3 : 90, ang);
          return isBreach ? (
            <rect
              key={ev.event_id}
              x={pt.x - 3.8}
              y={pt.y - 3.8}
              width={7.6}
              height={7.6}
              fill="var(--crimson)"
              stroke="var(--card)"
              strokeWidth="1.2"
              transform={`rotate(45 ${pt.x} ${pt.y})`}
            />
          ) : (
            <circle
              key={ev.event_id}
              cx={pt.x}
              cy={pt.y}
              r={isSkew ? 3.5 : 3.2}
              fill={isSkew ? 'var(--amber)' : 'var(--emerald)'}
              stroke="var(--card)"
              strokeWidth="1"
            />
          );
        })}

        {/* Sweeping Signal-Vermilion NOW Hand */}
        <line
          x1={cx}
          y1={cy}
          x2={handTip.x}
          y2={handTip.y}
          stroke="var(--crimson)"
          strokeWidth="2"
          strokeLinecap="round"
        />
        <circle cx={cx} cy={cy} r="4.5" fill="var(--crimson)" />
        <circle cx={cx} cy={cy} r="1.8" fill="var(--card)" />

        {/* Sub-Dial Digital Readout */}
        <text
          x={cx}
          y={cy + 36}
          textAnchor="middle"
          fill="var(--text)"
          fontSize="12.5"
          fontWeight="780"
          fontFamily="'SF Mono', ui-monospace, monospace"
        >
          {formatUtcClock(swimlane.now)} UTC
        </text>
        <text
          x={cx}
          y={cy + 50}
          textAnchor="middle"
          fill="var(--muted)"
          fontSize="7.8"
          fontWeight="700"
          letterSpacing="0.1em"
        >
          CHRONO SWEEP
        </text>
      </svg>

      <div
        style={{
          width: '100%',
          display: 'flex',
          justifyContent: 'space-between',
          fontSize: '0.68rem',
          fontWeight: 700,
          color: 'var(--muted)',
        }}
        className="mono tabular"
      >
        <span>START {formatUtcClock(swimlane.window_start)}</span>
        <span style={{ color: 'var(--crimson)' }}>● NOW</span>
        <span>END {formatUtcClock(swimlane.window_end)}</span>
      </div>
    </div>
  );
}
