import { useState } from 'react';
import { CalendarClock, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { DashboardPayload, ReconciledActivity } from '../types/hourglass';
import { formatSecondsSpan, formatUtcClock } from '../utils/duration';

interface TemporalSwimlaneProps {
  swimlane: DashboardPayload['swimlane'];
  onSelectLease?: (leaseId: string) => void;
}

const VERDICT_LABEL: Record<string, { label: string; tagClass: string }> = {
  COVERED_BY_LEASE: { label: 'Covered by Lease', tagClass: 'tag-emerald' },
  POST_EXPIRY_DRIFT: { label: 'Post-Expiry Token Drift', tagClass: 'tag-crimson' },
  PRE_ACTIVATION_CALL: { label: 'Pre-Window Execution', tagClass: 'tag-amber' },
  SCOPE_VIOLATION: { label: 'In-Window Scope Escape', tagClass: 'tag-crimson' },
  CONTEXT_DRIFT: { label: 'Mid-Lease IP / MFA Drift', tagClass: 'tag-crimson' },
  UNAPPROVED_SHADOW_ADMIN: { label: 'Zero-Lease Shadow Admin', tagClass: 'tag-crimson' },
};

export function TemporalSwimlane({ swimlane, onSelectLease }: TemporalSwimlaneProps) {
  const [selectedEvent, setSelectedEvent] = useState<ReconciledActivity | null>(() => {
    for (const tr of swimlane.tracks) {
      const breach = tr.events.find((e) => e.verdict !== 'COVERED_BY_LEASE');
      if (breach) return breach;
    }
    return swimlane.tracks[0]?.events[0] ?? null;
  });

  const startMs = new Date(swimlane.window_start).getTime();
  const endMs = new Date(swimlane.window_end).getTime();
  const nowMs = new Date(swimlane.now).getTime();
  const spanMs = Math.max(1, endMs - startMs);

  const pct = (iso: string) => {
    const ms = new Date(iso).getTime();
    return Math.max(1, Math.min(99, ((ms - startMs) / spanMs) * 100));
  };

  const nowPct = Math.max(0, Math.min(100, ((nowMs - startMs) / spanMs) * 100));
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) =>
    new Date(startMs + spanMs * f).toISOString(),
  );

  return (
    <section className="swimlane-card" aria-label="Temporal Lease & CloudTrail Swimlane">
      <div className="swimlane-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: 9, flexWrap: 'wrap' }}>
          <CalendarClock size={17} color="var(--indigo)" />
          <strong style={{ fontSize: '0.93rem' }}>Temporal Lease &amp; CloudTrail Swimlane</strong>
          <span className="tag tag-indigo tabular">NOW · {formatUtcClock(swimlane.now)} UTC</span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', fontSize: '0.74rem', color: 'var(--muted)' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 12, height: 8, borderRadius: 3, background: 'color-mix(in srgb, var(--emerald) 30%, transparent)', border: '1.5px solid var(--emerald)' }} />
            Active Lease
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 12, height: 8, borderRadius: 3, border: '1.5px dashed var(--faint)' }} />
            Expired / Revoked
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 9, height: 9, borderRadius: '50%', background: 'var(--emerald)' }} />
            Covered Call
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 9, height: 9, borderRadius: 2, background: 'var(--crimson)', transform: 'rotate(45deg)' }} />
            Out-of-Window / Scope Breach
          </span>
        </div>
      </div>

      {/* Time Ruler */}
      <div className="swimlane-ruler">
        <div style={{ padding: '7px 16px', fontWeight: 600, borderInlineEnd: '1px solid var(--border)' }}>
          IDENTITY &amp; ROLE
        </div>
        <div style={{ position: 'relative', display: 'flex', justifyContent: 'space-between', padding: '7px 12px' }}>
          {ticks.map((t, idx) => (
            <span key={idx} className="mono tabular">
              {formatUtcClock(t)}
            </span>
          ))}
        </div>
      </div>

      {/* Swimlane Rows */}
      {swimlane.tracks.map((track) => (
        <div key={track.track_id} className="swimlane-row">
          <div className="swimlane-actor">
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <strong style={{ fontSize: '0.82rem' }}>{track.principal.split('@')[0]}</strong>
              {track.has_violation && (
                <span className="tag tag-crimson" style={{ padding: '0 6px', fontSize: '0.66rem' }}>
                  Drift
                </span>
              )}
            </div>
            <div className="mono" style={{ fontSize: '0.71rem', color: 'var(--muted)' }}>
              {track.role_name}
            </div>
          </div>

          <div className="swimlane-track">
            {/* Vertical Indigo NOW Cursor */}
            <div className="swimlane-now-line" style={{ insetInlineStart: `${nowPct}%` }} />

            {/* Lease Window Calendar Blocks */}
            {track.leases.map((ls) => {
              if (!ls.starts_at || !ls.expires_at) return null;
              const endIso =
                ls.status === 'revoked' && ls.revoked_at ? ls.revoked_at : ls.expires_at;
              const left = pct(ls.starts_at);
              const right = pct(endIso);
              const width = Math.max(4, right - left);
              const barCls =
                ls.status === 'active'
                  ? 'bar-active'
                  : ls.status === 'revoked'
                    ? 'bar-revoked'
                    : 'bar-expired';
              return (
                <div
                  key={ls.lease_id}
                  className={`lease-bar ${barCls}`}
                  style={{ insetInlineStart: `${left}%`, width: `${width}%` }}
                  title={`${ls.lease_id} (${ls.ticket_id}) · ${ls.status}`}
                  onClick={() => onSelectLease?.(ls.lease_id)}
                >
                  <span className="mono">{ls.lease_id}</span>
                  <span>· {ls.ticket_id}</span>
                </div>
              );
            })}

            {/* CloudTrail Event Pins */}
            {track.events.map((ev) => {
              const x = pct(ev.event_time);
              const covered = ev.verdict === 'COVERED_BY_LEASE';
              const isSelected = selectedEvent?.event_id === ev.event_id;
              return (
                <button
                  key={ev.event_id}
                  type="button"
                  aria-label={`${ev.action} by ${ev.principal} (${ev.verdict})`}
                  title={`${formatUtcClock(ev.event_time)} UTC · ${ev.action} (${ev.verdict})`}
                  className={`event-pin ${covered ? 'pin-covered' : 'pin-breach'} ${isSelected ? 'pin-selected' : ''}`}
                  style={{ insetInlineStart: `${x}%` }}
                  onClick={() => setSelectedEvent(ev)}
                />
              );
            })}
          </div>
        </div>
      ))}

      {/* Selected Event Pin Callout Strip */}
      {selectedEvent && (
        <div
          style={{
            padding: '12px 20px',
            borderBlockStart: '1px solid var(--border)',
            background: 'var(--card-alt)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            flexWrap: 'wrap',
            fontSize: '0.8rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 9, flexWrap: 'wrap', minWidth: 0 }}>
            {selectedEvent.verdict === 'COVERED_BY_LEASE' ? (
              <CheckCircle2 size={15} color="var(--emerald)" />
            ) : (
              <ShieldAlert size={15} color="var(--crimson)" />
            )}
            <span
              className={`tag ${VERDICT_LABEL[selectedEvent.verdict]?.tagClass ?? 'tag-crimson'}`}
            >
              {VERDICT_LABEL[selectedEvent.verdict]?.label ?? selectedEvent.verdict}
            </span>
            <span className="mono" style={{ fontWeight: 650 }}>
              {selectedEvent.action}
            </span>
            <span style={{ color: 'var(--muted)' }}>on</span>
            <code className="mono" style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>
              {selectedEvent.resource_arn}
            </code>
            {selectedEvent.delta_seconds !== 0 && (
              <span className="tag tag-crimson tabular">
                {selectedEvent.delta_seconds > 0 ? '+' : '-'}
                {formatSecondsSpan(selectedEvent.delta_seconds)} drift
              </span>
            )}
            {selectedEvent.context_assurance === 'unverified_context' && (
              <span className="tag tag-amber">Unverified MFA/IP Telemetry</span>
            )}
          </div>

          <div style={{ fontSize: '0.76rem', color: 'var(--muted)', minWidth: 0 }}>
            {formatUtcClock(selectedEvent.event_time)} UTC · {selectedEvent.verdict_reason}
          </div>
        </div>
      )}
    </section>
  );
}
