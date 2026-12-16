import { useState } from 'react';
import { CheckCircle2, Clock, ShieldAlert } from 'lucide-react';
import type { DashboardPayload, ReconciledActivity } from '../types/hourglass';
import { formatSecondsSpan, formatUtcClock } from '../utils/duration';

interface TemporalSwimlaneProps {
  swimlane: DashboardPayload['swimlane'];
  onSelectLease?: (leaseId: string) => void;
}

const VERDICT_LABEL: Record<string, { label: string; tagClass: string }> = {
  COVERED_BY_LEASE: { label: 'Covered', tagClass: 'tag-emerald' },
  BOUNDARY_CLOCK_SKEW: { label: 'Clock-Skew Grace (<60s)', tagClass: 'tag-amber' },
  POST_EXPIRY_DRIFT: { label: 'Post-Expiry Drift', tagClass: 'tag-crimson' },
  PRE_ACTIVATION_CALL: { label: 'Pre-Window Call', tagClass: 'tag-amber' },
  SCOPE_VIOLATION: { label: 'Scope Escape', tagClass: 'tag-crimson' },
  CONTEXT_DRIFT: { label: 'IP / MFA Drift', tagClass: 'tag-crimson' },
  UNAPPROVED_SHADOW_ADMIN: { label: 'Zero-Lease Shadow', tagClass: 'tag-crimson' },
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
    return Math.max(1.5, Math.min(98.5, ((ms - startMs) / spanMs) * 100));
  };

  const nowPct = Math.max(0, Math.min(100, ((nowMs - startMs) / spanMs) * 100));
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) =>
    new Date(startMs + spanMs * f).toISOString(),
  );

  return (
    <section className="tape-card" aria-label="Temporal Chart-Recorder Tape">
      <div className="tape-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span className="eyebrow" style={{ color: 'var(--text)' }}>
            CHRONOGRAPH TAPE · LEASE WINDOWS VS. CLOUDTRAIL CALLS
          </span>
        </div>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 12,
            flexWrap: 'wrap',
            fontSize: '0.71rem',
            fontWeight: 650,
            color: 'var(--muted)',
          }}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 11, height: 7, border: '1.5px solid var(--emerald)', background: 'color-mix(in srgb, var(--emerald) 20%, transparent)' }} />
            Active Window
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 11, height: 7, border: '1.5px dashed var(--muted)' }} />
            Expired
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: 'var(--emerald)' }} />
            In-Contract
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: 'var(--amber)' }} />
            Clock-Skew (&lt;60s)
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 8, height: 8, background: 'var(--crimson)', transform: 'rotate(45deg)' }} />
            Temporal / Scope Breach
          </span>
        </div>
      </div>

      <div className="tape-ruler">
        <div style={{ padding: '6px 14px', borderInlineEnd: '1px solid var(--border-strong)' }}>
          PRINCIPAL / ROLE
        </div>
        <div style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 12px' }}>
          {ticks.map((t, idx) => (
            <span key={idx} className="mono tabular">
              {formatUtcClock(t)}
            </span>
          ))}
        </div>
      </div>

      {swimlane.tracks.map((track) => (
        <div key={track.track_id} className="tape-row">
          <div className="tape-actor">
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <strong style={{ fontSize: '0.81rem' }}>{track.principal.split('@')[0]}</strong>
              {track.has_violation && <span className="tag tag-crimson">BREACH</span>}
            </div>
            <div className="mono" style={{ fontSize: '0.69rem', color: 'var(--muted)' }}>
              {track.role_name}
            </div>
          </div>

          <div className="tape-track">
            <div className="tape-now-cursor" style={{ insetInlineStart: `${nowPct}%` }} />

            {track.leases.map((ls) => {
              if (!ls.starts_at || !ls.expires_at) return null;
              const endIso =
                ls.status === 'revoked' && ls.revoked_at ? ls.revoked_at : ls.expires_at;
              const left = pct(ls.starts_at);
              const right = pct(endIso);
              const width = Math.max(4.5, right - left);
              const barCls =
                ls.status === 'active'
                  ? 'bar-active'
                  : ls.status === 'revoked'
                    ? 'bar-revoked'
                    : 'bar-expired';
              return (
                <div
                  key={ls.lease_id}
                  className={`tape-bar ${barCls}`}
                  style={{ insetInlineStart: `${left}%`, width: `${width}%` }}
                  title={`${ls.lease_id} (${ls.ticket_id}) · ${ls.status}`}
                  onClick={() => onSelectLease?.(ls.lease_id)}
                >
                  <span className="mono">{ls.lease_id}</span>
                  <span>· {ls.ticket_id}</span>
                </div>
              );
            })}

            {track.events.map((ev) => {
              const x = pct(ev.event_time);
              const pinCls =
                ev.verdict === 'COVERED_BY_LEASE'
                  ? 'pin-covered'
                  : ev.verdict === 'BOUNDARY_CLOCK_SKEW'
                    ? 'pin-skew'
                    : 'pin-breach';
              const isSelected = selectedEvent?.event_id === ev.event_id;
              return (
                <button
                  key={ev.event_id}
                  type="button"
                  aria-label={`${ev.action} by ${ev.principal} (${ev.verdict})`}
                  title={`${formatUtcClock(ev.event_time)} UTC · ${ev.action}`}
                  className={`tape-pin ${pinCls} ${isSelected ? 'pin-selected' : ''}`}
                  style={{ insetInlineStart: `${x}%` }}
                  onClick={() => setSelectedEvent(ev)}
                />
              );
            })}
          </div>
        </div>
      ))}

      {selectedEvent && (
        <div
          style={{
            padding: '11px 16px',
            borderBlockStart: '1.5px solid var(--border-strong)',
            background: 'var(--card-alt)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 10,
            flexWrap: 'wrap',
            fontSize: '0.78rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 }}>
            {selectedEvent.verdict === 'COVERED_BY_LEASE' ? (
              <CheckCircle2 size={14} color="var(--emerald)" />
            ) : selectedEvent.verdict === 'BOUNDARY_CLOCK_SKEW' ? (
              <Clock size={14} color="var(--amber)" />
            ) : (
              <ShieldAlert size={14} color="var(--crimson)" />
            )}
            <span
              className={`tag ${VERDICT_LABEL[selectedEvent.verdict]?.tagClass ?? 'tag-crimson'}`}
            >
              {VERDICT_LABEL[selectedEvent.verdict]?.label ?? selectedEvent.verdict}
            </span>
            <strong className="mono">{selectedEvent.action}</strong>
            <code className="mono" style={{ fontSize: '0.73rem', color: 'var(--muted)' }}>
              {selectedEvent.resource_arn}
            </code>
            {selectedEvent.delta_seconds !== 0 && (
              <span
                className={`tag ${selectedEvent.verdict === 'BOUNDARY_CLOCK_SKEW' ? 'tag-amber' : 'tag-crimson'} tabular`}
              >
                {selectedEvent.delta_seconds > 0 ? '+' : '-'}
                {formatSecondsSpan(selectedEvent.delta_seconds)}
              </span>
            )}
            {(selectedEvent.delivery_lag_seconds ?? 0) >= 60 && (
              <span
                className="tag tag-indigo tabular"
                title={`CloudTrail ingested_at lagged eventTime by ${selectedEvent.delivery_lag_seconds}s`}
              >
                +{formatSecondsSpan(selectedEvent.delivery_lag_seconds ?? 0)} CloudTrail lag
              </span>
            )}
            {selectedEvent.context_assurance === 'unverified_context' && (
              <span className="tag tag-amber">Unverified MFA</span>
            )}
          </div>
          <div style={{ fontSize: '0.74rem', color: 'var(--muted)', minWidth: 0 }}>
            {formatUtcClock(selectedEvent.event_time)} UTC · {selectedEvent.verdict_reason}
          </div>
        </div>
      )}
    </section>
  );
}
