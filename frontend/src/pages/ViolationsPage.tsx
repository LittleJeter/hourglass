import { useState } from 'react';
import { CheckCircle2, Code2, Copy, OctagonX, ShieldAlert } from 'lucide-react';
import { api } from '../api/client';
import type { DashboardPayload, ViolationAlertItem } from '../types/hourglass';
import { formatSecondsSpan, formatUtcClock } from '../utils/duration';

interface ViolationsPageProps {
  alerts: ViolationAlertItem[];
  onUpdated: (dash: DashboardPayload) => void;
  onNotify: (msg: string) => void;
}

export function ViolationsPage({ alerts, onUpdated, onNotify }: ViolationsPageProps) {
  const [filter, setFilter] = useState<string>('all');
  const [expandedEventId, setExpandedEventId] = useState<number | null>(null);
  const [notesMap, setNotesMap] = useState<Record<number, string>>({});
  const [busyId, setBusyId] = useState<number | null>(null);

  const filtered = alerts.filter((a) => {
    if (filter === 'open') return a.status !== 'resolved';
    if (filter === 'post_expiry') return a.verdict === 'POST_EXPIRY_DRIFT';
    if (filter === 'shadow') return a.verdict === 'UNAPPROVED_SHADOW_ADMIN';
    if (filter === 'scope')
      return a.verdict === 'SCOPE_VIOLATION' || a.verdict === 'CONTEXT_DRIFT';
    return true;
  });

  const handleTriage = async (
    al: ViolationAlertItem,
    opts: {
      status?: 'open' | 'investigating' | 'resolved';
      execute_kill_switch?: boolean;
      saveNote?: boolean;
    },
  ) => {
    setBusyId(al.id);
    try {
      const dash = await api.triageAlert(al.id, {
        status: opts.status,
        analyst_notes: opts.saveNote ? (notesMap[al.id] ?? al.analyst_notes) : undefined,
        execute_kill_switch: opts.execute_kill_switch,
      });
      onUpdated(dash);
      if (opts.execute_kill_switch) {
        onNotify(`Minted AWSRevokeOlderSessions kill-switch on ${al.role_name} (alert left open for review)`);
      } else if (opts.status) {
        onNotify(`Alert #${al.id} marked ${opts.status}`);
      } else {
        onNotify('Saved analyst note');
      }
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 12,
          flexWrap: 'wrap',
        }}
      >
        <div>
          <h2 style={{ margin: 0, fontSize: '1.15rem', fontWeight: 700 }}>
            Out-of-Window &amp; Scope Violation Triage
          </h2>
          <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
            Containment logs onto each alert without auto-closing — human disposition required
          </div>
        </div>

        <div className="seg-group" role="group" aria-label="Filter violation alerts">
          {(
            [
              ['all', 'All'],
              ['open', 'Open / Triage'],
              ['post_expiry', 'Post-Expiry'],
              ['shadow', 'Zero-Lease Shadow'],
              ['scope', 'Scope & IP Escape'],
            ] as const
          ).map(([val, lbl]) => (
            <button
              key={val}
              type="button"
              className="seg-btn"
              aria-pressed={filter === val}
              onClick={() => setFilter(val)}
            >
              {lbl}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="hg-card" style={{ textAlign: 'center', padding: 36, color: 'var(--muted)' }}>
          <CheckCircle2 size={24} color="var(--emerald)" style={{ marginBottom: 8 }} />
          <div style={{ fontWeight: 650, color: 'var(--text)' }}>
            Zero Temporal or Scope Violations in This Filter
          </div>
          <div style={{ fontSize: '0.82rem', marginTop: 4 }}>
            All audited privileged API calls executed inside approved JIT lease windows and scopes.
          </div>
        </div>
      ) : (
        <div style={{ display: 'grid', gap: 12 }}>
          {filtered.map((al) => {
            const sevTag =
              al.severity === 'critical'
                ? 'tag-crimson'
                : al.severity === 'high'
                  ? 'tag-amber'
                  : 'tag-indigo';
            const noteVal = notesMap[al.id] ?? al.analyst_notes;
            const isExpanded = expandedEventId === al.id;

            return (
              <div
                key={al.id}
                className="hg-card"
                style={{
                  borderInlineStart: `4px solid ${
                    al.status === 'resolved'
                      ? 'var(--emerald)'
                      : al.severity === 'critical'
                        ? 'var(--crimson)'
                        : 'var(--amber)'
                  }`,
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'flex-start',
                    gap: 12,
                    flexWrap: 'wrap',
                    marginBottom: 8,
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap', marginBottom: 4 }}>
                      <span className={`tag ${sevTag}`}>{al.severity.toUpperCase()}</span>
                      <span className="tag mono">{al.rule_id}</span>
                      <span className="tag mono">{al.mitre_technique}</span>
                      <span className="tag tag-crimson">{al.verdict.replaceAll('_', ' ')}</span>
                      {al.delta_seconds !== 0 && (
                        <span className="tag tag-crimson tabular">
                          {al.delta_seconds > 0 ? '+' : '-'}
                          {formatSecondsSpan(al.delta_seconds)}
                        </span>
                      )}
                      {al.event_detail?.context_assurance === 'unverified_context' && (
                        <span className="tag tag-amber">Unverified MFA Telemetry</span>
                      )}
                    </div>
                    <div style={{ fontWeight: 700, fontSize: '0.96rem' }}>{al.rule_name}</div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--muted)', marginTop: 2 }}>
                      <strong style={{ color: 'var(--text)' }}>{al.principal}</strong> via{' '}
                      <code className="mono">{al.role_name}</code> invoked{' '}
                      <code className="mono" style={{ color: 'var(--crimson)', fontWeight: 650 }}>
                        {al.action}
                      </code>{' '}
                      on <code className="mono">{al.resource_arn}</code> ·{' '}
                      {formatUtcClock(al.event_time)} UTC
                    </div>
                  </div>

                  {/* Analyst Disposition Segmented Control */}
                  <div className="seg-group" role="group" aria-label="Alert disposition">
                    {(['open', 'investigating', 'resolved'] as const).map((st) => (
                      <button
                        key={st}
                        type="button"
                        className="seg-btn"
                        disabled={busyId === al.id}
                        aria-pressed={al.status === st}
                        onClick={() => void handleTriage(al, { status: st })}
                      >
                        {st[0].toUpperCase() + st.slice(1)}
                      </button>
                    ))}
                  </div>
                </div>

                <div
                  style={{
                    padding: '9px 12px',
                    borderRadius: 10,
                    background: 'var(--card-alt)',
                    fontSize: '0.8rem',
                    marginBottom: 10,
                  }}
                >
                  <ShieldAlert
                    size={13}
                    color="var(--crimson)"
                    style={{ verticalAlign: 'text-bottom', marginInlineEnd: 6 }}
                  />
                  {al.summary}
                </div>

                {/* Kill-Switch Remediation Command Bar */}
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 10,
                    flexWrap: 'wrap',
                    marginBottom: 10,
                  }}
                >
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="btn btn-danger"
                      style={{ padding: '5px 11px', fontSize: '0.76rem' }}
                      disabled={busyId === al.id}
                      onClick={() => void handleTriage(al, { execute_kill_switch: true })}
                    >
                      <OctagonX size={13} /> Execute STS Kill-Switch
                    </button>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: '5px 11px', fontSize: '0.76rem' }}
                      onClick={() => {
                        void navigator.clipboard.writeText(al.remediation_cli);
                        onNotify('Copied AWSRevokeOlderSessions CLI command');
                      }}
                    >
                      <Copy size={13} /> Copy AWSRevokeOlderSessions CLI
                    </button>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: '5px 11px', fontSize: '0.76rem' }}
                      onClick={() => setExpandedEventId(isExpanded ? null : al.id)}
                    >
                      <Code2 size={13} /> {isExpanded ? 'Hide CloudTrail JSON' : 'Raw CloudTrail'}
                    </button>
                  </div>

                  {al.actions_taken.length > 0 && (
                    <span className="tag tag-emerald">
                      {al.actions_taken.length} containment action(s) logged
                    </span>
                  )}
                </div>

                {/* Analyst Notes Input */}
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <input
                    type="text"
                    className="input"
                    value={noteVal}
                    onChange={(e) => setNotesMap((m) => ({ ...m, [al.id]: e.target.value }))}
                    placeholder="Add SOC triage note (e.g., confirmed spillover vs. unauthorized replay)…"
                    aria-label={`Triage note for alert ${al.id}`}
                    style={{ flex: 1, padding: '6px 10px', fontSize: '0.79rem' }}
                  />
                  <button
                    type="button"
                    className="btn"
                    disabled={busyId === al.id || noteVal === al.analyst_notes}
                    onClick={() => void handleTriage(al, { saveNote: true })}
                  >
                    Save Note
                  </button>
                </div>

                {isExpanded && al.event_detail && (
                  <pre className="code-block mono" style={{ marginTop: 10 }}>
                    {JSON.stringify(al.event_detail.raw_event, null, 2)}
                  </pre>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
