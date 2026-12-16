import { useState } from 'react';
import { CheckCircle2, Code2, Copy, OctagonX, Webhook } from 'lucide-react';
import { api } from '../api/client';
import type {
  DashboardPayload,
  SignedWebhookPreview,
  ViolationAlertItem,
} from '../types/hourglass';
import { formatSecondsSpan, formatUtcClock } from '../utils/duration';

interface ViolationsPageProps {
  alerts: ViolationAlertItem[];
  onUpdated: (dash: DashboardPayload) => void;
  onNotify: (msg: string) => void;
}

export function ViolationsPage({ alerts, onUpdated, onNotify }: ViolationsPageProps) {
  const [filter, setFilter] = useState<string>('all');
  const [expandedEventId, setExpandedEventId] = useState<number | null>(null);
  const [webhookMap, setWebhookMap] = useState<Record<number, SignedWebhookPreview | null>>({});
  const [notesMap, setNotesMap] = useState<Record<number, string>>({});
  const [busyId, setBusyId] = useState<number | null>(null);

  const toggleAlertWebhook = async (alertId: number) => {
    if (webhookMap[alertId]) {
      setWebhookMap((m) => ({ ...m, [alertId]: null }));
      return;
    }
    try {
      const signed = await api.getAlertWebhook(alertId);
      setWebhookMap((m) => ({ ...m, [alertId]: signed }));
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to build signed SOAR webhook');
    }
  };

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
        onNotify(`Minted AWSRevokeOlderSessions on ${al.role_name} (alert left open for review)`);
      } else if (opts.status) {
        onNotify(`Breach #${al.id} marked ${opts.status}`);
      } else {
        onNotify('Saved analyst note');
      }
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="stage-section-header">
        <div>
          <div className="eyebrow">OUT-OF-WINDOW &amp; SCOPE ESCAPE STREAM</div>
          <h1 className="section-title">Temporal Breach Ledger</h1>
        </div>

        <div className="seg-group" role="group" aria-label="Filter violation alerts">
          {(
            [
              ['all', 'All'],
              ['open', 'Open'],
              ['post_expiry', 'Post-Expiry'],
              ['shadow', 'Zero-Lease'],
              ['scope', 'Scope & IP'],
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
          <div style={{ fontWeight: 700, color: 'var(--text)' }}>
            Zero Temporal or Scope Breaches in This Filter
          </div>
          <div style={{ fontSize: '0.82rem', marginTop: 4 }}>
            All audited privileged API calls executed inside approved JIT lease windows and scopes.
          </div>
        </div>
      ) : (
        <div className="ledger-sheet">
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
              <div key={al.id} className="ledger-row">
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
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 4 }}>
                      <span className={`tag ${sevTag}`}>{al.severity}</span>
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
                        <span className="tag tag-amber">Unverified MFA</span>
                      )}
                    </div>
                    <div style={{ fontWeight: 750, fontSize: '0.96rem' }}>{al.rule_name}</div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--muted)', marginTop: 2 }}>
                      <strong style={{ color: 'var(--text)' }}>{al.principal}</strong> via{' '}
                      <code className="mono">{al.role_name}</code> →{' '}
                      <code className="mono" style={{ color: 'var(--crimson)', fontWeight: 700 }}>
                        {al.action}
                      </code>{' '}
                      on <code className="mono">{al.resource_arn}</code> ({formatUtcClock(al.event_time)} UTC)
                    </div>
                  </div>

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
                        {st.toUpperCase()}
                      </button>
                    ))}
                  </div>
                </div>

                <div style={{ fontSize: '0.8rem', color: 'var(--muted)', marginBottom: 10 }}>
                  {al.summary}
                </div>

                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 10,
                    flexWrap: 'wrap',
                    marginBottom: 8,
                  }}
                >
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="btn btn-danger"
                      style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                      disabled={busyId === al.id}
                      onClick={() => void handleTriage(al, { execute_kill_switch: true })}
                    >
                      <OctagonX size={13} /> Execute STS Kill-Switch
                    </button>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                      onClick={() => {
                        void navigator.clipboard.writeText(al.remediation_cli);
                        onNotify('Copied AWSRevokeOlderSessions CLI command');
                      }}
                    >
                      <Copy size={13} /> Copy Cutoff CLI
                    </button>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                      onClick={() => setExpandedEventId(isExpanded ? null : al.id)}
                    >
                      <Code2 size={13} /> {isExpanded ? 'Hide Raw JSON' : 'CloudTrail JSON'}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                      onClick={() => void toggleAlertWebhook(al.id)}
                    >
                      <Webhook size={13} />{' '}
                      {webhookMap[al.id] ? 'Hide SOAR Webhook' : 'Signed SOAR Webhook'}
                    </button>
                  </div>

                  {al.actions_taken.length > 0 && (
                    <span className="tag tag-emerald">
                      {al.actions_taken.length} KILL-SWITCH LOGGED
                    </span>
                  )}
                </div>

                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <input
                    type="text"
                    className="input"
                    value={noteVal}
                    onChange={(e) => setNotesMap((m) => ({ ...m, [al.id]: e.target.value }))}
                    placeholder="Record SOC disposition note…"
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

                {webhookMap[al.id] && (
                  <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 8,
                        flexWrap: 'wrap',
                      }}
                    >
                      <span className="eyebrow">
                        SIGNED SOAR / PAGERDUTY WEBHOOK · {webhookMap[al.id]?.signing_scheme}
                      </span>
                      <button
                        type="button"
                        className="btn"
                        style={{ padding: '3px 8px', fontSize: '0.7rem' }}
                        onClick={() => {
                          void navigator.clipboard.writeText(
                            JSON.stringify(webhookMap[al.id], null, 2),
                          );
                          onNotify('Copied HMAC-SHA256 signed SOAR webhook payload');
                        }}
                      >
                        <Copy size={11} /> Copy Signed Webhook
                      </button>
                    </div>
                    <div
                      className="mono"
                      style={{
                        padding: '8px 10px',
                        borderRadius: 4,
                        background: 'var(--card-alt)',
                        border: '1px solid var(--border-strong)',
                        fontSize: '0.72rem',
                        display: 'grid',
                        gap: 3,
                        overflowWrap: 'anywhere',
                      }}
                    >
                      <div>
                        <strong>X-Hourglass-Timestamp:</strong>{' '}
                        {webhookMap[al.id]?.headers['X-Hourglass-Timestamp']}
                      </div>
                      <div>
                        <strong>X-Hourglass-Replay-Window:</strong>{' '}
                        {webhookMap[al.id]?.headers['X-Hourglass-Replay-Window']}
                      </div>
                      <div>
                        <strong>X-Hourglass-Signature-256:</strong>{' '}
                        <span style={{ color: 'var(--emerald)', fontWeight: 700 }}>
                          {webhookMap[al.id]?.headers['X-Hourglass-Signature-256']}
                        </span>
                      </div>
                    </div>
                    <pre className="code-block mono" style={{ maxHeight: 195 }}>
                      {JSON.stringify(webhookMap[al.id]?.body, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
