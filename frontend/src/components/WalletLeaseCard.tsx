import { useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock,
  Copy,
  FileCode2,
  Flame,
  OctagonX,
  ShieldCheck,
  Webhook,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import type { LeasePass, SignedWebhookPreview } from '../types/hourglass';
import { formatSecondsSpan, formatUtcClock } from '../utils/duration';

interface WalletLeaseCardProps {
  lease: LeasePass;
  highlighted?: boolean;
  onApprove: (leaseId: string, approver: string) => Promise<void>;
  onDeny: (leaseId: string) => Promise<void>;
  onRevoke: (leaseId: string) => Promise<void>;
  onExtend: (leaseId: string, approver: string) => Promise<void>;
  onRetroAudit: (leaseId: string, reviewer: string, notes: string) => Promise<void>;
  onInspectIdentity?: (principal: string) => void;
  onNotify: (msg: string) => void;
}

const APPROVER_PERSONAS = [
  'lead.marcus@acme.io',
  'sec.elena@acme.io',
  'sre.priya@acme.io',
  'sre.maya@acme.io',
];

export function WalletLeaseCard({
  lease,
  highlighted,
  onApprove,
  onDeny,
  onRevoke,
  onExtend,
  onRetroAudit,
  onInspectIdentity,
  onNotify,
}: WalletLeaseCardProps) {
  const [approver, setApprover] = useState(APPROVER_PERSONAS[0]);
  const [retroNotes, setRetroNotes] = useState(
    'Verified Flight Recorder API calls against SEV-1 incident timeline',
  );
  const [showPolicy, setShowPolicy] = useState(false);
  const [showRecorder, setShowRecorder] = useState(false);
  const [showWebhook, setShowWebhook] = useState(false);
  const [webhookData, setWebhookData] = useState<SignedWebhookPreview | null>(null);
  const [busy, setBusy] = useState(false);

  const toggleWebhook = async () => {
    if (showWebhook) {
      setShowWebhook(false);
      return;
    }
    try {
      const preview = await api.getLeaseWebhook(lease.lease_id);
      setWebhookData(preview);
      setShowWebhook(true);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to build signed Slack webhook');
    }
  };

  const statusStamp =
    lease.status === 'active'
      ? { label: 'ACTIVE LEASE', cls: 'tag-emerald' }
      : lease.status === 'pending'
        ? { label: 'PENDING CO-SIGNER', cls: 'tag-amber' }
        : lease.status === 'revoked'
          ? { label: 'REVOKED · CUTOFF', cls: 'tag-crimson' }
          : lease.status === 'denied'
            ? { label: 'DENIED', cls: 'tag-crimson' }
            : { label: 'TTL EXPIRED', cls: '' };

  const stubBigNumber =
    lease.status === 'active'
      ? formatSecondsSpan(lease.remaining_seconds)
      : lease.status === 'pending'
        ? `${lease.duration_minutes}m`
        : lease.status === 'expired'
          ? `-${formatSecondsSpan(lease.remaining_seconds)}`
          : lease.status.toUpperCase();

  const stubSubLabel =
    lease.status === 'active'
      ? 'REMAINING TTL'
      : lease.status === 'pending'
        ? 'REQUESTED WINDOW'
        : lease.status === 'expired'
          ? 'ELAPSED PAST EXPIRY'
          : lease.status === 'revoked'
            ? `CUTOFF ${formatUtcClock(lease.revoked_at)} UTC`
            : 'NO TOKEN ISSUED';

  const activeJsonObj = lease.revoke_policy_json ?? lease.session_policy_json;
  const activeCli = lease.kill_switch_cli ?? lease.assume_role_cli;
  const fr = lease.flight_recorder;

  return (
    <article
      className={`boarding-ticket pass-${lease.status}`}
      style={
        highlighted
          ? { outline: '2.5px solid var(--crimson)', outlineOffset: 2 }
          : undefined
      }
    >
      <div className="ticket-spine" />

      {/* Main Boarding-Pass Leaf */}
      <div className="ticket-main">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 8,
            flexWrap: 'wrap',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <span className={`tag ${statusStamp.cls}`}>{statusStamp.label}</span>
            <span className="tag mono">PASS {lease.lease_id}</span>
            <span className="tag mono">TICKET {lease.ticket_id}</span>
            {lease.is_break_glass && (
              <span className="tag tag-crimson">
                <Flame size={11} /> SEV-1 BREAK-GLASS
              </span>
            )}
            {lease.retro_audit_status === 'pending_retro_audit' && (
              <span className="tag tag-crimson">RETRO-AUDIT REQUIRED</span>
            )}
            {lease.retro_audit_status === 'retro_verified' && (
              <span className="tag tag-emerald">
                RETRO-VERIFIED BY {lease.retro_audited_by?.split('@')[0]}
              </span>
            )}
            {fr && fr.utilization_state === 'over_scoped' && (
              <span className="tag tag-amber">
                OVER-SCOPED · {fr.unused_action_patterns.length} UNUSED
              </span>
            )}
            {fr && fr.utilization_state === 'unused_pass' && (
              <span className="tag tag-amber">0 CALLS RECORDED</span>
            )}
          </div>
          <span
            className="mono tabular"
            style={{ fontSize: '0.73rem', color: 'var(--muted)', fontWeight: 650 }}
          >
            {lease.starts_at
              ? `WINDOW ${formatUtcClock(lease.starts_at)} → ${formatUtcClock(lease.expires_at)} UTC`
              : `TIER · ${lease.tier.replace('_', ' ').toUpperCase()}`}
          </span>
        </div>

        <div>
          <div style={{ fontSize: '1.08rem', fontWeight: 780, letterSpacing: '-0.02em' }}>
            {lease.role_name}
          </div>
          <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
            Holder:{' '}
            {onInspectIdentity ? (
              <button
                type="button"
                onClick={() => onInspectIdentity(lease.principal)}
                style={{
                  background: 'none',
                  border: 'none',
                  padding: 0,
                  color: 'var(--text)',
                  font: 'inherit',
                  fontWeight: 700,
                  textDecoration: 'underline',
                  cursor: 'pointer',
                }}
              >
                {lease.principal}
              </button>
            ) : (
              <strong style={{ color: 'var(--text)' }}>{lease.principal}</strong>
            )}{' '}
            — {lease.reason}
          </div>
        </div>

        {/* Dual-Control Co-Signer Row & Scope Stamps */}
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
            paddingTop: 6,
            borderBlockStart: '1px solid var(--border)',
          }}
        >
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
            {lease.allowed_actions.map((act) => {
              const isUnused = fr && fr.unused_action_patterns.includes(act) && lease.status !== 'pending';
              return (
                <span
                  key={act}
                  className={`tag ${isUnused ? '' : 'tag-indigo'} mono`}
                  title={isUnused ? 'Granted in lease but never invoked' : 'Granted action pattern'}
                >
                  {act}
                  {isUnused ? ' (unused)' : ''}
                </span>
              );
            })}
            {lease.allowed_cidrs.map((cidr) => (
              <span key={cidr} className="tag mono">
                {cidr}
              </span>
            ))}
            {lease.require_mfa && <span className="tag tag-emerald">MFA</span>}
          </div>

          <div className="mono" style={{ fontSize: '0.72rem', color: 'var(--muted)' }}>
            CO-SIGNER:{' '}
            <strong style={{ color: 'var(--text)' }}>
              {lease.approved_by ? lease.approved_by.split('@')[0] : 'AWAITING PEER'}
            </strong>
          </div>
        </div>

        <div className="mono" style={{ fontSize: '0.71rem', color: 'var(--faint)' }}>
          SCOPE ARN: {lease.allowed_resources.join(', ')}
        </div>

        {/* Co-Signer Selector (shown when pending approval, active for +15m extension, or awaiting SEV-1 retro-audit) */}
        {(lease.status === 'pending' ||
          lease.status === 'active' ||
          lease.retro_audit_status === 'pending_retro_audit') && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 8,
              flexWrap: 'wrap',
              paddingTop: 6,
              borderBlockStart: '1px dashed var(--border-strong)',
            }}
          >
            <label
              htmlFor={`approver-${lease.lease_id}`}
              className="eyebrow"
              style={{ color: 'var(--text)' }}
            >
              CO-SIGNER:
            </label>
            <select
              id={`approver-${lease.lease_id}`}
              className="select"
              value={approver}
              onChange={(e) => setApprover(e.target.value)}
              style={{ flex: 1, padding: '4px 8px', fontSize: '0.75rem' }}
            >
              {APPROVER_PERSONAS.map((p) => (
                <option key={p} value={p}>
                  {p} {p === lease.requested_by ? '(Self — Blocked by Dual-Control)' : '(Peer)'}
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Mandatory Post-Incident SEV-1 Retro-Audit Sign-Off Bar */}
        {lease.retro_audit_status === 'pending_retro_audit' && (
          <div
            style={{
              padding: '10px 12px',
              borderRadius: 4,
              background: 'color-mix(in srgb, var(--crimson) 8%, var(--card-alt))',
              border: '1px solid color-mix(in srgb, var(--crimson) 38%, transparent)',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <div style={{ fontSize: '0.76rem', fontWeight: 700, color: 'var(--crimson)' }}>
              MANDATORY SEV-1 BREAK-GLASS RETRO-AUDIT — Inspect Flight Recorder &amp; Co-Sign
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <input
                type="text"
                className="input"
                value={retroNotes}
                onChange={(e) => setRetroNotes(e.target.value)}
                aria-label="Retro-audit sign-off notes"
                style={{ flex: 1, padding: '5px 9px', fontSize: '0.77rem' }}
              />
              <button
                type="button"
                className="btn btn-emerald"
                style={{ padding: '5px 11px', fontSize: '0.75rem' }}
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onRetroAudit(lease.lease_id, approver, retroNotes);
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                <CheckCircle2 size={13} /> Sign Off Retro-Audit
              </button>
            </div>
          </div>
        )}

        {/* Expandable Pass Flight Recorder & Scope Right-Sizing Drawer */}
        {showRecorder && fr && (
          <div
            style={{
              marginTop: 4,
              padding: '11px 13px',
              borderRadius: 4,
              background: 'var(--card-alt)',
              border: '1px solid var(--border-strong)',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <span className="eyebrow" style={{ color: 'var(--text)' }}>
                PASS FLIGHT RECORDER &amp; SCOPE RIGHT-SIZING
              </span>
              <span className="mono" style={{ fontSize: '0.71rem', color: 'var(--muted)' }}>
                {fr.covered_calls} covered · {fr.breach_calls} breach · IPs:{' '}
                {fr.observed_ips.length ? fr.observed_ips.join(', ') : 'none'}
              </span>
            </div>

            <div style={{ fontSize: '0.78rem', color: 'var(--muted)' }}>
              <strong style={{ color: 'var(--text)' }}>Right-Sizing Verdict:</strong>{' '}
              {fr.right_sizing_recommendation}
            </div>

            {fr.calls.length > 0 && (
              <div style={{ display: 'grid', gap: 5 }}>
                {fr.calls.map((c) => (
                  <div
                    key={c.event_id}
                    style={{
                      padding: '6px 9px',
                      borderRadius: 3,
                      background: 'var(--card)',
                      border: '1px solid var(--border)',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 8,
                      flexWrap: 'wrap',
                      fontSize: '0.74rem',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', minWidth: 0 }}>
                      <span className="mono tabular" style={{ color: 'var(--muted)' }}>
                        {formatUtcClock(c.event_time)}
                      </span>
                      <strong className="mono">{c.action}</strong>
                      <code className="mono" style={{ fontSize: '0.7rem', color: 'var(--muted)' }}>
                        {c.resource_arn}
                      </code>
                    </div>
                    <span
                      className={`tag ${
                        c.verdict === 'COVERED_BY_LEASE'
                          ? 'tag-emerald'
                          : c.verdict === 'BOUNDARY_CLOCK_SKEW'
                            ? 'tag-amber'
                            : 'tag-crimson'
                      }`}
                    >
                      {c.verdict.replaceAll('_', ' ')}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Expandable STS Session Policy / Kill-Switch JSON */}
        {showPolicy && activeJsonObj && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <span className="eyebrow">
                {lease.revoke_policy_json
                  ? 'AWSREVOKEOLDERSESSIONS CUTOFF POLICY'
                  : 'EPHEMERAL STS:ASSUMEROLE SESSION POLICY'}
              </span>
              {activeCli && (
                <button
                  type="button"
                  className="btn"
                  style={{ padding: '3px 8px', fontSize: '0.7rem' }}
                  onClick={() => {
                    void navigator.clipboard.writeText(activeCli);
                    onNotify('Copied AWS CLI command');
                  }}
                >
                  <Copy size={11} /> Copy CLI
                </button>
              )}
            </div>
            <pre className="code-block mono" style={{ maxHeight: 185 }}>
              {JSON.stringify(activeJsonObj, null, 2)}
            </pre>
          </div>
        )}

        {/* Expandable Replay-Protected HMAC-SHA256 Signed Slack ChatOps Webhook */}
        {showWebhook && webhookData && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <span className="eyebrow">
                SIGNED SLACK CHATOPS WEBHOOK · {webhookData.signing_scheme}
              </span>
              <button
                type="button"
                className="btn"
                style={{ padding: '3px 8px', fontSize: '0.7rem' }}
                onClick={() => {
                  void navigator.clipboard.writeText(JSON.stringify(webhookData, null, 2));
                  onNotify('Copied HMAC-SHA256 signed Slack webhook envelope');
                }}
              >
                <Copy size={11} /> Copy Signed Payload
              </button>
            </div>
            <div
              className="mono"
              style={{
                padding: '7px 10px',
                borderRadius: 4,
                background: 'var(--card-alt)',
                border: '1px solid var(--border-strong)',
                fontSize: '0.71rem',
                display: 'grid',
                gap: 3,
                overflowWrap: 'anywhere',
              }}
            >
              <div>
                <strong>X-Hourglass-Timestamp:</strong>{' '}
                {webhookData.headers['X-Hourglass-Timestamp']}
              </div>
              <div>
                <strong>X-Hourglass-Replay-Window:</strong>{' '}
                {webhookData.headers['X-Hourglass-Replay-Window']}
              </div>
              <div>
                <strong>X-Hourglass-Signature-256:</strong>{' '}
                <span style={{ color: 'var(--emerald)', fontWeight: 700 }}>
                  {webhookData.headers['X-Hourglass-Signature-256']}
                </span>
              </div>
            </div>
            <pre className="code-block mono" style={{ maxHeight: 175 }}>
              {JSON.stringify(webhookData.body, null, 2)}
            </pre>
          </div>
        )}
      </div>

      {/* Right Perforated Tear-Off Stub */}
      <div className="ticket-stub">
        <div>
          <div className="eyebrow">{stubSubLabel}</div>
          <div
            className="tabular"
            style={{
              fontSize: '1.68rem',
              fontWeight: 800,
              letterSpacing: '-0.04em',
              lineHeight: 1.1,
              marginTop: 2,
              color:
                lease.status === 'active'
                  ? 'var(--emerald)'
                  : lease.status === 'pending'
                    ? 'var(--amber)'
                    : lease.status === 'revoked'
                      ? 'var(--crimson)'
                      : 'var(--muted)',
            }}
          >
            {stubBigNumber}
          </div>
        </div>

        <div className="ticket-barcode" aria-hidden="true" />

        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {lease.status === 'pending' ? (
            <>
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  className="btn btn-emerald"
                  style={{ flex: 1, padding: '6px 8px', fontSize: '0.75rem' }}
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onApprove(lease.lease_id, approver);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  <CheckCircle2 size={13} /> Approve
                </button>
                <button
                  type="button"
                  className="btn"
                  style={{ padding: '6px 8px', fontSize: '0.75rem' }}
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onDeny(lease.lease_id);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  <XCircle size={13} /> Deny
                </button>
              </div>
              <button
                type="button"
                className="btn"
                style={{ width: '100%', padding: '5px 8px', fontSize: '0.73rem' }}
                onClick={() => void toggleWebhook()}
              >
                <Webhook size={13} /> Slack Webhook
              </button>
            </>
          ) : (
            <>
              {fr && (
                <button
                  type="button"
                  className="btn"
                  style={{ width: '100%', padding: '5px 8px', fontSize: '0.73rem' }}
                  onClick={() => setShowRecorder((v) => !v)}
                >
                  <Activity size={13} /> Flight Log ({fr.total_calls})
                </button>
              )}

              {activeJsonObj && (
                <button
                  type="button"
                  className="btn"
                  style={{ width: '100%', padding: '5px 8px', fontSize: '0.73rem' }}
                  onClick={() => setShowPolicy((v) => !v)}
                >
                  <FileCode2 size={13} />{' '}
                  {lease.revoke_policy_json ? 'Revoke Policy' : 'Session Policy'}
                </button>
              )}

              <button
                type="button"
                className="btn"
                style={{ width: '100%', padding: '5px 8px', fontSize: '0.73rem' }}
                onClick={() => void toggleWebhook()}
              >
                <Webhook size={13} /> Slack Webhook
              </button>

              {lease.status === 'active' && (
                <button
                  type="button"
                  className="btn"
                  style={{ width: '100%', padding: '5px 8px', fontSize: '0.73rem' }}
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onExtend(lease.lease_id, approver);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  <Clock size={13} /> +15m Extend
                </button>
              )}

              {(lease.status === 'active' || lease.status === 'expired') && (
                <button
                  type="button"
                  className="btn btn-danger"
                  style={{ width: '100%', padding: '5px 8px', fontSize: '0.73rem' }}
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onRevoke(lease.lease_id);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  <OctagonX size={13} />{' '}
                  {lease.status === 'active' ? 'Tear & Revoke' : 'Invalidate STS'}
                </button>
              )}

              {lease.status === 'revoked' && (
                <span className="tag tag-crimson" style={{ justifyContent: 'center' }}>
                  <ShieldCheck size={12} /> STS CUTOFF ACTIVE
                </span>
              )}
            </>
          )}
        </div>
      </div>
    </article>
  );
}
