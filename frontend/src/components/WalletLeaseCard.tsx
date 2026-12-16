import { useState } from 'react';
import {
  CheckCircle2,
  Copy,
  FileCode2,
  OctagonX,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type { LeasePass } from '../types/hourglass';
import { formatSecondsSpan, formatUtcClock } from '../utils/duration';

interface WalletLeaseCardProps {
  lease: LeasePass;
  highlighted?: boolean;
  onApprove: (leaseId: string, approver: string) => Promise<void>;
  onDeny: (leaseId: string) => Promise<void>;
  onRevoke: (leaseId: string) => Promise<void>;
  onNotify: (msg: string) => void;
}

const APPROVER_PERSONAS = [
  'lead.marcus@acme.io',
  'sec.elena@acme.io',
  'sre.priya@acme.io',
];

export function WalletLeaseCard({
  lease,
  highlighted,
  onApprove,
  onDeny,
  onRevoke,
  onNotify,
}: WalletLeaseCardProps) {
  const [approver, setApprover] = useState(APPROVER_PERSONAS[0]);
  const [showPolicy, setShowPolicy] = useState(false);
  const [busy, setBusy] = useState(false);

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

  return (
    <article
      className={`boarding-ticket pass-${lease.status}`}
      style={
        highlighted
          ? { outline: '2.5px solid var(--crimson)', outlineOffset: 2 }
          : undefined
      }
    >
      {/* Left Status Color Spine */}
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
          </div>
          <span className="mono tabular" style={{ fontSize: '0.73rem', color: 'var(--muted)', fontWeight: 650 }}>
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
            Holder: <strong style={{ color: 'var(--text)' }}>{lease.principal}</strong> — {lease.reason}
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
            {lease.allowed_actions.map((act) => (
              <span key={act} className="tag tag-indigo mono">
                {act}
              </span>
            ))}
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

        {/* Pending Dual-Control Reviewer Selector */}
        {lease.status === 'pending' && (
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
              CO-SIGN AS:
            </label>
            <select
              id={`approver-${lease.lease_id}`}
              className="select"
              value={approver}
              onChange={(e) => setApprover(e.target.value)}
              style={{ flex: 1, padding: '5px 8px', fontSize: '0.76rem' }}
            >
              {APPROVER_PERSONAS.map((p) => (
                <option key={p} value={p}>
                  {p} {p === lease.requested_by ? '(Self — Blocked by Dual-Control)' : '(Peer)'}
                </option>
              ))}
            </select>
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
          ) : (
            <>
              {activeJsonObj && (
                <button
                  type="button"
                  className="btn"
                  style={{ width: '100%', padding: '5px 8px', fontSize: '0.74rem' }}
                  onClick={() => setShowPolicy((v) => !v)}
                >
                  <FileCode2 size={13} />{' '}
                  {lease.revoke_policy_json ? 'Revoke Policy' : 'Session Policy'}
                </button>
              )}

              {(lease.status === 'active' || lease.status === 'expired') && (
                <button
                  type="button"
                  className="btn btn-danger"
                  style={{ width: '100%', padding: '5px 8px', fontSize: '0.74rem' }}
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
