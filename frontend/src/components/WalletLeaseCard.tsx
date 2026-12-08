import { useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Copy,
  FileCode2,
  OctagonX,
  ShieldCheck,
  Ticket,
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

  const statusTag =
    lease.status === 'active'
      ? { label: 'LIVE PASS', cls: 'tag-emerald' }
      : lease.status === 'pending'
        ? { label: 'AWAITING DUAL-CONTROL', cls: 'tag-amber' }
        : lease.status === 'revoked'
          ? { label: 'REVOKED · KILL-SWITCH', cls: 'tag-crimson' }
          : lease.status === 'denied'
            ? { label: 'DENIED', cls: 'tag-crimson' }
            : { label: 'EXPIRED', cls: '' };

  const timeHeadline =
    lease.status === 'active'
      ? `${formatSecondsSpan(lease.remaining_seconds)} left`
      : lease.status === 'pending'
        ? `${lease.duration_minutes}m requested`
        : lease.status === 'expired'
          ? `Expired ${formatSecondsSpan(lease.remaining_seconds)} ago`
          : lease.status === 'revoked'
            ? `Revoked ${formatUtcClock(lease.revoked_at)} UTC`
            : 'Denied';

  const activeJsonObj = lease.revoke_policy_json ?? lease.session_policy_json;
  const activeCli = lease.kill_switch_cli ?? lease.assume_role_cli;

  return (
    <article
      className={`wallet-pass pass-${lease.status}`}
      style={
        highlighted
          ? { outline: '2px solid var(--indigo)', outlineOffset: 2 }
          : undefined
      }
    >
      {/* Top Pass Header */}
      <div className="wallet-pass-top">
        <div style={{ minWidth: 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 4 }}>
            <span className={`tag ${statusTag.cls}`}>{statusTag.label}</span>
            <span className="tag mono">
              <Ticket size={11} /> {lease.ticket_id}
            </span>
            <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--faint)' }}>
              {lease.lease_id}
            </span>
          </div>
          <div style={{ fontWeight: 700, fontSize: '1.02rem', letterSpacing: '-0.02em' }}>
            {lease.role_name}
          </div>
          <div style={{ fontSize: '0.79rem', color: 'var(--muted)' }}>{lease.principal}</div>
        </div>

        <div style={{ textAlign: 'end' }}>
          <div
            className="tabular"
            style={{
              fontWeight: 720,
              fontSize: '0.96rem',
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
            {timeHeadline}
          </div>
          <div className="mono tabular" style={{ fontSize: '0.7rem', color: 'var(--faint)' }}>
            {lease.starts_at
              ? `${formatUtcClock(lease.starts_at)} → ${formatUtcClock(lease.expires_at)} UTC`
              : `TTL ${lease.duration_minutes}m`}
          </div>
        </div>
      </div>

      {/* Perforated Apple Wallet Cutout Divider */}
      <div className="wallet-notch-divider" />

      {/* Pass Body */}
      <div className="wallet-pass-body">
        <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>{lease.reason}</div>

        {/* Dual-Control Provenance Row */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
            gap: 8,
            padding: '8px 10px',
            borderRadius: 11,
            background: 'var(--card-alt)',
            fontSize: '0.74rem',
          }}
        >
          <div style={{ minWidth: 0 }}>
            <div style={{ color: 'var(--faint)', fontSize: '0.68rem', fontWeight: 600 }}>
              REQUESTER
            </div>
            <div className="mono" style={{ fontWeight: 600 }}>
              {lease.requested_by.split('@')[0]}
            </div>
          </div>
          <div style={{ minWidth: 0 }}>
            <div style={{ color: 'var(--faint)', fontSize: '0.68rem', fontWeight: 600 }}>
              DUAL-CONTROL APPROVER
            </div>
            <div className="mono" style={{ fontWeight: 600 }}>
              {lease.approved_by ? lease.approved_by.split('@')[0] : 'Pending Peer Review'}
            </div>
          </div>
        </div>

        {/* Pinned Scope Contract */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={{ fontSize: '0.7rem', fontWeight: 650, color: 'var(--faint)' }}>
            PINNED SESSION SCOPE
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
            {lease.allowed_actions.map((act) => (
              <span key={act} className="tag tag-indigo mono">
                {act}
              </span>
            ))}
            {lease.allowed_cidrs.map((cidr) => (
              <span key={cidr} className="tag mono">
                CIDR {cidr}
              </span>
            ))}
            {lease.require_mfa && <span className="tag tag-emerald">MFA Required</span>}
          </div>
          <div className="mono" style={{ fontSize: '0.71rem', color: 'var(--muted)' }}>
            ARN: {lease.allowed_resources.join(', ')}
          </div>
        </div>

        {/* Pending Approval Dual-Control Bar */}
        {lease.status === 'pending' && (
          <div
            style={{
              marginTop: 'auto',
              paddingTop: 10,
              borderBlockStart: '1px solid var(--border)',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <label
                htmlFor={`approver-${lease.lease_id}`}
                style={{ fontSize: '0.73rem', color: 'var(--muted)', fontWeight: 600 }}
              >
                Act as Reviewer:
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
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-emerald"
                style={{ flex: 1 }}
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
                <CheckCircle2 size={14} /> Approve Pass
              </button>
              <button
                type="button"
                className="btn"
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
                <XCircle size={14} /> Deny
              </button>
            </div>
          </div>
        )}

        {/* Active / Expired / Revoked Footer Controls */}
        {lease.status !== 'pending' && (
          <div
            style={{
              marginTop: 'auto',
              paddingTop: 10,
              borderBlockStart: '1px solid var(--border)',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: 8,
              flexWrap: 'wrap',
            }}
          >
            {activeJsonObj ? (
              <button
                type="button"
                className="btn"
                style={{ padding: '5px 10px', fontSize: '0.75rem' }}
                onClick={() => setShowPolicy((v) => !v)}
              >
                <FileCode2 size={13} />{' '}
                {lease.revoke_policy_json ? 'Revoke Policy JSON' : 'STS Session Policy'}
              </button>
            ) : (
              <span style={{ fontSize: '0.73rem', color: 'var(--faint)' }}>
                <Clock size={12} /> No STS token minted
              </span>
            )}

            {(lease.status === 'active' || lease.status === 'expired') && (
              <button
                type="button"
                className="btn btn-danger"
                style={{ padding: '5px 11px', fontSize: '0.75rem' }}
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
                {lease.status === 'active' ? 'Slam-Shut Revoke' : 'Invalidate Old STS'}
              </button>
            )}

            {lease.status === 'revoked' && (
              <span className="tag tag-crimson">
                <ShieldCheck size={12} /> STS Cutoff Active
              </span>
            )}
          </div>
        )}

        {/* Expandable STS Session Policy / Kill-Switch Policy Drawer */}
        {showPolicy && activeJsonObj && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
              <span style={{ fontSize: '0.72rem', fontWeight: 650, color: 'var(--muted)' }}>
                {lease.revoke_policy_json
                  ? 'AWSRevokeOlderSessions Inline Deny Policy'
                  : 'Ephemeral sts:AssumeRole Session Policy'}
              </span>
              {activeCli && (
                <button
                  type="button"
                  className="btn"
                  style={{ padding: '3px 8px', fontSize: '0.71rem' }}
                  onClick={() => {
                    void navigator.clipboard.writeText(activeCli);
                    onNotify('Copied AWS CLI command');
                  }}
                >
                  <Copy size={11} /> Copy CLI
                </button>
              )}
            </div>
            <pre className="code-block mono" style={{ maxHeight: 190 }}>
              {JSON.stringify(activeJsonObj, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </article>
  );
}
