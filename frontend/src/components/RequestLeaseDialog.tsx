import { useEffect, useRef, useState } from 'react';
import { Flame, KeyRound, X } from 'lucide-react';
import type { RolePostureItem } from '../types/hourglass';

interface RequestLeaseDialogProps {
  open: boolean;
  roles: RolePostureItem[];
  onClose: () => void;
  onSubmit: (payload: {
    principal: string;
    role_name: string;
    tier: string;
    ticket_id: string;
    reason: string;
    duration_minutes: number;
    allowed_actions: string[];
    allowed_resources: string[];
    allowed_cidrs: string[];
    require_mfa: boolean;
    is_break_glass: boolean;
  }) => Promise<void>;
}

export function RequestLeaseDialog({
  open,
  roles,
  onClose,
  onSubmit,
}: RequestLeaseDialogProps) {
  const dlgRef = useRef<HTMLDialogElement>(null);
  const [isBreakGlass, setIsBreakGlass] = useState(false);
  const [principal, setPrincipal] = useState('sre.maya@acme.io');
  const [roleName, setRoleName] = useState('ProdDatabaseBreakGlass');
  const [ticketId, setTicketId] = useState('INC-4920');
  const [duration, setDuration] = useState(60);
  const [actionsText, setActionsText] = useState('rds:Describe*, rds:ModifyDBInstance');
  const [resourceText, setResourceText] = useState(
    'arn:aws:rds:us-east-1:111122223333:db:orders-primary',
  );
  const [cidrText, setCidrText] = useState('198.51.100.0/24');
  const [reason, setReason] = useState('Scoped emergency failover tuning');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const dlg = dlgRef.current;
    if (!dlg) return;
    if (open && !dlg.open) dlg.showModal();
    else if (!open && dlg.open) dlg.close();
  }, [open]);

  const selectedRole = roles.find((r) => r.role_name === roleName);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await onSubmit({
        principal,
        role_name: roleName,
        tier: selectedRole?.tier ?? 'tier0_prod',
        ticket_id: ticketId,
        reason,
        duration_minutes: isBreakGlass ? 15 : duration,
        allowed_actions: actionsText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        allowed_resources: resourceText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        allowed_cidrs: cidrText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        require_mfa: true,
        is_break_glass: isBreakGlass,
      });
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog
      ref={dlgRef}
      className="hg-dialog"
      aria-label="Request Just-in-Time Access Lease"
      onClose={onClose}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <div
        style={{
          padding: '15px 20px',
          borderBlockEnd: '1.5px solid var(--border-strong)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 10,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {isBreakGlass ? (
            <Flame size={16} color="var(--crimson)" />
          ) : (
            <KeyRound size={16} color="var(--text)" />
          )}
          <strong style={{ fontSize: '0.95rem' }}>
            {isBreakGlass
              ? 'SEV-1 Emergency Break-Glass Override (15m Max)'
              : 'Issue Scoped JIT Access Ticket'}
          </strong>
        </div>
        <button type="button" className="btn" aria-label="Close modal" onClick={onClose}>
          <X size={14} />
        </button>
      </div>

      <form
        onSubmit={(e) => void handleSubmit(e)}
        style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 12 }}
      >
        {/* Mode Switcher: Standard Co-Signed vs. SEV-1 15m Break-Glass */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span className="eyebrow">ISSUANCE WORKFLOW</span>
          <div className="seg-group" role="group" aria-label="Issuance workflow mode">
            <button
              type="button"
              className="seg-btn"
              aria-pressed={!isBreakGlass}
              onClick={() => setIsBreakGlass(false)}
            >
              Standard Co-Signed
            </button>
            <button
              type="button"
              className="seg-btn"
              aria-pressed={isBreakGlass}
              onClick={() => {
                setIsBreakGlass(true);
                setDuration(15);
              }}
            >
              SEV-1 Break-Glass (15m)
            </button>
          </div>
        </div>

        {isBreakGlass && (
          <div
            style={{
              padding: '9px 12px',
              borderRadius: 4,
              background: 'color-mix(in srgb, var(--crimson) 9%, var(--card-alt))',
              border: '1px solid color-mix(in srgb, var(--crimson) 40%, transparent)',
              fontSize: '0.77rem',
              color: 'var(--crimson)',
            }}
          >
            <strong>Immediate Activation + Anti-Tampering Guardrails:</strong> Activates for 15 minutes without waiting for pre-approval, injects explicit <code>Deny</code> on <code>cloudtrail:*</code> / <code>iam:CreateAccessKey</code> / <code>kms:ScheduleKeyDeletion</code>, and queues a mandatory dual-control retro-audit.
          </div>
        )}

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 10 }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 650 }}>
            Requester Identity
            <input
              className="input mono"
              value={principal}
              onChange={(e) => setPrincipal(e.target.value)}
              required
            />
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 650 }}>
            Target AWS Role
            <select
              className="select"
              value={roleName}
              onChange={(e) => setRoleName(e.target.value)}
            >
              {(roles.length
                ? roles.map((r) => r.role_name)
                : ['ProdDatabaseBreakGlass', 'ProdOpsDiagnosticsRole', 'ProdIAMIncidentResponder']
              ).map((rn) => (
                <option key={rn} value={rn}>
                  {rn}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 10 }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 650 }}>
            Incident / Change Ticket
            <input
              className="input mono"
              value={ticketId}
              onChange={(e) => setTicketId(e.target.value)}
              required
            />
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 650 }}>
            Lease Duration (TTL)
            <select
              className="select"
              value={isBreakGlass ? 15 : duration}
              disabled={isBreakGlass}
              onChange={(e) => setDuration(Number(e.target.value))}
            >
              <option value={15}>15 minutes {isBreakGlass ? '(SEV-1 Cap)' : ''}</option>
              <option value={30}>30 minutes</option>
              <option value={45}>45 minutes</option>
              <option value={60}>60 minutes</option>
              <option value={120}>120 minutes</option>
            </select>
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 650 }}>
            Pinned Source CIDR
            <input
              className="input mono"
              value={cidrText}
              onChange={(e) => setCidrText(e.target.value)}
            />
          </label>
        </div>

        <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 650 }}>
          Allowed IAM Action Patterns (comma-separated)
          <input
            className="input mono"
            value={actionsText}
            onChange={(e) => setActionsText(e.target.value)}
            required
          />
        </label>

        <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 650 }}>
          Allowed Resource ARNs
          <input
            className="input mono"
            value={resourceText}
            onChange={(e) => setResourceText(e.target.value)}
            required
          />
        </label>

        <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 650 }}>
          Operational Justification
          <input
            className="input"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            required
          />
        </label>

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button
            type="submit"
            className={`btn ${isBreakGlass ? 'btn-danger' : 'btn-primary'}`}
            disabled={busy}
          >
            {isBreakGlass
              ? 'Activate 15m SEV-1 Break-Glass Now'
              : 'Submit Dual-Control Request'}
          </button>
        </div>
      </form>
    </dialog>
  );
}
