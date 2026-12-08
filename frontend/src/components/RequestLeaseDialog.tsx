import { useEffect, useRef, useState } from 'react';
import { KeyRound, X } from 'lucide-react';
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
  }) => Promise<void>;
}

export function RequestLeaseDialog({
  open,
  roles,
  onClose,
  onSubmit,
}: RequestLeaseDialogProps) {
  const dlgRef = useRef<HTMLDialogElement>(null);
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
        duration_minutes: duration,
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
          borderBlockEnd: '1px solid var(--border)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 10,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <KeyRound size={16} color="var(--indigo)" />
          <strong style={{ fontSize: '0.95rem' }}>Request Scoped JIT Access Pass</strong>
        </div>
        <button type="button" className="btn" aria-label="Close modal" onClick={onClose}>
          <X size={14} />
        </button>
      </div>

      <form
        onSubmit={(e) => void handleSubmit(e)}
        style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 12 }}
      >
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 10 }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 600 }}>
            Requester Identity
            <input
              className="input mono"
              value={principal}
              onChange={(e) => setPrincipal(e.target.value)}
              required
            />
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 600 }}>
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
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 600 }}>
            Incident / Change Ticket
            <input
              className="input mono"
              value={ticketId}
              onChange={(e) => setTicketId(e.target.value)}
              required
            />
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 600 }}>
            Lease Duration (TTL)
            <select
              className="select"
              value={duration}
              onChange={(e) => setDuration(Number(e.target.value))}
            >
              <option value={15}>15 minutes</option>
              <option value={30}>30 minutes</option>
              <option value={45}>45 minutes</option>
              <option value={60}>60 minutes</option>
              <option value={120}>120 minutes</option>
            </select>
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 600 }}>
            Pinned Source CIDR
            <input
              className="input mono"
              value={cidrText}
              onChange={(e) => setCidrText(e.target.value)}
            />
          </label>
        </div>

        <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 600 }}>
          Allowed IAM Action Patterns (comma-separated)
          <input
            className="input mono"
            value={actionsText}
            onChange={(e) => setActionsText(e.target.value)}
            required
          />
        </label>

        <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 600 }}>
          Allowed Resource ARNs
          <input
            className="input mono"
            value={resourceText}
            onChange={(e) => setResourceText(e.target.value)}
            required
          />
        </label>

        <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: '0.77rem', fontWeight: 600 }}>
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
          <button type="submit" className="btn btn-primary" disabled={busy}>
            Submit Dual-Control Request
          </button>
        </div>
      </form>
    </dialog>
  );
}
