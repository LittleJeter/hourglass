import { useState } from 'react';
import { Play, UploadCloud } from 'lucide-react';
import { api } from '../api/client';
import type { DashboardPayload } from '../types/hourglass';

interface ReplayPageProps {
  dashboard: DashboardPayload;
  onUpdated: (dash: DashboardPayload) => void;
  onJumpViolations: () => void;
  onNotify: (msg: string) => void;
}

export function ReplayPage({
  dashboard,
  onUpdated,
  onJumpViolations,
  onNotify,
}: ReplayPageProps) {
  const sampleEvent = JSON.stringify(
    {
      Records: [
        {
          eventID: `evt-custom-${Date.now().toString().slice(-5)}`,
          eventTime: new Date().toISOString(),
          eventSource: 'cloudtrail.amazonaws.com',
          eventName: 'StopLogging',
          awsRegion: 'us-east-1',
          sourceIPAddress: '198.51.100.18',
          recipientAccountId: '111122223333',
          requestParameters: { name: 'prod-org-audit-trail' },
          userIdentity: {
            type: 'AssumedRole',
            accountId: '111122223333',
            arn: 'arn:aws:sts::111122223333:assumed-role/ProdECSReleaseRole/sre.priya@acme.io',
            sessionContext: {
              attributes: { mfaAuthenticated: 'true' },
              sessionIssuer: {
                userName: 'ProdECSReleaseRole',
                arn: 'arn:aws:iam::111122223333:role/ProdECSReleaseRole',
              },
            },
          },
        },
      ],
    },
    null,
    2,
  );

  const [rawJson, setRawJson] = useState(sampleEvent);
  const [busy, setBusy] = useState(false);

  const handleReplay = async () => {
    setBusy(true);
    try {
      const res = await api.ingestEvents(rawJson);
      onUpdated(res.dashboard);
      onNotify(
        `Reconciled ${res.events_ingested} CloudTrail event(s) → ${res.alerts_created} violation alert(s)`,
      );
      if (res.alerts_created > 0) onJumpViolations();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Invalid CloudTrail JSON');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 360px), 1fr))', gap: 18 }}>
      <div className="hg-card">
        <h2 style={{ margin: '0 0 6px', fontSize: '1.08rem', fontWeight: 700 }}>
          Replay Custom AWS CloudTrail Telemetry
        </h2>
        <p style={{ margin: '0 0 12px', fontSize: '0.81rem', color: 'var(--muted)' }}>
          Paste CloudTrail JSON (<code>Records[]</code>, single event, or NDJSON) or upload a log bundle to reconcile against current JIT leases in real time.
        </p>

        <textarea
          className="textarea mono"
          rows={14}
          value={rawJson}
          onChange={(e) => setRawJson(e.target.value)}
          aria-label="CloudTrail JSON payload"
          style={{ width: '100%', fontSize: '0.76rem', marginBottom: 10 }}
        />

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <label className="btn" style={{ cursor: 'pointer' }}>
            <UploadCloud size={14} /> Upload .json / .ndjson
            <input
              type="file"
              accept=".json,.ndjson,.jsonl"
              style={{ display: 'none' }}
              onChange={async (e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                setBusy(true);
                try {
                  const res = await api.uploadEvents(file);
                  onUpdated(res.dashboard);
                  onNotify(
                    `Uploaded ${res.events_ingested} event(s) → ${res.alerts_created} alert(s)`,
                  );
                } finally {
                  setBusy(false);
                }
              }}
            />
          </label>

          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={() => void handleReplay()}
          >
            <Play size={14} /> Reconcile Against Leases
          </button>
        </div>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div className="hg-card">
          <strong style={{ fontSize: '0.9rem' }}>Enforced Temporal Invariants</strong>
          <div style={{ display: 'grid', gap: 10, marginTop: 10 }}>
            {dashboard.invariants.map((inv) => (
              <div key={inv.name} style={{ fontSize: '0.8rem' }}>
                <div style={{ fontWeight: 640 }}>{inv.name}</div>
                <div style={{ color: 'var(--muted)' }}>{inv.detail}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="hg-card">
          <strong style={{ fontSize: '0.9rem' }}>Unmodeled Boundaries</strong>
          <div style={{ display: 'grid', gap: 10, marginTop: 10 }}>
            {dashboard.unmodeled_boundaries.map((b) => (
              <div key={b.area} style={{ fontSize: '0.8rem' }}>
                <div style={{ fontWeight: 640 }}>{b.area}</div>
                <div style={{ color: 'var(--muted)' }}>{b.detail}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
