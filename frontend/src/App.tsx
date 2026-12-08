import { useCallback, useEffect, useRef, useState } from 'react';
import {
  CalendarClock,
  Copy,
  Download,
  FileText,
  Hourglass as HourglassIcon,
  Moon,
  Plus,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sun,
  UploadCloud,
  X,
} from 'lucide-react';
import { api } from './api/client';
import { RequestLeaseDialog } from './components/RequestLeaseDialog';
import { TemporalSwimlane } from './components/TemporalSwimlane';
import { WalletLeaseCard } from './components/WalletLeaseCard';
import { PostureRulesPage } from './pages/PostureRulesPage';
import { ReplayPage } from './pages/ReplayPage';
import { ViolationsPage } from './pages/ViolationsPage';
import type {
  DashboardPayload,
  GovernanceReportPayload,
  TemporalRuleItem,
} from './types/hourglass';

type ViewTab = 'passes' | 'violations' | 'posture' | 'replay';
type Scheme = 'system' | 'light' | 'dark';

function readScheme(): Scheme {
  try {
    const s = localStorage.getItem('hourglass-color-scheme');
    if (s === 'light' || s === 'dark') return s;
  } catch {}
  return 'system';
}

function applyScheme(next: Scheme) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute('content', next === 'system' ? 'light dark' : next);
  try {
    if (next === 'system') localStorage.removeItem('hourglass-color-scheme');
    else localStorage.setItem('hourglass-color-scheme', next);
  } catch {}
}

export function App() {
  const [view, setView] = useState<ViewTab>('passes');
  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null);
  const [rules, setRules] = useState<TemporalRuleItem[]>([]);
  const [highlightedLeaseId, setHighlightedLeaseId] = useState<string | null>(null);
  const [requestOpen, setRequestOpen] = useState(false);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const paletteRef = useRef<HTMLDialogElement>(null);

  const [reportOpen, setReportOpen] = useState(false);
  const [reportFmt, setReportFmt] = useState<'markdown' | 'json'>('markdown');
  const [reportData, setReportData] = useState<GovernanceReportPayload | null>(null);
  const reportRef = useRef<HTMLDialogElement>(null);

  const [scheme, setScheme] = useState<Scheme>(() => readScheme());
  const [toast, setToast] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const notify = useCallback((msg: string) => setToast(msg), []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3600);
    return () => clearTimeout(t);
  }, [toast]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    const dlg = paletteRef.current;
    if (!dlg) return;
    if (paletteOpen && !dlg.open) {
      setPaletteQuery('');
      dlg.showModal();
    } else if (!paletteOpen && dlg.open) dlg.close();
  }, [paletteOpen]);

  useEffect(() => {
    const dlg = reportRef.current;
    if (!dlg) return;
    if (reportOpen && !dlg.open) dlg.showModal();
    else if (!reportOpen && dlg.open) dlg.close();
  }, [reportOpen]);

  const refreshRules = useCallback(async () => {
    const rs = await api.getRules();
    setRules(rs);
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      setError(null);
      const [dash, rs] = await Promise.all([api.getDashboard(), api.getRules()]);
      setDashboard(dash);
      setRules(rs);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Hourglass API');
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleOpenReport = async () => {
    const rep = await api.getReport();
    setReportData(rep);
    setReportOpen(true);
  };

  const handleDownloadReport = () => {
    if (!reportData) return;
    const isMd = reportFmt === 'markdown';
    const text = isMd
      ? reportData.markdown
      : JSON.stringify(reportData.json_report, null, 2);
    const blob = new Blob([text], {
      type: isMd ? 'text/markdown;charset=utf-8' : 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${reportData.filename_base}.${isMd ? 'md' : 'json'}`;
    a.click();
    URL.revokeObjectURL(url);
    notify(`Downloaded ${a.download}`);
  };

  const cycleScheme = () => {
    const order: Scheme[] = ['system', 'light', 'dark'];
    const next = order[(order.indexOf(scheme) + 1) % order.length];
    setScheme(next);
    applyScheme(next);
    notify(`Appearance: ${next}`);
  };

  const kpis = dashboard?.kpis;

  const paletteItems = [
    {
      id: 'new-lease',
      group: 'Action',
      label: 'Request New Scoped JIT Access Pass',
      run: () => setRequestOpen(true),
    },
    {
      id: 'export-report',
      group: 'Export',
      label: 'Export JIT Governance & SOC Sign-Off Report (Markdown / JSON)',
      run: () => void handleOpenReport(),
    },
    ...(dashboard?.scenario.available ?? []).map((sc) => ({
      id: `scen-${sc.slug}`,
      group: 'Scenario',
      label: `Load Scenario: ${sc.name}`,
      run: async () => {
        const d = await api.activateScenario(sc.slug);
        setDashboard(d);
        await refreshRules();
        notify(`Loaded scenario: ${sc.name}`);
      },
    })),
    ...(dashboard?.leases ?? []).map((ls) => ({
      id: `lease-${ls.lease_id}`,
      group: 'Pass',
      label: `${ls.lease_id} · ${ls.principal} → ${ls.role_name} (${ls.status})`,
      run: () => {
        setHighlightedLeaseId(ls.lease_id);
        setView('passes');
      },
    })),
    ...rules.map((r) => ({
      id: `rule-${r.id}`,
      group: 'Rule',
      label: `${r.id}: ${r.name}`,
      run: () => setView('posture'),
    })),
  ].filter((x) => !paletteQuery || x.label.toLowerCase().includes(paletteQuery.toLowerCase()));

  return (
    <div className="hg-shell">
      {/* Centered Floating Capsule Header */}
      <header className="hg-topbar">
        <div className="hg-topbar-inner">
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <div className="hg-brand">
              <span className="hg-brand-badge">
                <HourglassIcon size={16} strokeWidth={2.3} />
              </span>
              <span>Hourglass</span>
            </div>

            {dashboard && (
              <select
                className="select"
                aria-label="Active temporal scenario"
                value={dashboard.scenario.active_slug}
                onChange={async (e) => {
                  const d = await api.activateScenario(e.target.value);
                  setDashboard(d);
                  await refreshRules();
                  notify(`Scenario: ${d.scenario.name}`);
                }}
                style={{ padding: '5px 10px', fontSize: '0.79rem', fontWeight: 600 }}
              >
                {dashboard.scenario.available.map((sc) => (
                  <option key={sc.slug} value={sc.slug}>
                    {sc.name}
                  </option>
                ))}
              </select>
            )}

            {dashboard && (
              <button
                type="button"
                className="btn"
                style={{ padding: '5px 10px', fontSize: '0.76rem' }}
                onClick={async () => {
                  const d = await api.resetScenario(dashboard.scenario.active_slug);
                  setDashboard(d);
                  await refreshRules();
                  notify('Reset scenario clocks, leases, and rule defaults');
                }}
                title="Re-anchor scenario timestamps to live UTC clock"
              >
                <RotateCcw size={13} /> Reset
              </button>
            )}
          </div>

          {/* 4-View Capsule Navigation */}
          <nav className="seg-group" aria-label="Hourglass views">
            <button
              type="button"
              className="seg-btn"
              aria-current={view === 'passes' ? 'page' : undefined}
              onClick={() => setView('passes')}
            >
              <CalendarClock size={14} /> Timeline &amp; Passes
              {(kpis?.pending_requests ?? 0) > 0 && (
                <span className="pip pip-amber tabular">{kpis?.pending_requests}</span>
              )}
            </button>
            <button
              type="button"
              className="seg-btn"
              aria-current={view === 'violations' ? 'page' : undefined}
              onClick={() => setView('violations')}
            >
              <ShieldAlert size={14} /> Violation Triage
              {(kpis?.open_violations ?? 0) > 0 && (
                <span className="pip tabular">{kpis?.open_violations}</span>
              )}
            </button>
            <button
              type="button"
              className="seg-btn"
              aria-current={view === 'posture' ? 'page' : undefined}
              onClick={() => setView('posture')}
            >
              <ShieldCheck size={14} /> ZSP &amp; Rules
            </button>
            <button
              type="button"
              className="seg-btn"
              aria-current={view === 'replay' ? 'page' : undefined}
              onClick={() => setView('replay')}
            >
              <UploadCloud size={14} /> Replay
            </button>
          </nav>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setRequestOpen(true)}
            >
              <Plus size={14} /> Request Pass
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => void handleOpenReport()}
              title="Export Governance & SOC Sign-Off Report"
            >
              <FileText size={13} /> Export
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open Spotlight Command Palette"
            >
              <Search size={13} /> <kbd style={{ fontSize: '0.7rem', opacity: 0.75 }}>⌘K</kbd>
            </button>
            <button
              type="button"
              className="btn"
              onClick={cycleScheme}
              aria-label={`Appearance: ${scheme}`}
              title={`Appearance: ${scheme}`}
            >
              {scheme === 'dark' ? <Moon size={14} /> : <Sun size={14} />}
            </button>
          </div>
        </div>
      </header>

      {error && (
        <div style={{ padding: '12px 24px', color: 'var(--crimson)', borderBlockEnd: '1px solid var(--border)' }}>
          <strong>API Error:</strong> {error}
        </div>
      )}

      {dashboard && (
        <main className="hg-main">
          {/* Top Operational Pulse Strip */}
          <section className="pulse-grid" aria-label="Temporal Governance KPIs">
            <div className="pulse-tile">
              <div className="pulse-label">Active Live Passes</div>
              <div className="pulse-value tabular" style={{ color: 'var(--emerald)' }}>
                {dashboard.kpis.active_leases}
              </div>
              <div className="pulse-sub">
                {dashboard.kpis.pending_requests} pending dual-control
              </div>
            </div>

            <div className="pulse-tile">
              <div className="pulse-label">Open SOC Violations</div>
              <div
                className="pulse-value tabular"
                style={{
                  color:
                    dashboard.kpis.open_violations > 0 ? 'var(--crimson)' : 'var(--emerald)',
                }}
              >
                {dashboard.kpis.open_violations}
              </div>
              <div className="pulse-sub">
                {dashboard.kpis.covered_calls} in-contract covered calls
              </div>
            </div>

            <div className="pulse-tile">
              <div className="pulse-label">Post-Expiry Token Drift</div>
              <div
                className="pulse-value tabular"
                style={{
                  color: dashboard.kpis.post_expiry_calls > 0 ? 'var(--crimson)' : undefined,
                }}
              >
                {dashboard.kpis.post_expiry_calls}
              </div>
              <div className="pulse-sub">Lingering pre-cutoff STS tokens</div>
            </div>

            <div className="pulse-tile">
              <div className="pulse-label">Zero-Lease Shadow Calls</div>
              <div
                className="pulse-value tabular"
                style={{
                  color: dashboard.kpis.shadow_admin_calls > 0 ? 'var(--crimson)' : undefined,
                }}
              >
                {dashboard.kpis.shadow_admin_calls}
              </div>
              <div className="pulse-sub">
                {dashboard.kpis.standing_bypass_roles} roles with standing bypass
              </div>
            </div>

            <div className="pulse-tile">
              <div className="pulse-label">Scope &amp; IP Escapes</div>
              <div
                className="pulse-value tabular"
                style={{
                  color:
                    dashboard.kpis.scope_or_context_escapes > 0 ? 'var(--amber)' : undefined,
                }}
              >
                {dashboard.kpis.scope_or_context_escapes}
              </div>
              <div className="pulse-sub">
                {dashboard.kpis.active_rules}/{dashboard.kpis.total_rules} temporal rules active
              </div>
            </div>
          </section>

          {/* View 1: Hero Calendar Swimlane + Apple Wallet Access Passes */}
          {view === 'passes' && (
            <>
              <TemporalSwimlane
                swimlane={dashboard.swimlane}
                onSelectLease={(lid) => setHighlightedLeaseId(lid)}
              />

              <section>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'baseline',
                    gap: 10,
                    flexWrap: 'wrap',
                    marginBottom: 12,
                  }}
                >
                  <div>
                    <h2 style={{ margin: 0, fontSize: '1.12rem', fontWeight: 700 }}>
                      JIT Elevation Access Passes
                    </h2>
                    <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
                      Dual-control enforced on Tier-0 &amp; production roles · every approved pass mints a time-bounded STS Session Policy
                    </div>
                  </div>
                </div>

                <div className="wallet-grid">
                  {dashboard.leases.map((ls) => (
                    <WalletLeaseCard
                      key={ls.lease_id}
                      lease={ls}
                      highlighted={highlightedLeaseId === ls.lease_id}
                      onNotify={notify}
                      onApprove={async (leaseId, approver) => {
                        try {
                          const d = await api.approveLease(leaseId, approver);
                          setDashboard(d);
                          notify(`Approved ${leaseId} as ${approver}`);
                        } catch (err) {
                          notify(err instanceof Error ? err.message : 'Approval rejected');
                        }
                      }}
                      onDeny={async (leaseId) => {
                        const d = await api.denyLease(
                          leaseId,
                          'lead.marcus@acme.io',
                          'Denied during peer review',
                        );
                        setDashboard(d);
                        notify(`Denied ${leaseId}`);
                      }}
                      onRevoke={async (leaseId) => {
                        const d = await api.revokeLease(leaseId);
                        setDashboard(d);
                        await refreshRules();
                        notify(
                          `Revoked ${leaseId} & generated AWSRevokeOlderSessions cutoff policy`,
                        );
                      }}
                    />
                  ))}
                </div>
              </section>
            </>
          )}

          {/* View 2: Violation Triage */}
          {view === 'violations' && (
            <ViolationsPage
              alerts={dashboard.alerts}
              onUpdated={(d) => {
                setDashboard(d);
                void refreshRules();
              }}
              onNotify={notify}
            />
          )}

          {/* View 3: ZSP Readiness & 10 YAML/Sigma Rules */}
          {view === 'posture' && (
            <PostureRulesPage
              rolePostures={dashboard.role_postures}
              rules={rules}
              onDashboardUpdate={setDashboard}
              onRefreshRules={refreshRules}
              onNotify={notify}
            />
          )}

          {/* View 4: Custom CloudTrail Replay & Invariants */}
          {view === 'replay' && (
            <ReplayPage
              dashboard={dashboard}
              onUpdated={(d) => {
                setDashboard(d);
                void refreshRules();
              }}
              onJumpViolations={() => setView('violations')}
              onNotify={notify}
            />
          )}
        </main>
      )}

      {/* Request New Scoped JIT Lease Modal */}
      <RequestLeaseDialog
        open={requestOpen}
        roles={dashboard?.role_postures ?? []}
        onClose={() => setRequestOpen(false)}
        onSubmit={async (payload) => {
          const d = await api.createLease(payload);
          setDashboard(d);
          setView('passes');
          notify(`Submitted JIT lease request (${payload.ticket_id}) — awaiting peer approval`);
        }}
      />

      {/* Spotlight ⌘K Command Palette */}
      <dialog
        ref={paletteRef}
        className="hg-dialog"
        aria-label="Spotlight Command Palette"
        onClose={() => setPaletteOpen(false)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '14px 18px',
            borderBlockEnd: '1px solid var(--border)',
          }}
        >
          <Search size={16} color="var(--faint)" />
          <input
            type="search"
            value={paletteQuery}
            onChange={(e) => setPaletteQuery(e.target.value)}
            placeholder="Jump to access pass, scenario, rule, or export…"
            aria-label="Spotlight search"
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              outline: 'none',
              color: 'var(--text)',
              font: 'inherit',
              fontSize: '0.9rem',
            }}
          />
        </div>
        <div style={{ maxHeight: 330, overflowY: 'auto', padding: 8 }}>
          {paletteItems.slice(0, 14).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                void item.run();
                setPaletteOpen(false);
              }}
              style={{
                width: '100%',
                textAlign: 'start',
                background: 'transparent',
                border: 'none',
                borderRadius: 10,
                padding: '9px 12px',
                color: 'inherit',
                font: 'inherit',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: 8,
              }}
            >
              <span className="tag" style={{ fontSize: '0.68rem' }}>
                {item.group}
              </span>
              <span style={{ fontSize: '0.84rem', fontWeight: 540 }}>{item.label}</span>
            </button>
          ))}
        </div>
      </dialog>

      {/* Sign-Off Governance Report Modal */}
      <dialog
        ref={reportRef}
        className="hg-dialog hg-dialog-wide"
        aria-label="Export JIT Governance & SOC Sign-Off Report"
        onClose={() => setReportOpen(false)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div
          style={{
            padding: '14px 18px',
            borderBlockEnd: '1px solid var(--border)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
          }}
        >
          <div>
            <strong style={{ fontSize: '0.94rem' }}>
              JIT Privilege &amp; Temporal SOC Sign-Off Report
            </strong>
            <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>
              Export active/expired leases, temporal violations, and ZSP role posture
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <div className="seg-group">
              <button
                type="button"
                className="seg-btn"
                aria-pressed={reportFmt === 'markdown'}
                onClick={() => setReportFmt('markdown')}
              >
                Markdown
              </button>
              <button
                type="button"
                className="seg-btn"
                aria-pressed={reportFmt === 'json'}
                onClick={() => setReportFmt('json')}
              >
                JSON
              </button>
            </div>
            <button
              type="button"
              className="btn"
              onClick={() => {
                if (!reportData) return;
                const txt =
                  reportFmt === 'markdown'
                    ? reportData.markdown
                    : JSON.stringify(reportData.json_report, null, 2);
                void navigator.clipboard.writeText(txt);
                notify('Copied governance report');
              }}
            >
              <Copy size={13} /> Copy
            </button>
            <button type="button" className="btn btn-primary" onClick={handleDownloadReport}>
              <Download size={13} /> Download .{reportFmt === 'markdown' ? 'md' : 'json'}
            </button>
            <button
              type="button"
              className="btn"
              aria-label="Close report modal"
              onClick={() => setReportOpen(false)}
            >
              <X size={14} />
            </button>
          </div>
        </div>
        <div style={{ padding: 16 }}>
          <pre
            className="code-block mono"
            style={{
              maxHeight: '62dvh',
              whiteSpace: reportFmt === 'markdown' ? 'pre-wrap' : 'pre',
              overflowWrap: 'anywhere',
            }}
          >
            {reportData
              ? reportFmt === 'markdown'
                ? reportData.markdown
                : JSON.stringify(reportData.json_report, null, 2)
              : 'Generating report…'}
          </pre>
        </div>
      </dialog>

      {toast && (
        <div role="status" aria-live="polite" className="hg-toast">
          {toast}
        </div>
      )}
    </div>
  );
}

export default App;
