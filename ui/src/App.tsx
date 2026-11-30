/*
ui/src/App.tsx
Root application component rendering navigation sidebar, control-plane header, and active views.
*/

import { useState, useEffect } from 'react';
import Runs from './pages/Runs';
import PlanApproval from './pages/PlanApproval';
import GraphExplorer from './pages/GraphExplorer';
import PolicyExceptions from './pages/PolicyExceptions';
import Expiry from './pages/Expiry';
import Metrics from './pages/Metrics';
import {
  IconShield,
  IconScale,
  IconNetwork,
  IconFileText,
  IconClock,
  IconBarChart,
  IconShieldCheck,
  IconRefresh,
} from './components/Icons';
import { fetchPendingApprovals, fetchRuns, type RunSummary } from './api/client';
import { usePolling } from './hooks/usePolling';

type TabType = 'runs' | 'approval' | 'graph' | 'exceptions' | 'expiry' | 'metrics';

interface NavConfig {
  id: TabType;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_GROUPS: { label: string; items: NavConfig[] }[] = [
  {
    label: 'Operations',
    items: [
      { id: 'runs', label: 'Remediation Runs', icon: IconShield },
      { id: 'approval', label: 'Approvals', icon: IconScale },
      { id: 'exceptions', label: 'Policy Exceptions', icon: IconFileText },
      { id: 'expiry', label: 'Expiry & Tokens', icon: IconClock },
    ],
  },
  {
    label: 'Insights',
    items: [
      { id: 'graph', label: 'Dependency Graph', icon: IconNetwork },
      { id: 'metrics', label: 'Metrics', icon: IconBarChart },
    ],
  },
];
const NAV_CONFIGS = NAV_GROUPS.flatMap(({ items }) => items);

function readTab(): TabType {
  const hash = window.location.hash.replace(/^#\/?/, '');
  return NAV_CONFIGS.find((item) => item.id === hash)?.id ?? 'runs';
}

function runPollInterval(runs: RunSummary[] | null): number {
  return runs?.some((run) => run.terminal_status === 'queued' || run.terminal_status === 'running')
    ? 15_000
    : 60_000;
}

export function App() {
  const [activeTab, setActiveTab] = useState<TabType>(readTab);
  const [menuOpen, setMenuOpen] = useState(false);
  const approvals = usePolling(fetchPendingApprovals, 30_000);
  const runs = usePolling(fetchRuns, runPollInterval, activeTab === 'runs' || activeTab === 'graph');
  const pendingApprovalsCount = approvals.data?.plans.length ?? 0;
  const approvalStatusUnavailable = approvals.failed || approvals.data?.supabase_status === 'unavailable';

  useEffect(() => {
    const onHashChange = () => setActiveTab(readTab());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const renderActiveView = () => {
    switch (activeTab) {
      case 'approval':
        return (
          <PlanApproval
            queue={approvals.data}
            refreshing={approvals.refreshing}
            failed={approvals.failed}
            onRefresh={approvals.refresh}
            onDecisionRecorded={approvals.refreshAfterChange}
          />
        );
      case 'graph':
        return <GraphExplorer runs={runs.data} failed={runs.failed} refreshing={runs.refreshing} onRefresh={runs.refresh} />;
      case 'exceptions':
        return <PolicyExceptions />;
      case 'expiry':
        return <Expiry />;
      case 'metrics':
        return <Metrics />;
      case 'runs':
      default:
        return <Runs data={runs.data} refreshing={runs.refreshing} failed={runs.failed} onRefresh={runs.refresh} />;
    }
  };

  const activeNav = NAV_CONFIGS.find((n) => n.id === activeTab);

  return (
    <div className="dashboard-shell">
      <a className="skip-link" href="#dashboard-content" onClick={(event) => {
        event.preventDefault();
        document.getElementById('dashboard-content')?.focus();
      }}>Skip to content</a>
      <aside className="dashboard-sidebar" data-open={menuOpen}>
        <div className="sidebar-header">
          <a href="#/runs" className="dashboard-brand" onClick={() => setMenuOpen(false)}>
            <span className="brand-mark"><IconShieldCheck className="size-5" /></span>
            <span><strong>VulnFlow</strong><small>Security workspace</small></span>
          </a>
          <button
            type="button"
            className="menu-toggle"
            aria-expanded={menuOpen}
            aria-controls="workspace-navigation"
            onClick={() => setMenuOpen((current) => !current)}
          >
            <span className="menu-lines" aria-hidden="true" /> Menu
          </button>
        </div>
        <nav className="dashboard-nav" id="workspace-navigation" aria-label="Workspace">
          {NAV_GROUPS.map(({ label, items }) => (
            <div className="nav-group" key={label}>
              <p>{label}</p>
              {items.map(({ id, label, icon: Icon }) => (
                <a
                  key={id}
                  href={`#/${id}`}
                  className="nav-link"
                  aria-current={activeTab === id ? 'page' : undefined}
                  onClick={() => setMenuOpen(false)}
                >
                  <Icon className="size-[17px]" />
                  <span>{label}</span>
                  {id === 'approval' && pendingApprovalsCount > 0 && (
                    <span className="nav-count" title={approvalStatusUnavailable ? 'Last known approval count' : undefined}>{pendingApprovalsCount}</span>
                  )}
                </a>
              ))}
            </div>
          ))}
        </nav>
      </aside>

      <div className="dashboard-main">
        <header className="dashboard-topbar">
          <div className="dashboard-crumb">
            <span>Workspace</span><span aria-hidden="true">/</span><strong>{activeNav?.label}</strong>
          </div>
          <div className="topbar-actions">
            {(approvalStatusUnavailable || pendingApprovalsCount > 0) && (
              <a href="#/approval" className="topbar-notice">
                <span className="status-dot" />
                {approvalStatusUnavailable ? 'Approval status unavailable' : `${pendingApprovalsCount} awaiting review`}
              </a>
            )}
            <button
              type="button"
              onClick={() => void approvals.refresh()}
              disabled={approvals.refreshing}
              aria-label="Refresh approval status"
              title="Refresh approval status"
              className="dashboard-button icon-button"
            >
              <IconRefresh className={`size-4 ${approvals.refreshing ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </header>
        <main className="dashboard-content" id="dashboard-content" tabIndex={-1}>{renderActiveView()}</main>
      </div>
    </div>
  );
}

export default App;
