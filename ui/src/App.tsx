/*
ui/src/App.tsx
Root application component rendering navigation sidebar, control-plane header,
TanStack Query data orchestration, event-driven invalidation, and active views.
*/

import { useCallback, useEffect, useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import Runs from './pages/Runs';
import RunDetail from './pages/RunDetail';
import PlanApproval from './pages/PlanApproval';
import GraphExplorer from './pages/GraphExplorer';
import PolicyExceptions from './pages/PolicyExceptions';
import Expiry from './pages/Expiry';
import Metrics from './pages/Metrics';
import { ErrorBoundary } from './components/ErrorBoundary';
import { CopilotDrawer } from './components/CopilotDrawer';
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
import {
  fetchApprovalSummary,
  fetchRunsPage,
} from './api/client';
import { queryKeys } from './api/queryClient';
import { useRealtimeEvents } from './hooks/useRealtimeEvents';

type TabType = 'runs' | 'approval' | 'graph' | 'exceptions' | 'expiry' | 'metrics';

interface RouteState {
  tab: TabType;
  runId: string | null;
}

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

function readRoute(): RouteState {
  const hash = window.location.hash.replace(/^#\/?/, '');
  if (hash.startsWith('runs/')) {
    const candidate = decodeURIComponent(hash.slice('runs/'.length).split('?')[0]);
    if (/^RUN-[a-zA-Z0-9-]+$/.test(candidate)) {
      return { tab: 'runs', runId: candidate };
    }
  }
  const tab = NAV_CONFIGS.find((item) => item.id === hash)?.id ?? 'runs';
  return { tab, runId: null };
}

export function App() {
  const [route, setRoute] = useState<RouteState>(readRoute);
  const [menuOpen, setMenuOpen] = useState(false);
  const [copilotOpen, setCopilotOpen] = useState(false);

  const [runsPageNum, setRunsPageNum] = useState(1);
  const [runsStatusFilter, setRunsStatusFilter] = useState('all');
  const [runsSearchQuery, setRunsSearchQuery] = useState('');

  const activeTab = route.tab;
  const selectedRunId = route.runId;

  const realtime = useRealtimeEvents(true);
  const sseConnected = realtime.connectionState === 'connected';

  const approvalsQuery = useQuery({
    queryKey: queryKeys.approvals.summary(),
    queryFn: ({ signal }) => fetchApprovalSummary(undefined, signal),
    staleTime: sseConnected ? Infinity : 30_000,
    refetchInterval: sseConnected ? false : 60_000,
    refetchIntervalInBackground: false,
  });

  const runsParams = {
    page: runsPageNum,
    limit: 10,
    status: runsStatusFilter,
    q: runsSearchQuery,
  };

  const runsQuery = useQuery({
    queryKey: queryKeys.runs.list(runsParams),
    queryFn: ({ signal }) => fetchRunsPage(runsParams, signal),
    enabled: (activeTab === 'runs' && !selectedRunId) || activeTab === 'graph',
    placeholderData: keepPreviousData,
    staleTime: (query) => {
      const hasActive = query.state.data?.runs.some(
        (run) => run.terminal_status === 'queued' || run.terminal_status === 'running',
      );
      return hasActive ? 10_000 : Infinity;
    },
    refetchInterval: (query) => {
      const hasActive = query.state.data?.runs.some(
        (run) => run.terminal_status === 'queued' || run.terminal_status === 'running',
      );
      if (!hasActive) return false;
      return sseConnected ? false : 12_000;
    },
    refetchIntervalInBackground: false,
  });

  const refreshApprovals = useCallback(async () => {
    await approvalsQuery.refetch();
  }, [approvalsQuery]);

  const refreshRuns = useCallback(async () => {
    await runsQuery.refetch();
  }, [runsQuery]);

  const pendingApprovalsCount =
    approvalsQuery.data?.count ?? approvalsQuery.data?.plans.length ?? 0;
  const approvalStatusUnavailable =
    approvalsQuery.isError || approvalsQuery.data?.supabase_status === 'unavailable';

  useEffect(() => {
    const onHashChange = () => setRoute(readRoute());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const handleStatusFilterChange = useCallback((status: string) => {
    setRunsStatusFilter(status);
    setRunsPageNum(1);
  }, []);

  const handleSearchQueryChange = useCallback((query: string) => {
    setRunsSearchQuery(query);
    setRunsPageNum(1);
  }, []);

  const handleInspectRun = useCallback((runId: string) => {
    window.location.hash = `#/runs/${encodeURIComponent(runId)}`;
  }, []);

  const handleBackToRuns = useCallback(() => {
    window.location.hash = '#/runs';
  }, []);

  const renderActiveView = () => {
    if (activeTab === 'runs' && selectedRunId) {
      return <RunDetail key={selectedRunId} runId={selectedRunId} onBack={handleBackToRuns} />;
    }
    switch (activeTab) {
      case 'approval':
        return (
          <PlanApproval
            queue={approvalsQuery.data ?? null}
            refreshing={approvalsQuery.isFetching}
            failed={approvalsQuery.isError}
            onRefresh={refreshApprovals}
            onDecisionRecorded={refreshApprovals}
          />
        );
      case 'graph':
        return (
          <GraphExplorer
            runs={runsQuery.data?.runs ?? null}
            failed={runsQuery.isError}
            refreshing={runsQuery.isFetching}
            onRefresh={refreshRuns}
          />
        );
      case 'exceptions':
        return <PolicyExceptions />;
      case 'expiry':
        return <Expiry />;
      case 'metrics':
        return <Metrics />;
      case 'runs':
      default:
        return (
          <Runs
            data={runsQuery.data?.runs ?? null}
            pagination={runsQuery.data?.pagination ?? null}
            statusFilter={runsStatusFilter}
            searchQuery={runsSearchQuery}
            refreshing={runsQuery.isFetching}
            failed={runsQuery.isError}
            onStatusFilterChange={handleStatusFilterChange}
            onSearchQueryChange={handleSearchQueryChange}
            onPageChange={setRunsPageNum}
            onInspectRun={handleInspectRun}
            onRefresh={refreshRuns}
          />
        );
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
                  <Icon className="size-4.25" />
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
            <span>Workspace</span><span aria-hidden="true">/</span>
            <strong>{selectedRunId ? `${activeNav?.label} / ${selectedRunId}` : activeNav?.label}</strong>
          </div>
          <div className="topbar-actions">
            <span
              className="status-pill"
              data-tone={sseConnected ? 'green' : undefined}
              title={
                sseConnected
                  ? 'Event-driven live updates active (idle polling disabled)'
                  : 'Reconnecting to live stream; fallback polling active'
              }
            >
              <span className="status-dot" />
              {sseConnected ? 'Live' : 'Syncing'}
            </span>
            {(approvalStatusUnavailable || pendingApprovalsCount > 0) && (
              <a href="#/approval" className="topbar-notice">
                <span className="status-dot" />
                {approvalStatusUnavailable ? 'Approval status unavailable' : `${pendingApprovalsCount} awaiting review`}
              </a>
            )}
            <button
              type="button"
              onClick={() => setCopilotOpen(true)}
              className="dashboard-button"
              aria-label="Open Ask VulnFlow Copilot"
              title="Ask VulnFlow Copilot"
            >
              Ask VulnFlow
            </button>
            <button
              type="button"
              onClick={() => void refreshApprovals()}
              disabled={approvalsQuery.isFetching}
              aria-label="Refresh approval status"
              title="Refresh approval status"
              className="dashboard-button icon-button"
            >
              <IconRefresh className={`size-4 ${approvalsQuery.isFetching ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </header>
        <main className="dashboard-content" id="dashboard-content" tabIndex={-1}>
          <ErrorBoundary key={`${activeTab}:${selectedRunId ?? ''}`}>
            {renderActiveView()}
          </ErrorBoundary>
        </main>
      </div>
      <CopilotDrawer
        open={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        runId={selectedRunId}
        activeTab={activeTab}
      />
    </div>
  );
}

export default App;
