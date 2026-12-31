/*
ui/src/pages/PlanApproval.tsx
Page presenting proposed remediation plans for human review, verification diffs, and sign-off.
*/

import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQueries, useQuery } from '@tanstack/react-query';
import {
  fetchApprovalDetail,
  fetchAuthSession,
  getSsoLoginUrl,
  logoutSsoSession,
  sendEmailOtp,
  submitBatchPlanApproval,
  submitPlanApproval,
  verifyEmailOtp,
  type ApprovalQueue,
  type PendingApprovalItem,
  type WorkflowDispatchInfo,
} from '../api/client';
import { queryKeys } from '../api/queryClient';
import { PageHeader, PaginationBar, RefreshButton } from '../components/Dashboard';
import {
  IconCheck,
  IconAlertTriangle,
  IconShieldCheck,
  IconCheckCircle,
  IconChevronDown,
  IconArrowUp,
} from '../components/Icons';

interface PlanApprovalProps {
  queue: ApprovalQueue | null;
  refreshing: boolean;
  failed: boolean;
  onRefresh: () => Promise<void>;
  onDecisionRecorded: () => Promise<void>;
}

const ECOSYSTEM_ORDER = ['npm', 'python', 'java', 'go', 'cargo', 'ruby', 'nuget', 'secrets', 'other'] as const;
const ECOSYSTEM_LABELS: Record<string, string> = {
  npm: 'npm',
  python: 'Python',
  java: 'Java',
  go: 'Go',
  cargo: 'Cargo',
  ruby: 'Ruby',
  nuget: 'NuGet',
  secrets: 'Secrets',
  other: 'Other',
};

function resolveEcosystem(plan: PendingApprovalItem): string {
  const candidates = [plan.ecosystem, plan.targetPackage];
  for (const raw of candidates) {
    const val = (raw || '').trim().toLowerCase();
    if (!val) continue;
    if (val === 'npm' || val === 'node' || val.startsWith('npm:') || val.startsWith('node:')) return 'npm';
    if (val === 'python' || val === 'pip' || val === 'pypi' || val.startsWith('pip:') || val.startsWith('pypi:') || val.startsWith('python:')) return 'python';
    if (val === 'java' || val === 'maven' || val === 'gradle' || val.startsWith('maven:') || val.startsWith('gradle:') || val.startsWith('java:')) return 'java';
    if (val === 'go' || val === 'golang' || val.startsWith('go:') || val.startsWith('golang:')) return 'go';
    if (val === 'cargo' || val === 'rust' || val.startsWith('cargo:') || val.startsWith('rust:')) return 'cargo';
    if (val === 'ruby' || val === 'gem' || val === 'rubygems' || val === 'bundler' || val.startsWith('gem:') || val.startsWith('rubygems:') || val.startsWith('bundler:') || val.startsWith('ruby:')) return 'ruby';
    if (val === 'nuget' || val === 'dotnet' || val.startsWith('nuget:') || val.startsWith('dotnet:')) return 'nuget';
    if (val === 'secrets' || val === 'secret' || val.startsWith('secret:')) return 'secrets';
  }
  return plan.action === 'ROTATE' ? 'secrets' : 'other';
}

function ecosystemLabel(key: string): string {
  return ECOSYSTEM_LABELS[key] || key.toUpperCase();
}

function parseCreatedAtMs(createdAt?: string): number {
  if (!createdAt) return 0;
  const parsed = Date.parse(createdAt);
  return Number.isFinite(parsed) ? parsed : 0;
}

function formatApprovalDate(createdAt?: string): string {
  const ms = parseCreatedAtMs(createdAt);
  if (!ms) return 'Date unavailable';
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(new Date(ms));
}

export const PlanApproval: React.FC<PlanApprovalProps> = ({ queue, refreshing, failed, onRefresh, onDecisionRecorded }) => {
  const { plans, supabase_status, organization_slug, recorded_pending_runs = 0 } = queue ?? { plans: [] };
  const loading = !queue && !failed;
  const unavailable = failed || supabase_status === 'unavailable';
  const [message, setMessage] = useState<{ text: string; type: 'success' | 'danger' } | null>(null);
  const [selectedGroups, setSelectedGroups] = useState<Record<string, string>>({});
  const [decisionMessages, setDecisionMessages] = useState<Record<string, string>>({});
  const [messageErrors, setMessageErrors] = useState<Record<string, string>>({});
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [ecosystemFilter, setEcosystemFilter] = useState<string>('all');
  const [packageSearch, setPackageSearch] = useState('');
  const [approvalPage, setApprovalPage] = useState(1);
  const APPROVAL_PAGE_SIZE = 10;
  const [showGoToTop, setShowGoToTop] = useState(false);
  const [otpEmail, setOtpEmail] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [otpSent, setOtpSent] = useState(false);
  const [submittingId, setSubmittingId] = useState<string | null>(null);

  const authSessionQuery = useQuery({
    queryKey: queryKeys.auth.session(),
    queryFn: ({ signal }) => fetchAuthSession(signal),
    staleTime: 60_000,
  });
  const authSession = authSessionQuery.data ?? null;

  const sortedPlans = useMemo(
    () => [...plans].sort((a, b) => parseCreatedAtMs(b.createdAt) - parseCreatedAtMs(a.createdAt)),
    [plans],
  );

  const ecosystemCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const plan of sortedPlans) {
      const eco = resolveEcosystem(plan);
      counts[eco] = (counts[eco] || 0) + 1;
    }
    return counts;
  }, [sortedPlans]);

  const availableEcosystems = useMemo(
    () => Object.keys(ecosystemCounts).sort((a, b) => {
      const ia = ECOSYSTEM_ORDER.indexOf(a as (typeof ECOSYSTEM_ORDER)[number]);
      const ib = ECOSYSTEM_ORDER.indexOf(b as (typeof ECOSYSTEM_ORDER)[number]);
      if (ia !== -1 && ib !== -1) return ia - ib;
      if (ia !== -1) return -1;
      if (ib !== -1) return 1;
      return a.localeCompare(b);
    }),
    [ecosystemCounts],
  );

  const activeEcosystem = ecosystemFilter !== 'all' && !ecosystemCounts[ecosystemFilter]
    ? 'all'
    : ecosystemFilter;

  const normalizedSearch = packageSearch.trim().toLowerCase();

  const filteredPlans = useMemo(
    () => sortedPlans.filter((plan) => {
      if (activeEcosystem !== 'all' && resolveEcosystem(plan) !== activeEcosystem) {
        return false;
      }
      if (!normalizedSearch) return true;
      return (
        plan.targetPackage.toLowerCase().includes(normalizedSearch)
        || plan.id.toLowerCase().includes(normalizedSearch)
        || plan.repo.toLowerCase().includes(normalizedSearch)
        || (plan.proposedVersion || '').toLowerCase().includes(normalizedSearch)
      );
    }),
    [sortedPlans, activeEcosystem, normalizedSearch],
  );

  const totalApprovalPages = Math.max(1, Math.ceil(filteredPlans.length / APPROVAL_PAGE_SIZE));
  const safeApprovalPage = Math.min(approvalPage, totalApprovalPages);
  const pagedPlans = useMemo(
    () => filteredPlans.slice((safeApprovalPage - 1) * APPROVAL_PAGE_SIZE, safeApprovalPage * APPROVAL_PAGE_SIZE),
    [filteredPlans, safeApprovalPage],
  );

  const detailQueries = useQueries({
    queries: pagedPlans.map((plan) => ({
      queryKey: queryKeys.approvals.detail(plan.id, plan.repo),
      queryFn: ({ signal }: { signal: AbortSignal }) => fetchApprovalDetail(plan.id, plan.repo, signal),
      enabled: Boolean(expandedIds[plan.id]),
      staleTime: 60_000,
    })),
  });

  const coupledBundles = useMemo(() => {
    const seenKeys = new Set<string>();
    const bundles: Array<{
      bundleKey: string;
      planIds: string[];
      plans: PendingApprovalItem[];
      repo: string;
      runId: string | null;
      packages: string[];
      sharedDependencies: string[];
      reason: string;
    }> = [];
    const byId = new Map(sortedPlans.map((pl) => [pl.id, pl]));
    for (const pl of sortedPlans) {
      const peers = pl.coupledPlanIds ?? [];
      if (peers.length === 0) continue;
      const allIds = Array.from(new Set([pl.id, ...peers])).sort();
      const key = `${pl.repo}::${allIds.join(',')}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      const members = allIds.map((id) => byId.get(id)).filter((item): item is PendingApprovalItem => Boolean(item));
      if (members.length <= 1) continue;
      const pkgs = members.map((m) => m.targetPackage);
      bundles.push({
        bundleKey: key,
        planIds: allIds,
        plans: members,
        repo: pl.repo,
        runId: pl.runId ?? null,
        packages: pkgs,
        sharedDependencies: pl.sharedDependencies ?? [],
        reason:
          pl.coupledReason
          || `Shares transitive or lockfile edges across ${pkgs.join(', ')}. Approve together so shared pins resolve atomically.`,
      });
    }
    return bundles;
  }, [sortedPlans]);

  const allExpanded = pagedPlans.length > 0 && pagedPlans.every((plan) => Boolean(expandedIds[plan.id]));

  const toggleExpand = (plan: PendingApprovalItem) => {
    setExpandedIds((prev) => ({ ...prev, [plan.id]: !prev[plan.id] }));
  };

  const toggleExpandAll = () => {
    const nextValue = !allExpanded;
    setExpandedIds((prev) => {
      const updated = { ...prev };
      for (const plan of pagedPlans) {
        updated[plan.id] = nextValue;
      }
      return updated;
    });
  };

  useEffect(() => {
    const onScroll = () => setShowGoToTop(window.scrollY > 240);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const loadSession = async () => {
    await authSessionQuery.refetch();
  };

  const decisionMutation = useMutation({
    mutationFn: (vars: {
      planId: string;
      approved: boolean;
      reviewer: string;
      reason: string;
      reviewerGroup: string;
      repoPath?: string;
    }) =>
      submitPlanApproval(
        vars.planId,
        vars.approved,
        vars.reviewer,
        vars.reason,
        vars.reviewerGroup,
        vars.repoPath,
      ),
  });

  useEffect(() => {
    if (!message || message.type === 'danger') return undefined;
    const timer = window.setTimeout(() => setMessage(null), 6000);
    return () => window.clearTimeout(timer);
  }, [message]);

  const formatCiOutcomeNotice = (
    subjectLabel: string,
    result: {
      ok: boolean;
      status: string;
      terminalStatus?: string;
      resumeMode?: string;
      workflowDispatch?: WorkflowDispatchInfo | null;
      error?: string;
    },
    approved: boolean,
    reviewerGroup: string,
  ): { text: string; type: 'success' | 'danger' } => {
    if (result.status === 'unauthorized') {
      return { text: result.error || 'SSO sign-in is required to record a decision.', type: 'danger' };
    }
    if (result.status === 'forbidden') {
      return {
        text: result.error || 'Your authenticated account is not an authorized approver for this group.',
        type: 'danger',
      };
    }
    if (!result.ok) {
      return { text: result.error || `Decision for ${subjectLabel} could not be recorded.`, type: 'danger' };
    }
    if (result.status === 'pending') {
      return {
        text: `${reviewerGroup} approval recorded for ${subjectLabel}; additional groups are still pending.`,
        type: 'success',
      };
    }
    if (!approved) {
      return { text: `${subjectLabel} rejected. Policy block enforced.`, type: 'success' };
    }
    if (result.terminalStatus === 'approved_awaiting_ci') {
      const wd = result.workflowDispatch;
      const reasonParts = [wd?.error || wd?.reason, wd?.details].filter(Boolean);
      const reasonText = reasonParts.length > 0 ? reasonParts.join(' — ') : (result.resumeMode || 'GitHub Actions dispatch did not run');
      return {
        text: `${subjectLabel} approved, but GitHub Actions did not start (${reasonText}). Check server logs or GITHUB_TOKEN / VULNFLOW_GITHUB_RESUME_WORKFLOW.`,
        type: 'danger',
      };
    }
    return {
      text: `${subjectLabel} approved.${result.terminalStatus ? ` Workflow status: ${result.terminalStatus}.` : ''}`,
      type: 'success',
    };
  };

  const handleSendOtp = async () => {
    const res = await sendEmailOtp(otpEmail.trim());
    if (res.ok) {
      setOtpSent(true);
      setMessage({ text: `Verification code sent to ${otpEmail.trim()}.`, type: 'success' });
    } else {
      setMessage({ text: res.error || 'Could not send verification code.', type: 'danger' });
    }
  };

  const handleVerifyOtp = async () => {
    const res = await verifyEmailOtp(otpEmail.trim(), otpCode.trim());
    if (res.ok) {
      setOtpCode('');
      setOtpSent(false);
      await loadSession();
      setMessage({ text: `Signed in as ${otpEmail.trim()}.`, type: 'success' });
    } else {
      setMessage({ text: res.error || 'Invalid verification code.', type: 'danger' });
    }
  };

  const handleLogout = async () => {
    await logoutSsoSession();
    await loadSession();
  };

  const batchDecisionMutation = useMutation({
    mutationFn: (vars: {
      planIds: string[];
      approved: boolean;
      reviewer: string;
      reason: string;
      reviewerGroup: string;
      repoPath?: string;
      runId?: string | null;
    }) =>
      submitBatchPlanApproval(
        vars.planIds,
        vars.approved,
        vars.reviewer,
        vars.reason,
        vars.reviewerGroup,
        vars.repoPath,
        vars.runId,
      ),
  });

  const handleBatchDecision = async (
    bundleKey: string,
    planIds: string[],
    repo: string,
    runId: string | null | undefined,
    approved: boolean,
    fallbackPlan?: PendingApprovalItem,
  ) => {
    const rawMsg = (
      decisionMessages[bundleKey]
      || (fallbackPlan ? decisionMessages[fallbackPlan.id] : '')
      || ''
    ).trim();
    if (!rawMsg) {
      if (fallbackPlan) {
        setExpandedIds((prev) => ({ ...prev, [fallbackPlan.id]: true }));
        setMessageErrors((prev) => ({
          ...prev,
          [fallbackPlan.id]: `Please enter a ${approved ? 'approval' : 'rejection'} message before submitting the bundle.`,
        }));
      }
      setMessageErrors((prev) => ({
        ...prev,
        [bundleKey]: `Please enter a ${approved ? 'approval' : 'rejection'} message before submitting the bundle.`,
      }));
      return;
    }

    const rep = fallbackPlan ?? sortedPlans.find((pl) => planIds.includes(pl.id));
    const outstandingGroups = (rep?.requiredGroups || ['security', 'developer']).filter(
      (group) => !(rep?.satisfiedGroups || []).includes(group),
    );
    const reviewerGroup = (rep ? selectedGroups[rep.id] : undefined) || outstandingGroups[0] || 'security';
    setSubmittingId(bundleKey);
    try {
      const result = await batchDecisionMutation.mutateAsync({
        planIds,
        approved,
        reviewer: authSession?.user?.email || import.meta.env?.VITE_REVIEWER_ID || 'security-lead@corp.internal',
        reason: rawMsg,
        reviewerGroup,
        repoPath: repo === 'workspace' ? '.' : repo,
        runId: runId ?? undefined,
      });

      setMessage(
        formatCiOutcomeNotice(`Coupled bundle (${planIds.length} plans)`, result, approved, reviewerGroup),
      );
      if (result.ok) {
        setDecisionMessages((prev) => {
          const next = { ...prev };
          delete next[bundleKey];
          for (const pid of planIds) delete next[pid];
          return next;
        });
        setMessageErrors((prev) => {
          const next = { ...prev };
          delete next[bundleKey];
          for (const pid of planIds) delete next[pid];
          return next;
        });
        await onDecisionRecorded();
      }
    } finally {
      setSubmittingId(null);
    }
  };

  const handleDecision = async (plan: PendingApprovalItem, approved: boolean) => {
    const reason = (decisionMessages[plan.id] || '').trim();
    if (!reason) {
      setExpandedIds((prev) => ({ ...prev, [plan.id]: true }));
      setMessageErrors((prev) => ({
        ...prev,
        [plan.id]: `Please enter a ${approved ? 'approval' : 'rejection'} message before submitting.`,
      }));
      return;
    }

    const outstandingGroups = (plan.requiredGroups || ['security', 'developer']).filter(
      (group) => !(plan.satisfiedGroups || []).includes(group),
    );
    const reviewerGroup = selectedGroups[plan.id] || outstandingGroups[0] || 'security';
    setSubmittingId(plan.id);
    try {
      const result = await decisionMutation.mutateAsync({
        planId: plan.id,
        approved,
        reviewer: authSession?.user?.email || import.meta.env?.VITE_REVIEWER_ID || 'security-lead@corp.internal',
        reason,
        reviewerGroup,
        repoPath: plan.repo === 'workspace' ? '.' : plan.repo,
      });

      setMessage(formatCiOutcomeNotice(`Plan ${plan.id}`, result, approved, reviewerGroup));
      if (result.ok) {
        setDecisionMessages((prev) => {
          const next = { ...prev };
          delete next[plan.id];
          return next;
        });
        setMessageErrors((prev) => {
          const next = { ...prev };
          delete next[plan.id];
          return next;
        });
        await onDecisionRecorded();
      }
    } finally {
      setSubmittingId(null);
    }
  };

  return (
    <div className="dashboard-page">
      <PageHeader
        title="Security approvals"
        description="Review proposed changes before VulnFlow can commit them or open a pull request."
        action={<RefreshButton refreshing={refreshing} onRefresh={() => void onRefresh()} />}
      />

      {failed && (
        <div role="alert" className="dashboard-notice flex items-center gap-2" data-tone="red">
          <IconAlertTriangle className="size-4 shrink-0" />
          <span>{queue ? 'Could not refresh approvals. The last loaded queue may be stale.' : 'Could not load approvals. Try refreshing the queue.'}</span>
        </div>
      )}

      {!failed && supabase_status === 'unavailable' && (
        <div role="alert" className="dashboard-notice">
          Supabase approvals could not be checked. Check Supabase credentials and network connectivity.
        </div>
      )}

      {(plans.length > 0 || authSession?.required) && (
        <section className="dashboard-panel panel-body space-y-3" aria-labelledby="reviewer-heading">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 id="reviewer-heading" className="panel-title">Reviewer identity</h2>
            {authSession?.authenticated && authSession.user ? (
              <div className="flex items-center gap-2 text-xs">
                <span className="status-pill" data-tone="green">
                  <span className="status-dot" />
                  {authSession.user.email} ({authSession.user.provider})
                </span>
                <button type="button" onClick={() => void handleLogout()} className="dashboard-button">
                  Sign out
                </button>
              </div>
            ) : authSession?.required && authSession.backend !== 'unconfigured' ? (
              authSession.backend === 'supabase' && authSession.login_method === 'otp' ? (
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="email"
                    placeholder="approver@company.com"
                    value={otpEmail}
                    onChange={(event) => setOtpEmail(event.target.value)}
                    className="field-control w-auto"
                  />
                  {!otpSent ? (
                    <button type="button" onClick={() => void handleSendOtp()} className="dashboard-button dashboard-button-primary">
                      Send email code
                    </button>
                  ) : (
                    <>
                      <input
                        type="text"
                        placeholder="6-digit code"
                        value={otpCode}
                        onChange={(event) => setOtpCode(event.target.value)}
                        className="field-control w-28"
                      />
                      <button type="button" onClick={() => void handleVerifyOtp()} className="dashboard-button dashboard-button-primary">
                        Verify code
                      </button>
                    </>
                  )}
                </div>
              ) : (
                <a href={getSsoLoginUrl('/#/approval')} className="dashboard-button dashboard-button-primary">
                  Sign in with {authSession.login_method === 'oidc' ? 'Enterprise SSO' : authSession.login_method.toUpperCase()}
                </a>
              )
            ) : null}
          </div>
          {plans.length > 0 && (
            <div className="review-controls">
              <label>
                Search packages
                <input
                  type="search"
                  placeholder="Search by package name, plan ID, or repository (e.g. express, axios)"
                  value={packageSearch}
                  onChange={(event) => {
                    setPackageSearch(event.target.value);
                    setApprovalPage(1);
                  }}
                  className="field-control"
                />
              </label>
            </div>
          )}
        </section>
      )}

      {message && (
        <div
          role="status"
          aria-live="polite"
          className="dashboard-notice dashboard-toast flex items-start gap-2.5"
          data-tone={message.type === 'success' ? 'green' : 'red'}
        >
          {message.type === 'success' ? (
            <IconCheckCircle className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
          ) : (
            <IconAlertTriangle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
          )}
          <span className="flex-1">{message.text}</span>
          <button
            type="button"
            aria-label="Dismiss notification"
            onClick={() => setMessage(null)}
            className="shrink-0 rounded px-1.5 py-0.5 text-xs font-semibold opacity-70 hover:opacity-100"
          >
            ✕
          </button>
        </div>
      )}

      {loading ? (
        <div className="dashboard-panel empty-state" role="status">
          <div className="inline-block animate-spin rounded-full size-6 border-2 border-violet-200 border-t-violet-700 mb-2" />
          <p className="panel-caption">Checking for pending approvals…</p>
        </div>
      ) : plans.length === 0 && unavailable ? null : plans.length === 0 ? (
        <div className="dashboard-panel empty-state">
          <span className="stat-icon" data-tone="green"><IconShieldCheck className="size-6" /></span>
          <h2 className="panel-title">No pending approvals</h2>
          <p className="panel-caption">
            {supabase_status === 'checked' && organization_slug
              ? <>Supabase organization <strong>{organization_slug}</strong> returned no pending approvals.</>
              : supabase_status === 'not_configured'
                ? 'The offline approval queue is empty. Supabase is not configured on this server.'
                : 'The server returned an empty approval queue.'}
          </p>
          {recorded_pending_runs > 0 && (
            <p className="panel-caption">
              Run history still contains {recorded_pending_runs} {recorded_pending_runs === 1 ? 'run marked' : 'runs marked'}
              {' '}as awaiting review. Those runs have no actionable entry in this queue.
            </p>
          )}
        </div>
      ) : (
        <section className="space-y-4" aria-label="Plans awaiting review">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="panel-title">
                {filteredPlans.length === sortedPlans.length
                  ? `${sortedPlans.length} ${sortedPlans.length === 1 ? 'plan' : 'plans'} awaiting review`
                  : `Showing ${filteredPlans.length} of ${sortedPlans.length} plans awaiting review`}
              </h2>
              <p className="panel-caption">Sorted by latest approval request first.</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="table-filters" role="group" aria-label="Filter approvals by ecosystem">
                <button
                  type="button"
                  className="table-filter"
                  aria-pressed={activeEcosystem === 'all'}
                  onClick={() => {
                    setEcosystemFilter('all');
                    setApprovalPage(1);
                  }}
                >
                  All ({sortedPlans.length})
                </button>
                {availableEcosystems.map((eco) => (
                  <button
                    key={eco}
                    type="button"
                    className="table-filter"
                    aria-pressed={activeEcosystem === eco}
                    onClick={() => {
                      setEcosystemFilter(eco);
                      setApprovalPage(1);
                    }}
                  >
                    {ecosystemLabel(eco)} ({ecosystemCounts[eco]})
                  </button>
                ))}
              </div>
              {pagedPlans.length > 0 && (
                <button
                  type="button"
                  onClick={toggleExpandAll}
                  className="dashboard-button text-xs min-h-[34px] py-1.5 px-3"
                >
                  {allExpanded ? 'Collapse all' : 'Expand all'}
                </button>
              )}
            </div>
          </div>

          {coupledBundles.length > 0 && (
            <div className="space-y-3" aria-label="Coupled dependency bundles">
              {coupledBundles.map((bundle) => {
                const bundleMsg = decisionMessages[bundle.bundleKey] || '';
                const bundleErr = messageErrors[bundle.bundleKey];
                const isBundleSubmitting = submittingId === bundle.bundleKey;
                return (
                  <article key={bundle.bundleKey} className="dashboard-panel panel-body space-y-3 border-l-4 border-l-amber-500">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="status-pill" data-tone="amber">
                            Coupled Bundle · {bundle.plans.length} plans
                          </span>
                          <h3 className="panel-title font-mono wrap-anywhere">
                            {bundle.packages.join(', ')}
                          </h3>
                        </div>
                        <p className="panel-caption">{bundle.reason}</p>
                        <p className="panel-caption font-mono text-[11px] wrap-anywhere">
                          {bundle.repo} · Plan IDs: {bundle.planIds.join(', ')}
                          {bundle.sharedDependencies.length > 0
                            ? ` · Shared deps: ${bundle.sharedDependencies.join(', ')}`
                            : ''}
                        </p>
                      </div>
                    </div>

                    <div className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-end">
                      <div className="flex-1 space-y-1">
                        <label htmlFor={`bundle-msg-${bundle.bundleKey}`} className="block text-xs font-semibold">
                          Bundle approval or rejection message <span className="text-rose-700" aria-hidden="true">*</span>
                        </label>
                        <input
                          id={`bundle-msg-${bundle.bundleKey}`}
                          type="text"
                          placeholder={`Approve ${bundle.plans.length} coupled updates together...`}
                          value={bundleMsg}
                          onChange={(event) => {
                            const nextVal = event.target.value;
                            setDecisionMessages((prev) => ({ ...prev, [bundle.bundleKey]: nextVal }));
                            if (nextVal.trim() && bundleErr) {
                              setMessageErrors((prev) => {
                                const next = { ...prev };
                                delete next[bundle.bundleKey];
                                return next;
                              });
                            }
                          }}
                          className={`field-control ${bundleErr ? 'border-rose-500' : ''}`}
                        />
                        {bundleErr && (
                          <p role="alert" className="text-xs font-medium text-rose-700">{bundleErr}</p>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={isBundleSubmitting}
                          onClick={() => void handleBatchDecision(
                            bundle.bundleKey,
                            bundle.planIds,
                            bundle.repo,
                            bundle.runId,
                            false,
                          )}
                          className="dashboard-button text-rose-800"
                        >
                          Reject bundle
                        </button>
                        <button
                          type="button"
                          disabled={isBundleSubmitting}
                          onClick={() => void handleBatchDecision(
                            bundle.bundleKey,
                            bundle.planIds,
                            bundle.repo,
                            bundle.runId,
                            true,
                          )}
                          className="dashboard-button dashboard-button-primary"
                        >
                          <IconCheck className="size-4" />{' '}
                          {isBundleSubmitting
                            ? 'Submitting bundle…'
                            : `Authorize bundle (${bundle.plans.length}) & resume`}
                        </button>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}

          {filteredPlans.length === 0 && (
            <div className="dashboard-panel empty-state">
              <h3 className="panel-title">No matching approvals</h3>
              <p className="panel-caption">
                No pending proposals matched {normalizedSearch ? `"${packageSearch.trim()}"` : 'the selected filter'}.
              </p>
              <button
                type="button"
                onClick={() => {
                  setPackageSearch('');
                  setEcosystemFilter('all');
                  setApprovalPage(1);
                }}
                className="dashboard-button mt-3"
              >
                Clear filters
              </button>
            </div>
          )}

          {pagedPlans.map((p, index) => {
            const eco = resolveEcosystem(p);
            const isExpanded = Boolean(expandedIds[p.id]);
            const detailsId = `approval-details-${p.id}`;
            const messageId = `approval-message-${p.id}`;
            const currentMessage = decisionMessages[p.id] || '';
            const messageError = messageErrors[p.id];
            const formattedDate = formatApprovalDate(p.createdAt);
            const detailQuery = detailQueries[index];
            const detail = detailQuery?.data;
            const detailLoading = Boolean(detailQuery?.isPending);
            const detailError = Boolean(detailQuery?.isError);
            const effectiveReason = detail?.reason ?? p.reason;
            const effectiveRationale = detail?.rationale ?? p.rationale;
            const effectiveDiff = detail?.diff ?? p.diff;
            const coupledPlanIds = detail?.coupledPlanIds ?? p.coupledPlanIds ?? [];
            const coupledPackages = detail?.coupledPackages ?? p.coupledPackages ?? [];
            const sharedDependencies = detail?.sharedDependencies ?? p.sharedDependencies ?? [];
            const coupledReason = detail?.coupledReason ?? p.coupledReason;

            const effectiveDisplayTitle = detail?.displayTitle ?? p.displayTitle;
            const effectiveFilePath = detail?.filePath ?? p.filePath;
            const isCodeFix = p.action === 'CODE_FIX' || p.targetPackage.toLowerCase().startsWith('sast:');
            const approverGroups = p.requiredGroups && p.requiredGroups.length > 0
              ? p.requiredGroups
              : ['security', 'developer'];

            return (
              <article
                key={p.approvalRequestId ?? `${p.repo}:${p.id}`}
                className="dashboard-panel panel-body space-y-4"
              >
                <button
                  type="button"
                  className="approval-toggle"
                  aria-expanded={isExpanded}
                  aria-controls={detailsId}
                  onClick={() => toggleExpand(p)}
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="status-pill">
                        {p.action}
                      </span>
                      <span className="status-pill" data-tone="blue">
                        {ecosystemLabel(eco)}
                      </span>
                      {coupledPlanIds.length > 0 && (
                        <span className="status-pill" data-tone="amber">
                          Coupled (+{coupledPlanIds.length})
                        </span>
                      )}
                      <h3 className={`panel-title wrap-anywhere ${effectiveDisplayTitle ? 'font-sans' : 'font-mono'}`}>
                        {effectiveDisplayTitle || p.targetPackage}
                      </h3>
                      {effectiveDisplayTitle && (
                        <span className="status-pill font-mono text-[11px]">
                          {p.targetPackage}
                        </span>
                      )}
                      <span className="panel-caption font-mono">
                        {isCodeFix
                          ? (effectiveFilePath || (p.currentVersion !== 'unknown' ? p.currentVersion : 'source code'))
                          : `${p.currentVersion} \u2192 ${p.proposedVersion}`}
                      </span>
                    </div>
                    <p className="panel-caption font-mono mt-1 wrap-anywhere">
                      {p.repo} <span aria-hidden="true">·</span> {p.id}{' '}
                      <span aria-hidden="true">·</span>{' '}
                      <time dateTime={p.createdAt || undefined} title={p.createdAt || undefined}>
                        {formattedDate}
                      </time>
                    </p>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <span className="status-pill" data-tone="amber">
                      <span className="status-dot" /> {p.riskTier} tier
                    </span>
                    <IconChevronDown
                      className="size-4 approval-chevron"
                      data-expanded={isExpanded}
                      aria-hidden="true"
                    />
                  </div>
                </button>

                {isExpanded && (
                  <div id={detailsId} className="space-y-4 pt-1">
                    {detailLoading && !detail ? (
                      <p className="panel-caption" role="status">Loading approval details and proposed diff…</p>
                    ) : detailError && !detail ? (
                      <div className="dashboard-notice flex items-center justify-between gap-2" data-tone="red">
                        <span>Could not load approval details for {p.id}.</span>
                        <button
                          type="button"
                          className="dashboard-button text-xs min-h-[30px] py-1 px-2.5"
                          onClick={() => void detailQuery?.refetch()}
                        >
                          Retry
                        </button>
                      </div>
                    ) : (
                      <>
                        {coupledPlanIds.length > 0 && (
                          <div className="dashboard-notice space-y-1.5" data-tone="amber">
                            <p className="text-sm font-semibold">
                              Coupled dependencies &mdash; approve together
                            </p>
                            <p className="panel-caption">
                              {coupledReason ||
                                `Shares transitive or lockfile edges with ${coupledPackages.join(', ')}. Approve together so shared pins resolve atomically.`}
                            </p>
                            <p className="panel-caption font-mono text-[11px] wrap-anywhere">
                              Peer plan(s): {coupledPlanIds.join(', ')}
                              {sharedDependencies.length > 0
                                ? ` · Shared deps: ${sharedDependencies.join(', ')}`
                                : ''}
                            </p>
                          </div>
                        )}

                        <div className="grid gap-3 md:grid-cols-2">
                          <div className="evidence-block">
                            <h4 className="text-sm font-semibold mb-1">Why this needs review</h4>
                            <p className="panel-caption">{effectiveReason || 'Requires human security review.'}</p>
                          </div>
                          <div className="evidence-block">
                            <h4 className="text-sm font-semibold mb-1">Remediation rationale</h4>
                            <p className="panel-caption">{effectiveRationale || 'No rationale recorded.'}</p>
                          </div>
                        </div>

                        <div>
                          <h4 className="text-sm font-semibold mb-2">Proposed diff</h4>
                          {effectiveDiff ? (
                            <pre className="bg-slate-950 text-emerald-400 font-mono text-[11px] p-3.5 rounded-lg overflow-x-auto shadow-inner leading-relaxed">
                              {effectiveDiff}
                            </pre>
                          ) : (
                            <p className="panel-caption evidence-block">
                              {p.action === 'EXCEPTION'
                                ? 'No automated code patch applies to an exception plan; approving records an exception instead of opening a PR.'
                                : 'No diff has been generated yet.'}
                            </p>
                          )}
                        </div>
                      </>
                    )}

                    <div className="space-y-1.5">
                      <label htmlFor={messageId} className="block text-sm font-semibold">
                        Approval or rejection message <span className="text-rose-700" aria-hidden="true">*</span>
                      </label>
                      <textarea
                        id={messageId}
                        rows={2}
                        required
                        aria-required="true"
                        aria-invalid={Boolean(messageError)}
                        placeholder="Enter rationale for approving or rejecting this remediation plan (required)..."
                        value={currentMessage}
                        onChange={(event) => {
                          const nextVal = event.target.value;
                          setDecisionMessages((prev) => ({ ...prev, [p.id]: nextVal }));
                          if (nextVal.trim() && messageErrors[p.id]) {
                            setMessageErrors((prev) => {
                              const next = { ...prev };
                              delete next[p.id];
                              return next;
                            });
                          }
                        }}
                        className={`field-control resize-y ${messageError ? 'border-rose-500' : ''}`}
                      />
                      {messageError && (
                        <p role="alert" className="text-xs font-medium text-rose-700">
                          {messageError}
                        </p>
                      )}
                    </div>

                    <div className="review-footer">
                      <select
                        aria-label={`Approver group for ${p.id}`}
                        value={selectedGroups[p.id] || approverGroups.find((group) => !(p.satisfiedGroups || []).includes(group)) || approverGroups[0]}
                        onChange={(event) => setSelectedGroups({ ...selectedGroups, [p.id]: event.target.value })}
                        className="field-control w-auto max-w-full"
                      >
                        {approverGroups.map((group) => (
                          <option key={group} value={group} disabled={(p.satisfiedGroups || []).includes(group)}>
                            {group}{(p.satisfiedGroups || []).includes(group) ? ' (approved)' : ''}
                          </option>
                        ))}
                      </select>
                      <div className="ml-auto flex flex-wrap gap-2">
                        <button
                          type="button"
                          disabled={submittingId === p.id}
                          onClick={() => void handleDecision(p, false)}
                          className="dashboard-button text-rose-800"
                        >
                          Reject proposal
                        </button>
                        {coupledPlanIds.length > 0 && (
                          <button
                            type="button"
                            disabled={submittingId === `${p.repo}::bundle-${p.id}`}
                            onClick={() => {
                              const bundleIds = Array.from(new Set([p.id, ...coupledPlanIds])).sort();
                              void handleBatchDecision(
                                `${p.repo}::bundle-${p.id}`,
                                bundleIds,
                                p.repo,
                                p.runId ?? null,
                                true,
                                p,
                              );
                            }}
                            className="dashboard-button dashboard-button-primary"
                          >
                            <IconCheck className="size-4" />{' '}
                            {submittingId === `${p.repo}::bundle-${p.id}`
                              ? 'Submitting bundle…'
                              : `Authorize coupled bundle (${coupledPlanIds.length + 1}) & resume`}
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={submittingId === p.id}
                          onClick={() => void handleDecision(p, true)}
                          className={coupledPlanIds.length > 0 ? 'dashboard-button' : 'dashboard-button dashboard-button-primary'}
                        >
                          <IconCheck className="size-4" />{' '}
                          {submittingId === p.id
                            ? 'Submitting…'
                            : p.action === 'EXCEPTION'
                              ? 'Acknowledge exception'
                              : coupledPlanIds.length > 0
                                ? 'Authorize single & resume'
                                : 'Authorize & resume'}
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </article>
            );
          })}
          {filteredPlans.length > 0 && (
            <div className="dashboard-panel overflow-hidden">
              <PaginationBar
                page={safeApprovalPage}
                totalItems={filteredPlans.length}
                pageSize={APPROVAL_PAGE_SIZE}
                loading={refreshing}
                itemLabel="approvals"
                onPageChange={(nextPage) => {
                  setApprovalPage(nextPage);
                  window.scrollTo({ top: 0, behavior: 'smooth' });
                }}
              />
            </div>
          )}
        </section>
      )}

      {showGoToTop && (
        <button
          type="button"
          onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
          aria-label="Go to top"
          data-toast-open={Boolean(message)}
          className="dashboard-button go-to-top-button"
        >
          <IconArrowUp className="size-4" />
          Top
        </button>
      )}
    </div>
  );
};

export default PlanApproval;
