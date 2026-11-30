/*
ui/src/pages/PlanApproval.tsx
Page presenting proposed remediation plans for human review, verification diffs, and sign-off.
*/

import { useState } from 'react';
import { submitPlanApproval, type ApprovalQueue, type PendingApprovalItem } from '../api/client';
import { PageHeader, RefreshButton } from '../components/Dashboard';
import {
  IconCheck,
  IconAlertTriangle,
  IconShieldCheck,
  IconCheckCircle,
} from '../components/Icons';

interface PlanApprovalProps {
  queue: ApprovalQueue | null;
  refreshing: boolean;
  failed: boolean;
  onRefresh: () => Promise<void>;
  onDecisionRecorded: () => Promise<void>;
}

export const PlanApproval: React.FC<PlanApprovalProps> = ({ queue, refreshing, failed, onRefresh, onDecisionRecorded }) => {
  const { plans, supabase_status, organization_slug, recorded_pending_runs = 0 } = queue ?? { plans: [] };
  const loading = !queue && !failed;
  const unavailable = failed || supabase_status === 'unavailable';
  const [message, setMessage] = useState<{ text: string; type: 'success' | 'danger' } | null>(null);
  const [selectedGroups, setSelectedGroups] = useState<Record<string, string>>({});
  const [apiToken, setApiToken] = useState('');
  const [repoOverride, setRepoOverride] = useState('');

  const handleDecision = async (plan: PendingApprovalItem, approved: boolean) => {
    const outstandingGroups = (plan.requiredGroups || ['security']).filter(
      (group) => !(plan.satisfiedGroups || []).includes(group),
    );
    const reviewerGroup = selectedGroups[plan.id] || outstandingGroups[0] || 'security';
    const reason = approved
      ? 'Authorized via VulnFlow Control Plane'
      : 'Rejected by security reviewer';
    const result = await submitPlanApproval(
      plan.id,
      approved,
      import.meta.env?.VITE_REVIEWER_ID || 'security-lead@corp.internal',
      reason,
      reviewerGroup,
      repoOverride.trim() || (plan.repo === 'workspace' ? '.' : plan.repo),
      apiToken.trim(),
    );

    setMessage({
      text: result.status === 'unauthorized'
        ? 'A valid API token is required to record a decision.'
        : !result.ok
        ? `Decision for ${plan.id} could not be recorded.`
        : result.status === 'pending'
          ? `${reviewerGroup} approval recorded for ${plan.id}; additional groups are still pending.`
          : approved
            ? `Plan ${plan.id} approved.${result.terminalStatus ? ` Workflow status: ${result.terminalStatus}.` : ''}`
            : `Plan ${plan.id} rejected. Policy block enforced.`,
      type: result.ok ? 'success' : 'danger',
    });
    if (result.ok) await onDecisionRecorded();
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

      {plans.length > 0 && (
        <section className="dashboard-panel panel-body" aria-labelledby="reviewer-heading">
          <h2 id="reviewer-heading" className="panel-title mb-3">Reviewer settings</h2>
          <div className="review-controls">
            <label>
              Control-plane API token
              <input type="password" autoComplete="off" value={apiToken} onChange={(event) => setApiToken(event.target.value)} className="field-control" />
            </label>
            <label>
              Server repository path (optional)
              <input value={repoOverride} onChange={(event) => setRepoOverride(event.target.value)} className="field-control" />
            </label>
          </div>
        </section>
      )}

      {message && (
        <div
          role="status"
          className="dashboard-notice flex items-center gap-2"
          data-tone={message.type === 'success' ? 'green' : 'red'}
        >
          {message.type === 'success' ? (
            <IconCheckCircle className="w-4 h-4 text-emerald-600 shrink-0" />
          ) : (
            <IconAlertTriangle className="w-4 h-4 text-rose-600 shrink-0" />
          )}
          <span>{message.text}</span>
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
          <h2 className="panel-title">{plans.length} {plans.length === 1 ? 'plan' : 'plans'} awaiting review</h2>
          {plans.map((p) => (
            <article
              key={p.approvalRequestId ?? `${p.repo}:${p.id}`}
              className="dashboard-panel panel-body space-y-4"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="status-pill">
                      {p.action}
                    </span>
                    <h3 className="panel-title font-mono wrap-anywhere">
                      {p.targetPackage}
                    </h3>
                    <span className="panel-caption">
                      {p.currentVersion} &rarr; {p.proposedVersion}
                    </span>
                  </div>
                  <p className="panel-caption font-mono mt-1 wrap-anywhere">
                    {p.repo} <span aria-hidden="true">·</span> {p.id}
                  </p>
                </div>

                <span className="status-pill" data-tone="amber">
                  <span className="status-dot" /> {p.riskTier} tier
                </span>
              </div>

              <div className="grid gap-3 md:grid-cols-2">
                <div className="evidence-block">
                  <h4 className="text-sm font-semibold mb-1">Why this needs review</h4>
                  <p className="panel-caption">{p.reason}</p>
                </div>
                <div className="evidence-block">
                  <h4 className="text-sm font-semibold mb-1">Remediation rationale</h4>
                  <p className="panel-caption">{p.rationale || 'No rationale recorded.'}</p>
                </div>
              </div>

              <div>
                <h4 className="text-sm font-semibold mb-2">Proposed diff</h4>
                {p.diff ? (
                  <pre className="bg-slate-950 text-emerald-400 font-mono text-[11px] p-3.5 rounded-lg overflow-x-auto shadow-inner leading-relaxed">
                    {p.diff}
                  </pre>
                ) : (
                  <p className="panel-caption evidence-block">
                    {p.action === 'EXCEPTION'
                      ? 'No automated code patch applies to an exception plan; approving records an exception instead of opening a PR.'
                      : 'No diff has been generated yet.'}
                  </p>
                )}
              </div>

              <div className="review-footer">
                {p.requiredGroups && p.requiredGroups.length > 0 && (
                  <select
                    aria-label={`Approver group for ${p.id}`}
                    value={selectedGroups[p.id] || p.requiredGroups.find((group) => !(p.satisfiedGroups || []).includes(group)) || p.requiredGroups[0]}
                    onChange={(event) => setSelectedGroups({ ...selectedGroups, [p.id]: event.target.value })}
                    className="field-control w-auto max-w-full"
                  >
                    {p.requiredGroups.map((group) => (
                      <option key={group} value={group} disabled={(p.satisfiedGroups || []).includes(group)}>
                        {group}{(p.satisfiedGroups || []).includes(group) ? ' (approved)' : ''}
                      </option>
                    ))}
                  </select>
                )}
                <div className="ml-auto flex flex-wrap gap-2">
                  <button type="button" onClick={() => void handleDecision(p, false)} className="dashboard-button text-rose-800">
                    Reject proposal
                  </button>
                  <button type="button" onClick={() => void handleDecision(p, true)} className="dashboard-button dashboard-button-primary">
                    <IconCheck className="size-4" /> {p.action === 'EXCEPTION' ? 'Acknowledge exception' : 'Authorize & resume'}
                  </button>
                </div>
              </div>
            </article>
          ))}
        </section>
      )}
    </div>
  );
};

export default PlanApproval;
