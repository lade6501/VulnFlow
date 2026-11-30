/*
ui/src/pages/PlanApproval.tsx
Page presenting proposed remediation plans for human review, verification diffs, and sign-off.
*/

import { useState } from 'react';
import { submitPlanApproval, type ApprovalQueue, type PendingApprovalItem } from '../api/client';
import {
  IconScale,
  IconCheck,
  IconAlertTriangle,
  IconShieldCheck,
  IconCheckCircle,
  IconRefresh,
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
    <div className="space-y-6 max-w-6xl mx-auto">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-slate-900 flex items-center gap-2">
            <IconScale className="w-5 h-5 text-slate-700" />
            <span>Human Security Approval Queue</span>
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Review persisted remediation proposals classified under the <strong className="text-slate-800">REVIEW</strong> tier before changes are committed or pull requests opened.
          </p>
        </div>
        <button onClick={() => void onRefresh()} disabled={refreshing} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white text-slate-700 border border-slate-200 shadow-2xs hover:bg-slate-50 disabled:opacity-60 cursor-pointer">
          <IconRefresh className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-sky-600' : 'text-slate-400'}`} />
          Refresh
        </button>
      </div>

      {failed && (
        <div role="alert" className="p-3.5 rounded-lg border bg-rose-50 border-rose-200 text-xs font-medium text-rose-900 flex items-center gap-2">
          <IconAlertTriangle className="w-4 h-4 text-rose-600 shrink-0" />
          <span>{queue ? 'Could not refresh approvals. The last loaded queue may be stale.' : 'Could not load approvals. Try refreshing the queue.'}</span>
        </div>
      )}

      {!failed && supabase_status === 'unavailable' && (
        <div role="alert" className="p-3.5 rounded-lg border bg-amber-50 border-amber-200 text-xs text-amber-900">
          Supabase approvals could not be checked. Check Supabase credentials and network connectivity.
        </div>
      )}

      {plans.length > 0 && (
        <div className="flex flex-wrap gap-3">
          <label className="grid gap-1 text-xs text-slate-700">
            Control-plane API token
            <input type="password" autoComplete="off" value={apiToken} onChange={(event) => setApiToken(event.target.value)} className="rounded border px-2 py-1" />
          </label>
          <label className="grid gap-1 text-xs text-slate-700">
            Server repository path (optional)
            <input value={repoOverride} onChange={(event) => setRepoOverride(event.target.value)} className="rounded border px-2 py-1" />
          </label>
        </div>
      )}

      {message && (
        <div
          className={`p-3.5 rounded-lg border text-xs font-medium shadow-2xs flex items-center gap-2 ${
            message.type === 'success'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-rose-50 border-rose-200 text-rose-900'
          }`}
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
        <div className="bg-white rounded-xl border border-slate-200 p-12 text-center text-slate-500 shadow-2xs">
          <div className="inline-block animate-spin rounded-full h-7 w-7 border-2 border-slate-300 border-t-sky-600 mb-3" />
          <p className="text-xs font-medium text-slate-600">Checking pending authorization ledger...</p>
        </div>
      ) : plans.length === 0 && unavailable ? null : plans.length === 0 ? (
        <div className="bg-white rounded-xl border border-slate-200 p-14 text-center shadow-2xs">
          <div className="w-12 h-12 rounded-full bg-emerald-50 border border-emerald-200/80 flex items-center justify-center text-emerald-600 mx-auto mb-3">
            <IconShieldCheck className="w-6 h-6" />
          </div>
          <h3 className="text-sm font-bold text-slate-900">No Pending Approvals Found</h3>
          <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto">
            {supabase_status === 'checked' && organization_slug
              ? <>Supabase organization <strong>{organization_slug}</strong> returned no pending approvals.</>
              : supabase_status === 'not_configured'
                ? 'The offline approval queue is empty. Supabase is not configured on this server.'
                : 'The server returned an empty approval queue.'}
          </p>
          {recorded_pending_runs > 0 && (
            <p className="text-xs text-slate-500 mt-2 max-w-md mx-auto">
              Run history still contains {recorded_pending_runs} {recorded_pending_runs === 1 ? 'run marked' : 'runs marked'}
              {' '}as awaiting review. Those runs have no actionable entry in this queue.
            </p>
          )}
        </div>
      ) : (
        <div className="space-y-5">
          {plans.map((p) => (
            <div
              key={p.approvalRequestId ?? `${p.repo}:${p.id}`}
              className="bg-white rounded-xl border border-slate-200 p-5 shadow-2xs space-y-4"
            >
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-slate-100 pb-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="px-2 py-0.5 rounded text-[11px] font-bold uppercase bg-slate-100 text-slate-800 border border-slate-200">
                      {p.action}
                    </span>
                    <h3 className="text-base font-bold text-slate-900 font-mono">
                      {p.targetPackage}
                    </h3>
                    <span className="text-xs font-semibold text-slate-500">
                      ({p.currentVersion} &rarr; {p.proposedVersion})
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 font-mono mt-1">
                    Plan ID: <span className="text-slate-700 font-semibold">{p.id}</span> | Repository: <span className="text-slate-700">{p.repo}</span>
                  </p>
                </div>

                <span className="self-start sm:self-auto px-2.5 py-0.5 rounded-full text-xs font-bold bg-amber-50 text-amber-800 border border-amber-200 tracking-wider">
                  TIER: {p.riskTier}
                </span>
              </div>

              <div className="bg-amber-50/70 border border-amber-200/80 rounded-lg p-3.5 text-xs text-amber-900">
                <div className="font-semibold flex items-center gap-1.5 mb-1 text-amber-950">
                  <IconAlertTriangle className="w-3.5 h-3.5 text-amber-600" />
                  <span>Policy Gate Trigger</span>
                </div>
                <p className="leading-relaxed text-[11px]">{p.reason}</p>
              </div>

              <div>
                <h4 className="text-[11px] uppercase font-semibold text-slate-500 tracking-wider mb-1">
                  AI Remediation Rationale
                </h4>
                <p className="text-xs text-slate-700 bg-slate-50/80 p-3 rounded-lg border border-slate-200/60 leading-relaxed font-sans">
                  {p.rationale}
                </p>
              </div>

              <div>
                <h4 className="text-[11px] uppercase font-semibold text-slate-500 tracking-wider mb-1">
                  Proposed Diff Preview
                </h4>
                {p.diff ? (
                  <pre className="bg-slate-950 text-emerald-400 font-mono text-[11px] p-3.5 rounded-lg overflow-x-auto shadow-inner leading-relaxed">
                    {p.diff}
                  </pre>
                ) : (
                  <p className="text-xs text-slate-500 bg-slate-50 p-3 rounded-lg border border-slate-200">
                    No patch exists yet. VulnFlow generates the diff only after this approval gate is satisfied.
                  </p>
                )}
              </div>

              <div className="flex items-center gap-2.5 pt-1">
                {p.requiredGroups && p.requiredGroups.length > 0 && (
                  <select
                    aria-label={`Approver group for ${p.id}`}
                    value={selectedGroups[p.id] || p.requiredGroups.find((group) => !(p.satisfiedGroups || []).includes(group)) || p.requiredGroups[0]}
                    onChange={(event) => setSelectedGroups({ ...selectedGroups, [p.id]: event.target.value })}
                    className="px-3 py-2 rounded-lg text-xs font-semibold bg-white text-slate-700 border border-slate-200"
                  >
                    {p.requiredGroups.map((group) => (
                      <option key={group} value={group} disabled={(p.satisfiedGroups || []).includes(group)}>
                        {group}{(p.satisfiedGroups || []).includes(group) ? ' (approved)' : ''}
                      </option>
                    ))}
                  </select>
                )}
                <button
                  onClick={() => handleDecision(p, true)}
                  className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white shadow-2xs transition-colors cursor-pointer flex items-center gap-1.5"
                >
                  <IconCheck className="w-3.5 h-3.5" />
                  <span>Authorize &amp; Resume PR</span>
                </button>
                <button
                  onClick={() => handleDecision(p, false)}
                  className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-white hover:bg-rose-50 text-rose-700 border border-rose-200 hover:border-rose-300 shadow-2xs transition-colors cursor-pointer flex items-center gap-1.5"
                >
                  <span>Reject Proposal</span>
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default PlanApproval;
