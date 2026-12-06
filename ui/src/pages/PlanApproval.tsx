/*
ui/src/pages/PlanApproval.tsx
Page presenting proposed remediation plans for human review, verification diffs, and sign-off.
*/

import { useEffect, useState } from 'react';
import {
  fetchAuthSession,
  getSsoLoginUrl,
  logoutSsoSession,
  sendEmailOtp,
  submitPlanApproval,
  verifyEmailOtp,
  type ApprovalQueue,
  type AuthSessionState,
  type PendingApprovalItem,
} from '../api/client';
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
  const [authSession, setAuthSession] = useState<AuthSessionState | null>(null);
  const [otpEmail, setOtpEmail] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [otpSent, setOtpSent] = useState(false);
  const [submittingId, setSubmittingId] = useState<string | null>(null);

  const loadSession = async () => {
    try {
      setAuthSession(await fetchAuthSession());
    } catch {
      setAuthSession(null);
    }
  };

  useEffect(() => {
    let active = true;
    fetchAuthSession().then(
      (session) => {
        if (active) setAuthSession(session);
      },
      () => {
        if (active) setAuthSession(null);
      },
    );
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!message) return undefined;
    const timer = window.setTimeout(() => setMessage(null), 6000);
    return () => window.clearTimeout(timer);
  }, [message]);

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

  const handleDecision = async (plan: PendingApprovalItem, approved: boolean) => {
    const outstandingGroups = (plan.requiredGroups || ['security']).filter(
      (group) => !(plan.satisfiedGroups || []).includes(group),
    );
    const reviewerGroup = selectedGroups[plan.id] || outstandingGroups[0] || 'security';
    const reason = approved
      ? 'Authorized via VulnFlow Control Plane'
      : 'Rejected by security reviewer';
    setSubmittingId(plan.id);
    try {
      const result = await submitPlanApproval(
        plan.id,
        approved,
        authSession?.user?.email || import.meta.env?.VITE_REVIEWER_ID || 'security-lead@corp.internal',
        reason,
        reviewerGroup,
        repoOverride.trim() || (plan.repo === 'workspace' ? '.' : plan.repo),
        apiToken.trim(),
      );

      setMessage({
        text: result.status === 'unauthorized'
          ? (result.error || 'SSO sign-in or a valid API token is required to record a decision.')
          : result.status === 'forbidden'
            ? (result.error || 'Your authenticated account is not an authorized approver for this group.')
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
            <h2 id="reviewer-heading" className="panel-title">Reviewer identity &amp; settings</h2>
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
          <div className="review-controls">
            <label>
              Control-plane API token (optional if signed in via SSO)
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
                  <button
                    type="button"
                    disabled={submittingId === p.id}
                    onClick={() => void handleDecision(p, false)}
                    className="dashboard-button text-rose-800"
                  >
                    Reject proposal
                  </button>
                  <button
                    type="button"
                    disabled={submittingId === p.id}
                    onClick={() => void handleDecision(p, true)}
                    className="dashboard-button dashboard-button-primary"
                  >
                    <IconCheck className="size-4" />{' '}
                    {submittingId === p.id
                      ? 'Submitting…'
                      : p.action === 'EXCEPTION'
                        ? 'Acknowledge exception'
                        : 'Authorize & resume'}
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
