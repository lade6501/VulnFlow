/*
ui/src/api/client.ts
Frontend HTTP client for communicating with VulnFlow FastAPI endpoints.
*/

export interface RunSummary {
  run_id: string;
  terminal_status: string;
  exit_code: number | null;
  repo_path?: string;
  mode?: string;
  findings_count: number;
  plans_count: number;
  approved_count?: number;
  pending_count?: number;
  prs_count: number;
  prs?: Array<{ title?: string; branch?: string; pr_url?: string; status?: string }>;
  blocking_reason?: string | null;
  created_at?: number;
}

export interface PlanItem {
  id: string;
  root_cause_id: string;
  target_package?: string;
  target_version?: string;
  action: string;
  risk_tier: string;
  requires_approval: boolean;
  policy_status?: string;
  rationale?: string;
  findings_count?: number;
}

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? (import.meta.env.DEV ? 'http://localhost:8000' : '');

export async function fetchRuns(limit: number = 50): Promise<RunSummary[]> {
  const res = await fetch(`${API_BASE}/api/runs?limit=${limit}`);
  if (!res.ok) throw new Error(`Runs request failed (${res.status})`);
  const data = await res.json();
  if (!Array.isArray(data.runs)) throw new Error('Invalid run list');
  return data.runs;
}

export async function fetchRunReport(runId: string): Promise<string> {
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/report`);
  if (!res.ok) throw new Error(`Report request failed (${res.status})`);
  const data = await res.json();
  return typeof data.report === 'string' ? data.report : '';
}

export interface PendingApprovalItem {
  id: string;
  approvalRequestId?: string;
  repo: string;
  targetPackage: string;
  currentVersion: string;
  proposedVersion: string;
  action: string;
  riskTier: string;
  reason: string;
  rationale: string;
  diff: string;
  requiredGroups?: string[];
  satisfiedGroups?: string[];
  createdAt?: string;
}

export interface ApprovalQueue {
  plans: PendingApprovalItem[];
  supabase_status?: 'checked' | 'unavailable' | 'not_configured';
  organization_slug?: string | null;
  recorded_pending_runs?: number;
}

export async function fetchPendingApprovals(repo?: string): Promise<ApprovalQueue> {
  const url = repo ? `${API_BASE}/api/approvals?repo=${encodeURIComponent(repo)}` : `${API_BASE}/api/approvals`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Approvals request failed (${res.status})`);
  const data = await res.json();
  if (!Array.isArray(data.plans)) throw new Error('Invalid approval list');
  return data;
}

export interface AuthSessionUser {
  user_id: string;
  email: string;
  email_verified: boolean;
  provider: string;
  name?: string | null;
  groups?: string[];
}

export interface AuthSessionState {
  authenticated: boolean;
  required: boolean;
  mode: string;
  backend: string;
  login_method: string;
  user: AuthSessionUser | null;
}

export async function fetchAuthSession(): Promise<AuthSessionState> {
  const res = await fetch(`${API_BASE}/api/auth/session`, { credentials: 'include' });
  if (!res.ok) throw new Error(`Auth session request failed (${res.status})`);
  return res.json() as Promise<AuthSessionState>;
}

export function getSsoLoginUrl(nextPath: string = '/#/approval', provider?: string): string {
  const params = new URLSearchParams({ next: nextPath });
  if (provider) params.set('provider', provider);
  return `${API_BASE}/api/auth/login?${params.toString()}`;
}

export async function sendEmailOtp(email: string): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch(`${API_BASE}/api/auth/otp/send`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ email }),
  });
  const data = await res.json().catch(() => ({}));
  return res.ok ? { ok: true } : { ok: false, error: typeof data.error === 'string' ? data.error : 'Failed to send code' };
}

export async function verifyEmailOtp(email: string, code: string): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch(`${API_BASE}/api/auth/otp/verify`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ email, code }),
  });
  const data = await res.json().catch(() => ({}));
  return res.ok ? { ok: true } : { ok: false, error: typeof data.error === 'string' ? data.error : 'Verification failed' };
}

export async function logoutSsoSession(): Promise<void> {
  await fetch(`${API_BASE}/api/auth/logout`, {
    method: 'POST',
    credentials: 'include',
  });
}

export async function submitPlanApproval(
  planId: string,
  approved: boolean,
  reviewer: string = 'security-lead',
  reason: string = 'Authorized by security committee',
  reviewerGroup: string = 'security',
  repoPath?: string,
  apiToken?: string
): Promise<{ ok: boolean; status: string; terminalStatus?: string; error?: string }> {
  try {
    const res = await fetch(`${API_BASE}/api/approvals/${planId}`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...(apiToken ? { Authorization: `Bearer ${apiToken}` } : {}),
      },
      body: JSON.stringify({
        approved,
        reviewer,
        reviewer_group: reviewerGroup,
        reason,
        repo_path: repoPath,
        resume: true,
      }),
    });
    const data = await res.json().catch(() => ({}));
    return {
      ok: res.ok,
      status: data.status || (res.status === 401 ? 'unauthorized' : res.status === 403 ? 'forbidden' : 'error'),
      terminalStatus: data.terminal_status,
      error: typeof data.detail === 'string' ? data.detail : typeof data.error === 'string' ? data.error : undefined,
    };
  } catch (err) {
    console.warn('Approval decision request failed', err);
    return { ok: false, status: 'error' };
  }
}

export interface EvalArtifact {
  artifact: string;
  generated_at?: string;
  total_scenarios?: number;
  passed_scenarios?: number;
  failed_scenarios?: number;
  pass_rate?: number;
  metrics?: {
    auto_fix_rate: number | null;
    dedupe_ratio: number | null;
    avg_time_to_verified_seconds: number | null;
    policy_violations: number;
    bad_fix_rate: number | null;
    cost_per_finding_usd: number | null;
  };
  scenarios?: Array<{
    id: string;
    name: string;
    ecosystem: string;
    mode: string;
    passed: boolean;
    duration_seconds: number;
    terminal_status: string;
    exit_code: number;
    details: string;
  }>;
}

export interface MetricsData {
  generated_at: string;
  source: string;
  window: { run_count: number; oldest_created_at: number | null; newest_created_at: number | null };
  kpis: {
    autonomous_fix_rate: number | null;
    deduplication_ratio: number | null;
    avg_time_to_verified_seconds: number | null;
    verification_pass_rate: number | null;
    bad_fix_rate: number | null;
    policy_violations: number;
    cost_per_finding_usd: number | null;
  };
  totals: {
    findings: number;
    deduped_findings: number;
    plans: number;
    attempted_fixes: number;
    verified_fixes: number;
    attempted_auto_fixes: number;
    verified_auto_fixes: number;
  };
  resolution_distribution: { auto: number; review: number; blocked: number; self_corrected: number };
  ecosystems: Array<{ name: string; runs: number; plans: number; percentage: number }>;
  recent_runs: Array<{
    run_id: string;
    terminal_status: string;
    created_at: number | string | null;
    trace_url: string | null;
  }>;
  evaluation: EvalArtifact | null;
}

export async function fetchMetrics(limit: number = 500): Promise<MetricsData> {
  const res = await fetch(`${API_BASE}/api/metrics?limit=${limit}`);
  if (!res.ok) throw new Error(`Metrics request failed (${res.status})`);
  return res.json();
}

export interface DependencyFinding {
  id?: string;
  type?: string;
  package?: string;
  location?: { dependency_path?: string[] };
}

export interface RunDependencyEvidence {
  findings?: DependencyFinding[];
  deduped_findings?: DependencyFinding[];
  root_cause_groups?: Array<{
    root_cause_id: string;
    root_cause_package: string;
    dependency_chain?: string[];
    findings?: DependencyFinding[];
  }>;
  plans?: Array<{ id: string; root_cause_id: string }>;
  audit_events?: Array<{
    event_type: string;
    payload?: { plan_id?: string; affected_services?: number; affected_repositories?: number };
  }>;
}

export async function fetchRunDependencyEvidence(runId: string, signal: AbortSignal): Promise<RunDependencyEvidence> {
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}`, { signal });
  if (!res.ok) throw new Error(`Run details request failed (${res.status})`);
  const run = await res.json();
  return run.evidence_snapshot ?? {};
}
