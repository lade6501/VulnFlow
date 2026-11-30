/*
ui/src/pages/GraphExplorer.tsx
Explore the dependency paths and blast radius recorded in a remediation run.
*/

import { useEffect, useState } from 'react';
import { fetchRunDependencyEvidence, type DependencyFinding, type RunDependencyEvidence, type RunSummary } from '../api/client';
import { PageHeader, RefreshButton } from '../components/Dashboard';

interface DependencyPath {
  rootPackage?: string;
  rootId?: string;
  chain: string[];
}

function packagePaths(evidence: RunDependencyEvidence) {
  const packages = new Map<string, Map<string, DependencyPath>>();
  const groupedFindings = new Set<string>();

  function addFinding(finding: DependencyFinding, root?: Omit<DependencyPath, 'chain'>, groupChain: string[] = []) {
    const packageName = finding.package?.trim();
    if (!packageName || packageName.startsWith('secret:') || (finding.type && finding.type !== 'vuln')) return;

    const scannerChain = finding.location?.dependency_path ?? [];
    const chain = scannerChain.length > 1 || !groupChain.length ? scannerChain : groupChain;
    const path = {
      ...root,
      rootPackage: root?.rootPackage || (chain.length > 1 ? chain[0] : undefined),
      chain,
    };
    const paths = packages.get(packageName) ?? new Map<string, DependencyPath>();
    paths.set(JSON.stringify(path), path);
    packages.set(packageName, paths);
  }

  for (const group of evidence.root_cause_groups ?? []) {
    if (group.root_cause_id?.startsWith('SECRET-')) continue;
    const root = { rootPackage: group.root_cause_package, rootId: group.root_cause_id };
    for (const [index, finding] of (group.findings ?? []).entries()) {
      // The group stores the first finding's chain. Other members may have different paths.
      addFinding(finding, root, index === 0 ? group.dependency_chain : undefined);
      if (finding.id) groupedFindings.add(JSON.stringify([finding.id, finding.location?.dependency_path ?? []]));
    }
  }

  for (const finding of evidence.findings?.length ? evidence.findings : evidence.deduped_findings ?? []) {
    const findingKey = JSON.stringify([finding.id, finding.location?.dependency_path ?? []]);
    if (!groupedFindings.has(findingKey)) addFinding(finding);
  }

  return packages;
}

function recordedImpact(evidence: RunDependencyEvidence, rootIds: Set<string>) {
  const plans = new Map((evidence.plans ?? [])
    .filter((plan) => rootIds.has(plan.root_cause_id))
    .map((plan) => [plan.id, plan.root_cause_id]));
  const impact = new Map<string, { services: number; repositories: number }>();
  for (const event of evidence.audit_events ?? []) {
    if (event.event_type !== 'GRAPH_RAG_CONTEXT_BUILT') continue;
    const { plan_id, affected_services, affected_repositories } = event.payload ?? {};
    const rootId = plan_id && plans.get(plan_id);
    if (rootId && typeof affected_services === 'number' && typeof affected_repositories === 'number') {
      impact.set(rootId, { services: affected_services, repositories: affected_repositories });
    }
  }
  return impact;
}

function RunDependencies({ runId }: { runId: string }) {
  const [evidence, setEvidence] = useState<RunDependencyEvidence | null>();
  const [selectedPackage, setSelectedPackage] = useState('');
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    fetchRunDependencyEvidence(runId, controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) setEvidence(data);
      },
      () => {
        if (!controller.signal.aborted) setEvidence(null);
      },
    );
    return () => controller.abort();
  }, [runId, attempt]);

  if (evidence === undefined) return <p role="status" className="dashboard-panel empty-state panel-caption">Loading dependency evidence…</p>;
  if (evidence === null) {
    return (
      <div className="dashboard-notice flex flex-wrap items-center justify-between gap-3" data-tone="red">
        <p role="alert">Could not load dependency evidence for this run.</p>
        <button type="button" className="dashboard-button" onClick={() => {
          setEvidence(undefined);
          setAttempt((current) => current + 1);
        }}>Try again</button>
      </div>
    );
  }

  const packages = packagePaths(evidence);
  const packageNames = [...packages.keys()].sort();
  const packageName = selectedPackage || packageNames[0];
  const paths = packages.get(packageName);
  if (!paths) return <p className="dashboard-panel empty-state panel-caption">This run has no recorded vulnerable package evidence.</p>;

  const roots = new Map<string, string>();
  for (const { rootId, rootPackage } of paths.values()) {
    if (rootId && rootPackage) roots.set(rootId, rootPackage);
  }
  const impact = recordedImpact(evidence, new Set(roots.keys()));

  return (
    <>
      <div className="dashboard-panel panel-body">
        <label className="grid max-w-md gap-2 text-sm font-semibold">
          Affected package
          <select className="field-control font-mono" value={packageName} onChange={(event) => setSelectedPackage(event.target.value)}>
            {packageNames.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
        </label>
      </div>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Root cause and dependency paths</h2>
          {[...paths].map(([key, { rootPackage, chain }]) => (
            <div className="evidence-block space-y-2" key={key}>
              {rootPackage && (
                <>
                  <p className="panel-caption">Recorded root package</p>
                  <p className="font-mono text-sm">{rootPackage}</p>
                </>
              )}
              {chain.length ? (
                <ol aria-label="Dependency path" className="dependency-chain">
                  {chain.map((pkg, index) => <li key={index}>{pkg}</li>)}
                </ol>
              ) : <p className="panel-caption">No dependency path was recorded for this finding.</p>}
            </div>
          ))}
        </section>
        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Blast radius</h2>
          {impact.size ? [...impact].map(([rootId, { services, repositories }]) => (
            <div className="evidence-block space-y-2" key={rootId}>
              <p className="font-mono text-sm">{roots.get(rootId)}</p>
              <p className="panel-caption">Recorded impact: {services} affected {services === 1 ? 'service' : 'services'}, {repositories} affected {repositories === 1 ? 'repository' : 'repositories'}.</p>
            </div>
          )) : <p className="panel-caption">No blast-radius data was recorded for this package.</p>}
        </section>
      </div>
    </>
  );
}

interface GraphExplorerProps {
  runs: RunSummary[] | null;
  failed: boolean;
  refreshing: boolean;
  onRefresh: () => Promise<void>;
}

export default function GraphExplorer({ runs, failed, refreshing, onRefresh }: GraphExplorerProps) {
  const [selectedRun, setSelectedRun] = useState('');
  const savedRuns = runs?.filter((run) => run.terminal_status !== 'running' && run.terminal_status !== 'queued') ?? [];
  const runId = savedRuns.find((run) => run.run_id === selectedRun)?.run_id
    ?? savedRuns.find((run) => run.findings_count > 0)?.run_id
    ?? savedRuns[0]?.run_id;

  return (
    <div className="dashboard-page">
      <PageHeader
        title="Dependency graph"
        description="Explore vulnerable packages and dependency paths recorded in saved runs."
        action={<RefreshButton refreshing={refreshing} onRefresh={() => void onRefresh()} label="Sync runs" />}
      />
      {failed && <p role="alert" className="dashboard-notice" data-tone="red">Could not load the latest runs.</p>}
      {runId ? (
        <>
          <div className="dashboard-panel panel-body">
            <label className="grid max-w-xl gap-2 text-sm font-semibold">
              Remediation run
              <select className="field-control" value={runId} onChange={(event) => setSelectedRun(event.target.value)}>
                {savedRuns.map((run) => (
                  <option key={run.run_id} value={run.run_id}>{run.repo_path || 'Workspace'} · {run.run_id}</option>
                ))}
              </select>
            </label>
          </div>
          <RunDependencies key={runId} runId={runId} />
        </>
      ) : runs ? (
        <p className="dashboard-panel empty-state panel-caption">No completed runs are available to explore.</p>
      ) : !failed && (
        <p role="status" className="dashboard-panel empty-state panel-caption">Loading runs…</p>
      )}
    </div>
  );
}
