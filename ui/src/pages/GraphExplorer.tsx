/*
ui/src/pages/GraphExplorer.tsx
Interactive page for exploring dependency graph, root cause hierarchies, and blast radius.
*/

import { useEffect, useState } from 'react';
import { fetchGraphData, type GraphData } from '../api/client';
import { PageHeader } from '../components/Dashboard';

export const GraphExplorer: React.FC = () => {
  const [selectedPackage, setSelectedPackage] = useState('npm:lodash');
  const [graph, setGraph] = useState<GraphData>();
  const [graphError, setGraphError] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const packageName = selectedPackage.trim();
    if (packageName) {
      fetchGraphData(packageName, controller.signal)
        .then((data) => {
          if (!controller.signal.aborted) {
            setGraph(data);
            setGraphError(false);
          }
        })
        .catch(() => {
          if (!controller.signal.aborted) {
            setGraph(undefined);
            setGraphError(true);
          }
        });
    }
    return () => controller.abort();
  }, [selectedPackage]);

  const blastRadius = graph?.blast_radius.affected_services ?? [];

  return (
    <div className="dashboard-page">
      <PageHeader title="Dependency graph" description="Trace a package to its root dependency and see which services are affected." />

      <div className="dashboard-panel panel-body flex flex-col sm:flex-row sm:items-center gap-3">
        <label htmlFor="target-package" className="text-sm font-semibold">
          Target package
        </label>
        <div className="relative flex-1 max-w-md">
          <input
            type="text"
            id="target-package"
            value={selectedPackage}
            onChange={(e) => {
              setGraph(undefined);
              setGraphError(false);
              setSelectedPackage(e.target.value);
            }}
            className="field-control font-mono"
            placeholder="e.g. npm:lodash, maven:org.yaml:snakeyaml"
          />
        </div>
      </div>

      {graphError && <p role="alert" className="dashboard-notice" data-tone="red">Could not load dependency evidence.</p>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Root cause</h2>
          <div className="evidence-block space-y-3">
            <p className="panel-caption">Root package</p>
            <p className="font-mono text-sm">{graph?.root_cause.root_cause_package || 'Unavailable'}</p>
            {!!graph?.root_cause.dependency_chain.length && (
              <ol aria-label="Dependency path" className="dependency-chain">
                {graph.root_cause.dependency_chain.map((pkg, index) => <li key={index}>{pkg}</li>)}
              </ol>
            )}
          </div>
        </section>

        <section className="dashboard-panel panel-body space-y-4">
          <div className="flex items-center flex-wrap justify-between gap-2">
            <h2 className="panel-title">Blast radius</h2>
            <span className="status-pill" data-tone={blastRadius.length ? 'amber' : undefined}>
              {graph ? `${blastRadius.length} affected ${blastRadius.length === 1 ? 'service' : 'services'}` : 'Unavailable'}
            </span>
          </div>

          <div className="space-y-2">
            {blastRadius.map((svc) => (
              <div
                key={svc}
                className="evidence-block flex flex-wrap items-center justify-between gap-2 text-sm"
              >
                <div className="flex items-center gap-2">
                  <span className="font-mono text-slate-800">{svc}</span>
                </div>
                <span className="status-pill" data-tone="amber">Retest required</span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
};

export default GraphExplorer;
