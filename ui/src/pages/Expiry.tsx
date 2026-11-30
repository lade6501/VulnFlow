/*
ui/src/pages/Expiry.tsx
Page monitoring expired packages, policy waivers, and scheduled reviews.
*/

import { useState } from 'react';
import { PageHeader, StatCard } from '../components/Dashboard';
import { IconClock, IconAlertTriangle, IconShieldCheck } from '../components/Icons';

interface ExpiryItem {
  name: string;
  type: string;
  daysRemaining: number;
  riskWindow: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  expiresAt: string;
}

export const Expiry: React.FC = () => {
  const [items] = useState<ExpiryItem[]>([
    {
      name: 'production-ingress-tls',
      type: 'certificate',
      daysRemaining: 3,
      riskWindow: 'CRITICAL',
      expiresAt: '2026-11-20',
    },
    {
      name: 'temporary-lodash-exception',
      type: 'policy_waiver',
      daysRemaining: 8,
      riskWindow: 'HIGH',
      expiresAt: '2026-11-25',
    },
    {
      name: 'datadog-api-key',
      type: 'api_token',
      daysRemaining: 410,
      riskWindow: 'LOW',
      expiresAt: '2027-12-31',
    },
  ]);

  return (
    <div className="dashboard-page">
      <PageHeader title="Expiry & tokens" description="Track expiry windows for credentials, certificates, and policy waivers." />
      <p role="status" className="dashboard-notice">Example records. Live expiry monitoring is unavailable in this view.</p>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <StatCard label="Within 7 days" value={items.filter((item) => item.daysRemaining <= 7).length} icon={IconAlertTriangle} tone="amber" />
        <StatCard label="8 to 30 days" value={items.filter((item) => item.daysRemaining > 7 && item.daysRemaining <= 30).length} icon={IconClock} tone="blue" />
        <StatCard label="Over 30 days" value={items.filter((item) => item.daysRemaining > 30).length} icon={IconShieldCheck} tone="green" />
      </div>

      <div className="dashboard-panel overflow-hidden">
        <div className="table-scroll" role="region" aria-label="Expiry table" tabIndex={0}>
          <table className="dashboard-table">
            <thead>
              <tr>
                <th className="px-5 py-3">Artifact Name</th>
                <th className="px-5 py-3">Type</th>
                <th className="px-5 py-3">Days Remaining</th>
                <th className="px-5 py-3">Risk Window</th>
                <th className="px-5 py-3">Expiration Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {items.map((it) => (
                <tr key={it.name} className="hover:bg-slate-50/70 transition-colors">
                  <td className="px-5 py-3.5 font-semibold text-slate-900">
                    {it.name}
                  </td>
                  <td className="px-5 py-3.5 font-mono text-[11px] text-slate-600">
                    <code>{it.type}</code>
                  </td>
                  <td className="px-5 py-3.5 text-slate-700 font-medium">
                    {it.daysRemaining} days
                  </td>
                  <td className="px-5 py-3.5">
                    <span
                      className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold ${
                        it.riskWindow === 'CRITICAL'
                          ? 'bg-rose-50 text-rose-700 border border-rose-200'
                          : it.riskWindow === 'HIGH'
                          ? 'bg-amber-50 text-amber-700 border border-amber-200'
                          : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                      }`}
                    >
                      {it.riskWindow}
                    </span>
                  </td>
                  <td className="px-5 py-3.5 font-mono text-[11px] text-slate-500">
                    {it.expiresAt}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default Expiry;
