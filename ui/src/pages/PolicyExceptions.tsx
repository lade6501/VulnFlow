/*
ui/src/pages/PolicyExceptions.tsx
Page managing temporary policy exceptions and expiration timelines.
*/

import { useState } from 'react';
import { PageHeader } from '../components/Dashboard';

interface PolicyException {
  ticketId: string;
  package: string;
  cve: string;
  reason: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  expiresAt: string;
}

export const PolicyExceptions: React.FC = () => {
  const [exceptions] = useState<PolicyException[]>([
    {
      ticketId: 'SEC-8921',
      package: 'npm:left-pad',
      cve: 'CVE-2020-28469',
      reason: 'Package is banned by organizational security policy',
      status: 'APPROVED',
      expiresAt: '2026-12-01',
    },
    {
      ticketId: 'SEC-9104',
      package: 'npm:unknown-crypto',
      cve: 'CVE-2024-5512',
      reason: 'Target library not on approved enterprise whitelist',
      status: 'PENDING',
      expiresAt: '2026-11-28',
    },
  ]);

  return (
    <div className="dashboard-page">
      <PageHeader title="Policy exceptions" description="Review exception tickets and time-limited security waivers." />
      <p role="status" className="dashboard-notice">Example records. Live policy exception records are unavailable in this view.</p>

      <div className="dashboard-panel overflow-hidden">
        <div className="table-scroll" role="region" aria-label="Policy exceptions table" tabIndex={0}>
          <table className="dashboard-table">
            <thead>
              <tr>
                <th className="px-5 py-3">Ticket ID</th>
                <th className="px-5 py-3">Package</th>
                <th className="px-5 py-3">Vulnerability</th>
                <th className="px-5 py-3">Policy Blocking Reason</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3">Expires At</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {exceptions.map((ex) => (
                <tr key={ex.ticketId} className="hover:bg-slate-50/70 transition-colors">
                  <td className="px-5 py-3 font-mono text-[11px] font-semibold text-slate-900">
                    <code>{ex.ticketId}</code>
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-800 font-medium">
                    {ex.package}
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-rose-700">
                    {ex.cve}
                  </td>
                  <td className="px-5 py-3 text-xs text-slate-600 max-w-sm">
                    {ex.reason}
                  </td>
                  <td className="px-5 py-3">
                    <span
                      className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                        ex.status === 'APPROVED'
                          ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                          : 'bg-amber-50 text-amber-700 border border-amber-200'
                      }`}
                    >
                      {ex.status}
                    </span>
                  </td>
                  <td className="px-5 py-3 font-mono text-[11px] text-slate-500">
                    {ex.expiresAt}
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

export default PolicyExceptions;
