/*
ui/src/components/Dashboard.tsx
Shared page headers, refresh controls, and metric cards for the dashboard.
*/

import type { ComponentType, ReactNode } from 'react';
import { IconRefresh } from './Icons';

type DashboardIcon = ComponentType<{ className?: string }>;

interface PageHeaderProps {
  title: string;
  description: string;
  action?: ReactNode;
  hero?: boolean;
}

export function PageHeader({ title, description, action, hero = false }: PageHeaderProps) {
  return (
    <header className={hero ? 'page-heading page-hero' : 'page-heading'}>
      {hero && <div className="hero-orbit" aria-hidden="true"><i /><i /><i /></div>}
      <div className="page-heading-copy">
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {action && <div className="page-heading-action">{action}</div>}
    </header>
  );
}

interface RefreshButtonProps {
  refreshing: boolean;
  onRefresh: () => void;
  label?: string;
  onHero?: boolean;
}

export function RefreshButton({ refreshing, onRefresh, label = 'Refresh', onHero }: RefreshButtonProps) {
  return (
    <button
      type="button"
      className={onHero ? 'dashboard-button dashboard-button-on-hero' : 'dashboard-button'}
      onClick={onRefresh}
      disabled={refreshing}
      aria-busy={refreshing}
    >
      <IconRefresh className={refreshing ? 'size-4 animate-spin' : 'size-4'} />
      {label}
    </button>
  );
}

type StatTone = 'violet' | 'green' | 'amber' | 'blue';

interface StatCardProps {
  label: string;
  value: number | string;
  detail?: string;
  icon: DashboardIcon;
  tone?: StatTone;
}

export function StatCard({ label, value, detail, icon: Icon, tone = 'violet' }: StatCardProps) {
  return (
    <div className="dashboard-panel stat-card">
      <div className="stat-caption">
        <span>{label}</span>
        <span className="stat-icon" data-tone={tone}><Icon className="size-[18px]" /></span>
      </div>
      <p className="stat-value">{value}</p>
      {detail && <p className="stat-detail">{detail}</p>}
    </div>
  );
}

interface PaginationBarProps {
  page: number;
  totalItems: number;
  pageSize: number;
  loading?: boolean;
  itemLabel?: string;
  onPageChange: (page: number) => void;
}

function buildPageWindow(current: number, totalPages: number): Array<number | 'ellipsis'> {
  if (totalPages <= 5) {
    return Array.from({ length: totalPages }, (_, i) => i + 1);
  }
  const pages: Array<number | 'ellipsis'> = [1];
  const start = Math.max(2, current - 1);
  const end = Math.min(totalPages - 1, current + 1);
  if (start > 2) pages.push('ellipsis');
  for (let p = start; p <= end; p += 1) pages.push(p);
  if (end < totalPages - 1) pages.push('ellipsis');
  pages.push(totalPages);
  return pages;
}

export function PaginationBar({
  page,
  totalItems,
  pageSize,
  loading = false,
  itemLabel = 'items',
  onPageChange,
}: PaginationBarProps) {
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  if (totalItems === 0) return null;
  const startItem = (page - 1) * pageSize + 1;
  const endItem = Math.min(totalItems, page * pageSize);
  const windowPages = buildPageWindow(page, totalPages);

  return (
    <nav
      aria-label="Pagination"
      className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-t border-[var(--line)] text-xs"
    >
      <span className="panel-caption tabular-nums">
        Showing {startItem}&ndash;{endItem} of {totalItems} {itemLabel} (page {page} of {totalPages})
      </span>
      {totalPages > 1 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            className="dashboard-button text-xs min-h-[32px] py-1 px-2.5"
            disabled={page <= 1 || loading}
            onClick={() => onPageChange(page - 1)}
          >
            Previous
          </button>
          {windowPages.map((entry, idx) => (
            entry === 'ellipsis' ? (
              <span key={`ellipsis-${idx}`} className="px-1 text-slate-400" aria-hidden="true">…</span>
            ) : (
              <button
                key={entry}
                type="button"
                className={
                  entry === page
                    ? 'dashboard-button dashboard-button-primary text-xs min-h-[32px] py-1 px-2.5 tabular-nums'
                    : 'dashboard-button text-xs min-h-[32px] py-1 px-2.5 tabular-nums'
                }
                aria-current={entry === page ? 'page' : undefined}
                disabled={loading}
                onClick={() => onPageChange(entry)}
              >
                {entry}
              </button>
            )
          ))}
          <button
            type="button"
            className="dashboard-button text-xs min-h-[32px] py-1 px-2.5"
            disabled={page >= totalPages || loading}
            onClick={() => onPageChange(page + 1)}
          >
            Next
          </button>
        </div>
      )}
    </nav>
  );
}
