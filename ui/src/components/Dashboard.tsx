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
