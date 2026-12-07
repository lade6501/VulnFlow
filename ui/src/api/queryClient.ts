/*
ui/src/api/queryClient.ts
Shared TanStack Query client configuration and structured query key factory.
*/

import { QueryClient } from '@tanstack/react-query';

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 30_000,
      gcTime: 15 * 60_000,
      // Event-driven invalidation via SSE + explicit reconnect catch-up replaces focus bursts.
      refetchOnWindowFocus: false,
      refetchOnReconnect: false,
    },
  },
});

export const queryKeys = {
  approvals: {
    all: ['approvals'] as const,
    summary: (repo?: string) => ['approvals', 'summary', repo?.trim() || 'all'] as const,
    detail: (planId: string, repo?: string) =>
      ['approvals', 'detail', planId, repo?.trim() || 'all'] as const,
  },
  runs: {
    all: ['runs'] as const,
    lists: () => ['runs', 'list'] as const,
    list: (params: { page: number; limit: number; status: string; repo?: string; q?: string }) =>
      [
        'runs',
        'list',
        {
          page: params.page,
          limit: params.limit,
          status: params.status || 'all',
          repo: params.repo?.trim() || '',
          q: params.q?.trim() || '',
        },
      ] as const,
    detail: (runId: string) => ['runs', 'detail', runId] as const,
    overview: (runId: string) => ['runs', 'detail', runId, 'overview'] as const,
    findings: (runId: string, params: { page: number; limit: number; severity: string }) =>
      ['runs', 'detail', runId, 'findings', params] as const,
    plans: (runId: string, params: { page: number; limit: number }) =>
      ['runs', 'detail', runId, 'plans', params] as const,
    logs: (runId: string, params: { page: number; limit: number }) =>
      ['runs', 'detail', runId, 'logs', params] as const,
    verification: (runId: string, params: { page: number; limit: number }) =>
      ['runs', 'detail', runId, 'verification', params] as const,
    audit: (runId: string, params: { page: number; limit: number }) =>
      ['runs', 'detail', runId, 'audit', params] as const,
    report: (runId: string) => ['runs', 'detail', runId, 'report'] as const,
    dependencies: (runId: string) => ['runs', 'detail', runId, 'dependencies'] as const,
  },
  metrics: {
    all: (limit: number = 500) => ['metrics', limit] as const,
  },
  events: {
    config: () => ['events', 'config'] as const,
  },
  auth: {
    session: () => ['auth', 'session'] as const,
  },
};
