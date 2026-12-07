/*
ui/src/hooks/useRealtimeEvents.ts
Event-driven TanStack Query cache invalidation listener using Server-Sent Events
(/api/events/stream) backed by Supabase Realtime / in-process EventBus, with reconnect recovery.
*/

import { useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { API_BASE } from '../api/client';
import { queryKeys } from '../api/queryClient';

export type RealtimeConnectionState = 'connecting' | 'connected' | 'disconnected';

export interface RealtimeEventPayload {
  id?: number;
  event: string;
  entity_type: 'approval' | 'run';
  entity_id: string;
  status?: string | null;
  repo?: string | null;
  ts?: number;
}

export function useRealtimeEvents(enabled = true) {
  const queryClient = useQueryClient();
  const [connectionState, setConnectionState] = useState<RealtimeConnectionState>(
    enabled ? 'connecting' : 'disconnected',
  );

  useEffect(() => {
    if (!enabled || typeof EventSource === 'undefined') {
      return undefined;
    }

    let closed = false;
    let hadError = false;
    let hiddenAt: number | null = null;
    let approvalDebounce: number | undefined;
    let runDebounce: number | undefined;

    const es = new EventSource(`${API_BASE}/api/events/stream`);

    const invalidateAllActive = () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.approvals.all });
      void queryClient.invalidateQueries({ queryKey: queryKeys.runs.lists() });
      void queryClient.invalidateQueries({ queryKey: ['metrics'] });
    };

    const handleOpen = () => {
      if (closed) return;
      setConnectionState('connected');
      if (hadError) {
        hadError = false;
        invalidateAllActive();
      }
    };

    const handleError = () => {
      if (closed) return;
      hadError = true;
      setConnectionState('disconnected');
    };

    const handleApprovalEvent = (raw: MessageEvent) => {
      try {
        const parsed = JSON.parse(raw.data) as RealtimeEventPayload;
        window.clearTimeout(approvalDebounce);
        approvalDebounce = window.setTimeout(() => {
          void queryClient.invalidateQueries({ queryKey: queryKeys.approvals.all });
          if (parsed.entity_id) {
            void queryClient.invalidateQueries({
              queryKey: ['approvals', 'detail', parsed.entity_id],
            });
          }
          void queryClient.invalidateQueries({ queryKey: ['metrics'] });
        }, 200);
      } catch {
        // Ignore malformed payloads
      }
    };

    const handleRunEvent = (raw: MessageEvent) => {
      try {
        const parsed = JSON.parse(raw.data) as RealtimeEventPayload;
        window.clearTimeout(runDebounce);
        runDebounce = window.setTimeout(() => {
          void queryClient.invalidateQueries({ queryKey: queryKeys.runs.lists() });
          if (parsed.entity_id) {
            void queryClient.invalidateQueries({
              queryKey: queryKeys.runs.detail(parsed.entity_id),
            });
          }
          void queryClient.invalidateQueries({ queryKey: ['metrics'] });
        }, 250);
      } catch {
        // Ignore malformed payloads
      }
    };

    const handleOnline = () => invalidateAllActive();

    const handleVisibility = () => {
      if (document.hidden) {
        hiddenAt = Date.now();
      } else if (hiddenAt !== null && Date.now() - hiddenAt > 60_000) {
        hiddenAt = null;
        invalidateAllActive();
      } else {
        hiddenAt = null;
      }
    };

    es.addEventListener('open', handleOpen);
    es.addEventListener('error', handleError);
    es.addEventListener('approval_changed', handleApprovalEvent as EventListener);
    es.addEventListener('run_changed', handleRunEvent as EventListener);
    window.addEventListener('online', handleOnline);
    document.addEventListener('visibilitychange', handleVisibility);

    return () => {
      closed = true;
      window.clearTimeout(approvalDebounce);
      window.clearTimeout(runDebounce);
      es.removeEventListener('open', handleOpen);
      es.removeEventListener('error', handleError);
      es.removeEventListener('approval_changed', handleApprovalEvent as EventListener);
      es.removeEventListener('run_changed', handleRunEvent as EventListener);
      window.removeEventListener('online', handleOnline);
      document.removeEventListener('visibilitychange', handleVisibility);
      es.close();
    };
  }, [enabled, queryClient]);

  return { connectionState: enabled ? connectionState : 'disconnected' };
}
