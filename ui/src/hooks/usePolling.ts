/*
ui/src/hooks/usePolling.ts
Refreshes dashboard data on a visibility-aware schedule and shares in-flight requests.
*/

import { useCallback, useEffect, useRef, useState } from 'react';

export function usePolling<T>(
  load: () => Promise<T>,
  interval: number | ((data: T | null) => number),
  enabled = true,
) {
  const [data, setData] = useState<T | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [failed, setFailed] = useState(false);
  const [lastFinished, setLastFinished] = useState<number | null>(null);
  const inFlight = useRef<Promise<void> | null>(null);

  const refresh = useCallback(() => {
    if (inFlight.current) return inFlight.current;

    setRefreshing(true);
    const request = Promise.resolve()
      .then(() => load())
      .then(
        (result) => {
          setData(result);
          setFailed(false);
        },
        () => setFailed(true),
      )
      .finally(() => {
        inFlight.current = null;
        setLastFinished(Date.now());
        setRefreshing(false);
      });
    inFlight.current = request;
    return request;
  }, [load]);

  const refreshAfterChange = useCallback(async () => {
    // A poll already in flight may reflect the state before the change.
    if (inFlight.current) await inFlight.current;
    await refresh();
  }, [refresh]);

  const intervalMs = typeof interval === 'number' ? interval : interval(data);
  useEffect(() => {
    if (!enabled || refreshing) return;

    let timer: number | undefined;
    const schedule = () => {
      window.clearTimeout(timer);
      if (document.hidden || inFlight.current) return;

      const elapsed = lastFinished === null
        ? intervalMs
        : Date.now() - lastFinished;
      timer = window.setTimeout(() => {
        if (!document.hidden) void refresh();
      }, Math.max(0, intervalMs - elapsed));
    };

    schedule();
    document.addEventListener('visibilitychange', schedule);
    window.addEventListener('focus', schedule);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', schedule);
      window.removeEventListener('focus', schedule);
    };
  }, [enabled, intervalMs, lastFinished, refresh, refreshing]);

  return { data, refreshing, failed, refresh, refreshAfterChange };
}
