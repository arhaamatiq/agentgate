import { useCallback, useEffect, useEffectEvent, useState } from "react";

export interface Query<T> {
  /** The last loaded value for this key; kept while a reload is in flight. */
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => void;
}

interface Settled<T> {
  key: string;
  tick: number;
  data: T | undefined;
  error: unknown;
}

/**
 * Load a value and reload it on demand. `key` names what is loaded: when it
 * changes, the previous key's data is not shown for the new one.
 */
export function useQuery<T>(key: string, fn: (signal: AbortSignal) => Promise<T>): Query<T> {
  const [tick, setTick] = useState(0);
  const [settled, setSettled] = useState<Settled<T>>({ key: "", tick: -1, data: undefined, error: undefined });
  const load = useEffectEvent((signal: AbortSignal) => fn(signal));

  useEffect(() => {
    const ctrl = new AbortController();
    load(ctrl.signal).then(
      (data) => {
        if (!ctrl.signal.aborted) setSettled({ key, tick, data, error: undefined });
      },
      (error: unknown) => {
        if (!ctrl.signal.aborted) {
          setSettled((prev) => ({ key, tick, data: prev.key === key ? prev.data : undefined, error }));
        }
      },
    );
    return () => ctrl.abort();
  }, [key, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  const current = settled.key === key;
  return {
    data: current ? settled.data : undefined,
    error: current && settled.tick === tick ? settled.error : undefined,
    loading: !(current && settled.tick === tick),
    reload,
  };
}
