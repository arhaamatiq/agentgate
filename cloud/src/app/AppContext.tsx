import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, onUnauthorized, tokenStore } from "../api/client";
import type { Meta, Registry } from "../api/types";

export interface AppState {
  meta: Meta;
  registry: Registry;
  /** Writes are possible: auth is open, or a token is held. */
  canEdit: boolean;
  /** The server wants a token and none is held. */
  locked: boolean;
  /** Validate a token with the server and keep it for this session. Rejects if the server refuses it. */
  unlock: (token: string) => Promise<void>;
  lock: () => void;
  /** Say something to screen-reader users without moving focus. */
  announce: (message: string) => void;
}

const AppContext = createContext<AppState | null>(null);

export function useApp(): AppState {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error("useApp must be used inside <AppProvider>");
  return ctx;
}

interface Props {
  meta: Meta;
  registry: Registry;
  children: ReactNode;
}

export function AppProvider({ meta, registry, children }: Props) {
  const [token, setToken] = useState<string | null>(() => tokenStore.get());
  const [message, setMessage] = useState("");
  const clearTimer = useRef<number | undefined>(undefined);

  const lock = useCallback(() => {
    tokenStore.clear();
    setToken(null);
  }, []);

  const unlock = useCallback(async (candidate: string) => {
    await api.checkToken(candidate);
    tokenStore.set(candidate);
    setToken(candidate);
  }, []);

  // A write the server rejected means the held token is no longer good.
  useEffect(() => onUnauthorized(lock), [lock]);

  const announce = useCallback((text: string) => {
    window.clearTimeout(clearTimer.current);
    setMessage(text);
    // Emptied afterwards so the same sentence is announced again next time.
    clearTimer.current = window.setTimeout(() => setMessage(""), 4000);
  }, []);
  useEffect(() => () => window.clearTimeout(clearTimer.current), []);

  const needsToken = meta.auth === "token";
  const value = useMemo<AppState>(
    () => ({
      meta,
      registry,
      canEdit: !needsToken || token !== null,
      locked: needsToken && token === null,
      unlock,
      lock,
      announce,
    }),
    [meta, registry, needsToken, token, unlock, lock, announce],
  );

  return (
    <AppContext.Provider value={value}>
      {children}
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true" data-testid="announcer">
        {message}
      </div>
    </AppContext.Provider>
  );
}
