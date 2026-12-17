import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, onUnauthorized, tokenStore } from "../api/client";
import type { Meta, Registry } from "../api/types";
import { DoneIcon } from "../components/icons";
import { readTheme, saveTheme, type ThemePreference } from "../lib/theme";

export interface AnnounceOptions {
  /** Also show the message as a short visual toast (for the result of something the user did). */
  toast?: boolean;
}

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
  announce: (message: string, opts?: AnnounceOptions) => void;
  theme: ThemePreference;
  setTheme: (theme: ThemePreference) => void;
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

interface Toast {
  id: number;
  text: string;
}

const TOAST_MS = 3200;

export function AppProvider({ meta, registry, children }: Props) {
  const [token, setToken] = useState<string | null>(() => tokenStore.get());
  const [message, setMessage] = useState("");
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [theme, setThemeState] = useState<ThemePreference>(() => readTheme());
  const clearTimer = useRef<number | undefined>(undefined);
  const toastId = useRef(0);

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

  const announce = useCallback((text: string, opts?: AnnounceOptions) => {
    window.clearTimeout(clearTimer.current);
    setMessage(text);
    // Emptied afterwards so the same sentence is announced again next time.
    clearTimer.current = window.setTimeout(() => setMessage(""), 4000);
    if (opts?.toast) {
      const id = ++toastId.current;
      setToasts((t) => [...t.slice(-2), { id, text }]);
      window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), TOAST_MS);
    }
  }, []);
  useEffect(() => () => window.clearTimeout(clearTimer.current), []);

  const setTheme = useCallback((next: ThemePreference) => {
    saveTheme(next);
    setThemeState(next);
  }, []);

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
      theme,
      setTheme,
    }),
    [meta, registry, needsToken, token, unlock, lock, announce, theme, setTheme],
  );

  return (
    <AppContext.Provider value={value}>
      {children}
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true" data-testid="announcer">
        {message}
      </div>
      {/* The same words already went to the live region above, so screen readers skip the toasts. */}
      <div className="toasts" aria-hidden="true">
        {toasts.map((t) => (
          <div className="toast" key={t.id}>
            <DoneIcon />
            {t.text}
          </div>
        ))}
      </div>
    </AppContext.Provider>
  );
}
