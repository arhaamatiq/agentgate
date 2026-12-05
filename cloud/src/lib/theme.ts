// Light, dark, or whatever the system says. The choice is a preference of
// this browser, so it lives in localStorage (the admin token, which is
// per tab, is the only thing in sessionStorage).

export type ThemePreference = "system" | "light" | "dark";

const KEY = "agentgate.cloud.theme";

export const THEMES: { id: ThemePreference; label: string }[] = [
  { id: "system", label: "System" },
  { id: "light", label: "Light" },
  { id: "dark", label: "Dark" },
];

export function readTheme(): ThemePreference {
  try {
    const v = window.localStorage.getItem(KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}

/** Apply a preference to the document. "system" removes the override so the media query decides. */
export function applyTheme(pref: ThemePreference): void {
  const root = document.documentElement;
  if (pref === "system") delete root.dataset.theme;
  else root.dataset.theme = pref;
}

export function saveTheme(pref: ThemePreference): void {
  try {
    if (pref === "system") window.localStorage.removeItem(KEY);
    else window.localStorage.setItem(KEY, pref);
  } catch {
    /* storage can be unavailable (private mode); the choice then lasts for this page */
  }
  applyTheme(pref);
}
