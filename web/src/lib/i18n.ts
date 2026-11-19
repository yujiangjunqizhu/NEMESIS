// Lightweight, dependency-free i18n.
//
// Translation is keyed by the Chinese source string, not by invented keys:
//   t("任务") -> "Tasks"
// That keeps the default (Chinese) UI byte-identical, lets migration proceed one
// string at a time, and makes an untranslated string fall back to the original
// instead of rendering a missing-key placeholder.
//
// Language changes remount the provider's children (see I18nProvider), so plain
// t() calls in components re-evaluate without every component subscribing.
import EN from "./i18n-en.json";

export type Lang = "zh" | "en";

export const LANG_STORAGE_KEY = "nemesis_lang";

let current: Lang = "zh";
const listeners = new Set<(lang: Lang) => void>();

export function normalizeLang(value: string | null | undefined): Lang {
  return value === "en" ? "en" : "zh";
}

export function getLang(): Lang {
  return current;
}

export function storedLang(): Lang {
  if (typeof window === "undefined") return "zh";
  try {
    return normalizeLang(window.localStorage.getItem(LANG_STORAGE_KEY));
  } catch {
    return "zh";
  }
}

// applyLang is the single place that updates the module state, persists the
// choice and mirrors it onto <html lang>.
export function applyLang(lang: Lang): void {
  current = lang;
  if (typeof document !== "undefined") {
    document.documentElement.lang = lang === "en" ? "en" : "zh-CN";
  }
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(LANG_STORAGE_KEY, lang);
    } catch {
      /* private mode / storage full — the in-memory choice still applies */
    }
  }
  for (const fn of listeners) fn(lang);
}

export function subscribeLang(fn: (lang: Lang) => void): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export function t(source: string): string {
  if (current === "zh") return source;
  return (EN as Record<string, string>)[source] ?? source;
}
