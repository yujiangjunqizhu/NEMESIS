"use client";

import * as React from "react";

import { applyLang, type Lang, storedLang } from "@/lib/i18n";

interface I18nContextValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
}

const I18nContext = React.createContext<I18nContextValue>({
  lang: "zh",
  setLang: () => {
    /* overridden by the provider */
  },
});

// I18nProvider keeps the initial render Chinese (matching the static HTML), then
// applies the stored preference in an effect. Changing the language remounts the
// subtree via the key, which is what makes plain t() calls re-evaluate without
// every component having to subscribe to the context.
export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLangState] = React.useState<Lang>("zh");

  React.useEffect(() => {
    const stored = storedLang();
    applyLang(stored);
    setLangState(stored);
  }, []);

  const setLang = React.useCallback((next: Lang) => {
    applyLang(next);
    setLangState(next);
  }, []);

  return (
    <I18nContext.Provider value={{ lang, setLang }}>
      <React.Fragment key={lang}>{children}</React.Fragment>
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  return React.useContext(I18nContext);
}
