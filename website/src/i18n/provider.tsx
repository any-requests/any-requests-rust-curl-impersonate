import { createContext, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { totals } from "../data/library";
import { bundleFor, fmt, resolveLang, STORAGE_KEY } from "./messages";
import type { Bundle, Lang } from "./messages";

// The provider and the hooks: everything that needs React or the router. The
// bundles, the language detection and the formatting are in messages.ts.

interface LanguageState {
  bundle: Bundle;
  setLang: (lang: Lang) => void;
}

const Ctx = createContext<LanguageState | null>(null);

/** The document's language, title and description follow the bundle: what
 *  search engines and the browser read. It renders nothing. */
function DocumentLanguage({ bundle }: { bundle: Bundle }) {
  useEffect(() => {
    const t = bundle.t;
    document.documentElement.lang = bundle.lang === "zh" ? "zh-CN" : "en";
    document.title = t.meta.title;
    // `{records}` is the record count, which the bundle cannot know; it is
    // filled from the data so the meta tag matches the page's figures.
    const description = document.querySelector('meta[name="description"]');
    if (description) {
      description.setAttribute(
        "content",
        fmt(t.meta.description, { records: String(totals.records) }),
      );
    }
  }, [bundle]);
  return null;
}

export function LanguageProvider({ children }: { children: ReactNode }) {
  // `resolveLang` reads the stored choice first, then the browser's languages.
  const [lang, setLangState] = useState<Lang>(resolveLang);

  const setLang = (next: Lang) => {
    setLangState(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Without storage the choice still applies to this page's lifetime.
    }
  };

  // One bundle object per language, so the provider's value is stable across
  // renders and nothing downstream re-renders for a re-created context value.
  const bundle = useMemo(() => bundleFor(lang), [lang]);

  return (
    <Ctx.Provider value={{ bundle, setLang }}>
      <DocumentLanguage bundle={bundle} />
      {children}
    </Ctx.Provider>
  );
}

export function useLanguage(): LanguageState {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useLanguage() outside LanguageProvider");
  return ctx;
}

/** The current bundle: `const { t, list, lang } = useMessages();` */
export function useMessages(): Bundle {
  return useLanguage().bundle;
}

/** A sentence with one `{link}` slot filled by an internal link. */
export function fillLink(template: string, label: string, to: string): ReactNode {
  const parts = template.split("{link}");
  if (parts.length === 1) return template;
  return (
    <>
      {parts[0]}
      <Link className="inline-link" to={to}>
        {label}
      </Link>
      {parts.slice(1).join(label)}
    </>
  );
}
