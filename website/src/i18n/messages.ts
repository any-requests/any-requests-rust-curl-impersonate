import { en } from "./en";
import { zh } from "./zh";

// The bundle contract and the helpers that do not need React: the language
// type, the message shape (`zh` is the source of truth), and the formatting.
// The provider and hooks live in index.tsx.

export type Lang = "zh" | "en";

/** The shape every bundle must have; `zh` is the source of truth. */
export type Messages = typeof zh;

export interface Bundle {
  lang: Lang;
  t: Messages;
  /** The separator for a list inside a sentence (顿号 / comma). */
  list: (parts: string[]) => string;
}

export function fmt(template: string, values: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (match, key: string) =>
    Object.prototype.hasOwnProperty.call(values, key) ? String(values[key]) : match,
  );
}

/**
 * Like `fmt`, but for numbers a sentence reads better with as a word: one to
 * ten, in the bundle's language (Chinese numerals up to ten, English words
 * up to ten), a numeral beyond that.
 */
const CN_NUMERALS = ["零", "一", "二", "三", "四", "五", "六", "七", "八", "九", "十"];
const EN_NUMERALS = [
  "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
];

export function fmtCount(lang: Lang, template: string, values: Record<string, number>): string {
  const numerals = lang === "zh" ? CN_NUMERALS : EN_NUMERALS;
  const spelled: Record<string, number | string> = {};
  for (const [key, value] of Object.entries(values)) {
    spelled[key] = numerals[value] ?? String(value);
  }
  return fmt(template, spelled);
}

/** Where a deliberate pick is stored; the detection functions read it. */
export const STORAGE_KEY = "rust-curl-impersonate.lang";

const BUNDLES: Record<Lang, Messages> = { zh, en };

// "a, b and c" — `Intl.ListFormat` handles the conjunction and the serial
// comma the way a reader's language does. Browsers without it fall back to a
// plain join, which reads acceptably either way.
const listFormatter = new Intl.ListFormat("en", { style: "long", type: "conjunction" });

export function isLang(value: unknown): value is Lang {
  return value === "zh" || value === "en";
}

/** The reader's stored choice, if any. */
export function readStoredLang(): Lang | null {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    return isLang(stored) ? stored : null;
  } catch {
    // Blocked storage (private window, cleared site data) simply means "no
    // preference"; the browser's language list decides.
    return null;
  }
}

export function detectBrowser(): Lang {
  const languages =
    typeof navigator !== "undefined"
      ? navigator.languages?.length
        ? navigator.languages
        : navigator.language
          ? [navigator.language]
          : []
      : [];
  // The first entry is the reader's preferred language; anything starting with
  // zh (zh-CN, zh-TW, zh-Hans …) reads Chinese, everything else English.
  const first = languages[0]?.toLowerCase() ?? "";
  return first.startsWith("zh") ? "zh" : "en";
}

/** Stored preference first, then the browser's languages. */
export function resolveLang(): Lang {
  return readStoredLang() ?? detectBrowser();
}

export function bundleFor(lang: Lang): Bundle {
  const t = BUNDLES[lang];
  return {
    lang,
    t,
    // Chinese joins items with 、 and English with ", "; the last pair gets
    // "and" in English, which a plain join would read as a list of five.
    list: (parts) =>
      parts.length <= 1
        ? (parts[0] ?? "")
        : lang === "zh"
          ? parts.join("、")
          : listFormatter.format(parts),
  };
}

