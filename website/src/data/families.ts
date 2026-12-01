import { aliases, records } from "./library";
import type { FingerprintRecord } from "./library";

// The navigation is organised by client family, because that is how someone
// arrives: "I need to look like Chrome", not "I need record number 47". Each
// family gets a page with its own records; every family in the library is a
// member of exactly one of these pages, so nothing is unreachable.

export interface FamilyPage {
  key: string;
  /** Route path, e.g. "/chrome". */
  path: string;
  /** The families this page owns. `other` collects everything not listed. */
  members: string[];
}

export const FAMILY_PAGES: FamilyPage[] = [
  {
    key: "chrome",
    path: "/chrome",
    members: ["chrome", "edge", "brave", "opera", "360", "qq"],
  },
  {
    key: "firefox",
    path: "/firefox",
    members: ["firefox"],
  },
  {
    key: "safari",
    path: "/safari",
    members: ["safari"],
  },
  {
    key: "ios",
    path: "/ios",
    members: ["ios"],
  },
  {
    key: "android",
    path: "/android",
    members: ["android", "okhttp"],
  },
  {
    key: "runtimes",
    path: "/runtimes",
    members: [
      "go",
      "python",
      "node",
      "php",
      "java",
      "dotnet",
      "ruby",
      "curl",
      "wget",
      "openssl",
      "rust",
      "perl",
      "erlang",
      "bun",
      "deno",
      "dart",
      "cloudflare",
    ],
  },
];

export function recordsOf(page: FamilyPage): FingerprintRecord[] {
  return records
    .filter((record) => page.members.includes(record.family))
    .sort((a, b) => {
      const byFamily = a.family.localeCompare(b.family);
      return byFamily !== 0 ? byFamily : a.name.localeCompare(b.name);
    });
}

/** Aliases whose base record belongs to this family, for the page's footnote. */
export function aliasesOf(page: FamilyPage): { name: string; target: string }[] {
  const names = new Set(recordsOf(page).map((record) => record.name));
  return aliases.filter((alias) => names.has(alias.target));
}

/** The page that owns a concrete family, e.g. edge → the Chrome page. */
export function familyOf(family: string): FamilyPage | undefined {
  return FAMILY_PAGES.find((page) => page.members.includes(family));
}
