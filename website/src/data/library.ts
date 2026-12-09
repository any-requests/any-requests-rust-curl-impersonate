import raw from "./records.json";
import type { Messages } from "../i18n";

// The dataset is generated from the crate by scripts/sync-library.mjs, so the
// site never drifts from what the library actually ships.

export type Fidelity = "exact" | "close" | "partial" | "";

export interface FingerprintRecord {
  name: string;
  family: string;
  client: string;
  version: string;
  platform: string;
  library: string;
  fidelity: Fidelity;
  source: string;
  ja4: string;
  http1Only: boolean;
  deviations: string[];
}

export interface Alias {
  name: string;
  target: string;
}

export const dataset = raw as unknown as {
  generatedFrom: string;
  baseRecords: number;
  aliases: number;
  records: FingerprintRecord[];
  aliasList: Alias[];
};

export const records = dataset.records;
export const aliases = dataset.aliasList;

/** Android-only view of the records, grouped by the library that shapes the hello. */
export interface AndroidGroup {
  key: string;
  records: FingerprintRecord[];
}

const isAndroid = (record: FingerprintRecord) =>
  record.platform === "android" ||
  record.family === "android" ||
  record.family === "okhttp" ||
  record.name.includes("android") ||
  record.name.includes("cronet");

const androidRecords = records.filter(isAndroid);

/** Android records grouped by the library that shapes the hello; the title
 *  and blurb for each group come from the bundle, keyed by `key`. */
const group = (key: string, pick: (r: FingerprintRecord) => boolean): AndroidGroup => ({
  key,
  records: androidRecords.filter(pick).sort((a, b) => a.name.localeCompare(b.name)),
});

export const androidGroups: AndroidGroup[] = [
  group("okhttp", (r) => r.name.includes("okhttp") && !r.name.startsWith("utls")),
  group("conscrypt", (r) => r.library === "conscrypt" && !r.name.includes("okhttp")),
  group("cronet", (r) => r.library === "cronet" || r.name.includes("cronet")),
  group("webview", (r) => r.library === "webview"),
];

export const androidRecordCount = androidRecords.length;

export const androidFidelity = {
  exact: androidRecords.filter((r) => r.fidelity === "exact").length,
  close: androidRecords.filter((r) => r.fidelity === "close").length,
};

// A short accent per family, used for the family tiles and the library table's
// family column. Kept muted so the single orange stays the only loud colour.
const FAMILY_TINTS: Record<string, string> = {
  chrome: "#c78b5e",
  firefox: "#c4603c",
  safari: "#7f9a8c",
  ios: "#8f8a7f",
  android: "#b08a4a",
  okhttp: "#9a8b63",
  python: "#7f8a55",
  go: "#6e8f7a",
  curl: "#a08a5e",
  java: "#9a6a5e",
  node: "#6d8a62",
  php: "#8a6f8c",
  openssl: "#8a8068",
  opera: "#a0606a",
  rust: "#a0603c",
};

export const familySummary = Array.from(
  records.reduce((map, record) => {
    const key = record.family || "other";
    map.set(key, (map.get(key) ?? 0) + 1);
    return map;
  }, new Map<string, number>()),
)
  .map(([key, count]) => ({
    key,
    count,
    tint: FAMILY_TINTS[key] ?? "#e6e2d8",
  }))
  .sort((a, b) => b.count - a.count);

/** A family's display name, falling back to its key. */
export function familyLabel(t: Messages, key: string): string {
  const labels = t.data.familyLabels as Record<string, string | undefined>;
  return labels[key] ?? key;
}

/** Clipboard-friendly totals shown in the hero. */
export const totals = {
  records: records.length,
  families: familySummary.length,
  android: androidRecordCount,
  aliases: aliases.length,
  presets: 48,
  exact: records.filter((record) => record.fidelity === "exact").length,
};
