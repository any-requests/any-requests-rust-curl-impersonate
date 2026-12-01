import raw from "./handshakes.json";
import type { Fidelity } from "./library";
import { fmt } from "../i18n";
import type { Bundle, Messages } from "../i18n";

// The wire-level view of each record: the cipher list, extension order, groups,
// signature algorithms and the opening HTTP/2 frame. Generated from the crate
// by scripts/sync-handshakes.mjs, so it is the same data the library sends.

export interface H2Setting {
  id: string;
  value: string;
}

export interface Http2Opening {
  settings: H2Setting[];
  pseudoOrder: string;
  windowUpdate: number | null;
  initialWindowSize: number | null;
}

export interface Handshake {
  name: string;
  family: string;
  client: string;
  version: string;
  platform: string;
  fidelity: Fidelity;
  /** JA4 of the capture, empty when the capture was a local socket. */
  ja4: string;
  /** JA4 with the raw cipher/extension/sigalg code points instead of a count. */
  ja4r: string;
  /** The capture file this record was read from, shown as the record's evidence. */
  source: string;
  minVersion: string;
  maxVersion: string;
  alpn: string[];
  ciphers: string[];
  extensionOrder: string[];
  curves: string[];
  keyShares: string[];
  sigalgs: string[];
  grease: boolean;
  permuteExtensions: boolean;
  echGrease: boolean;
  alps: boolean;
  /** Number of delegated-credential signature algorithms offered. */
  delegatedCredentials: number;
  certCompression: string[];
  padding: string;
  http2: Http2Opening | null;
  http3: boolean;
  /** Fields the capture had that BoringSSL cannot send, named in the record. */
  deviations: string[];
}

const dataset = raw as unknown as {
  generatedFrom: string;
  records: number;
  counts: { ciphers: number; extensions: number; curves: number; sigalgs: number };
  handshakes: Handshake[];
};

export const handshakes = dataset.handshakes;

/** Totals across every record, for the "how much was captured" figures. */
export const handshakeTotals = dataset.counts;

const BY_NAME = new Map(handshakes.map((handshake) => [handshake.name, handshake]));

export function handshakeFor(name: string): Handshake | undefined {
  return BY_NAME.get(name);
}

/** Cipher suites grouped by what they are, for the length of the list. */
export function cipherKind(suite: string): "tls13" | "chacha" | "cbc" | "dhe" | "rsa" | "gcm" {
  if (suite.startsWith("TLS_AES_") || suite.startsWith("TLS_CHACHA20_POLY1305")) return "tls13";
  if (suite.includes("CBC")) return "cbc";
  if (suite.startsWith("TLS_DHE")) return "dhe";
  if (suite.startsWith("TLS_RSA_WITH")) return "rsa";
  if (suite.includes("CHACHA20")) return "chacha";
  return "gcm";
}

/** What actually differs between records: a short, mechanical summary. */
export interface Difference {
  /** A label key under `t.diff.labels`, so the page translates it. */
  label: keyof Messages["diff"]["labels"];
  from: string;
  to: string;
}

function shortList(bundle: Bundle, value: string[]): string {
  return value.length <= 3
    ? bundle.list(value)
    : fmt(bundle.t.diff.values.many, { n: value.length });
}

/**
 * The differences between two records of the same family, worked out rather
 * than written down: cipher count, extension set, key shares, ALPN, the
 * HTTP/2 settings. Each line names a field a server could fingerprint, so a
 * reader can see whether a version bump matters for their target.
 */
export function differencesBetween(bundle: Bundle, a: Handshake, b: Handshake): Difference[] {
  const t = bundle.t.diff;
  const v = t.values;
  const out: Difference[] = [];
  if (a.ciphers.length !== b.ciphers.length) {
    out.push({ label: "cipherCount", from: String(a.ciphers.length), to: String(b.ciphers.length) });
  }
  if (a.ciphers.join() !== b.ciphers.join()) {
    // Naming the first index that differs is more useful than "different": a
    // reader can count how far the two lists agree before they diverge.
    const common = Math.min(a.ciphers.length, b.ciphers.length);
    let at = 0;
    while (at < common && a.ciphers[at] === b.ciphers[at]) at += 1;
    out.push({
      label: "cipherOrder",
      from: at === 0 ? v.firstDiff : fmt(v.samePrefix, { n: at }),
      to: fmt(v.fromIndex, { n: at + 1 }),
    });
  }
  // Each side lists what the other lacks, so the row reads "mine has X that
  // yours does not" rather than a direction-dependent "less/more".
  const onlyInA = a.extensionOrder.filter((id) => !b.extensionOrder.includes(id));
  const onlyInB = b.extensionOrder.filter((id) => !a.extensionOrder.includes(id));
  if (onlyInA.length || onlyInB.length) {
    out.push({
      label: "exclusive",
      from: onlyInA.length ? fmt(v.has, { ids: bundle.list(onlyInA) }) : v.none,
      to: onlyInB.length ? fmt(v.has, { ids: bundle.list(onlyInB) }) : v.none,
    });
  }
  if (a.keyShares.join() !== b.keyShares.join()) {
    out.push({ label: "keyShare", from: shortList(bundle, a.keyShares), to: shortList(bundle, b.keyShares) });
  }
  if (a.alpn.join() !== b.alpn.join()) {
    out.push({ label: "alpn", from: a.alpn.join(", ") || v.none, to: b.alpn.join(", ") || v.none });
  }
  const FLAGS = ["grease", "echGrease", "alps", "permuteExtensions"] as const;
  for (const flag of FLAGS) {
    if (a[flag] !== b[flag]) {
      // The flag names are the field names, shared by both bundles.
      out.push({ label: flag as never, from: a[flag] ? v.on : v.off, to: b[flag] ? v.on : v.off });
    }
  }
  if (a.http2 && b.http2) {
    const left = a.http2.settings.map((s) => `${s.id}:${s.value}`).join(";");
    const right = b.http2.settings.map((s) => `${s.id}:${s.value}`).join(";");
    if (left !== right) {
      out.push({ label: "settings", from: left || v.none, to: right || v.none });
    }
    if (a.http2.pseudoOrder !== b.http2.pseudoOrder) {
      out.push({ label: "pseudo", from: a.http2.pseudoOrder, to: b.http2.pseudoOrder });
    }
  }
  if (!out.length) out.push({ label: "params", from: v.identical, to: v.identical });
  return out;
}
