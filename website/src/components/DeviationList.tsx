import { useMemo, useState } from "react";
import { records } from "../data/library";
import { fmt, useMessages } from "../i18n";

// The differences that make a record close or partial, grouped by what the
// capture had and BoringSSL could not match. The matchers are read off the
// deviation text the capture tooling writes, so a new kind of gap lands in a
// sensible bucket instead of disappearing.

type KindKey =
  | "order"
  | "extra"
  | "grease"
  | "alpn"
  | "ciphers"
  | "groups"
  | "sigalgs";

interface Kind {
  key: KindKey;
  match: RegExp;
}

const KINDS: Kind[] = [
  { key: "order", match: /always sends the TLS 1\.3 cipher suites/i },
  { key: "extra", match: /always sends extended_master_secret/i },
  { key: "grease", match: /greases only/i },
  { key: "alpn", match: /ran over HTTP\/1\.1/i },
  { key: "ciphers", match: /cannot send .*cipher suites?/i },
  { key: "groups", match: /cannot send .*groups?/i },
  { key: "sigalgs", match: /cannot send .*signature algorithms?/i },
];

export function DeviationList() {
  const { t } = useMessages();
  const d = t.evidence.deviationKinds;
  const [kind, setKind] = useState<KindKey | null>(null);

  const grouped = useMemo(
    () =>
      KINDS.map((entry) => ({
        ...entry,
        label: d.kinds[entry.key][0],
        why: d.kinds[entry.key][1],
        records: records
          .map((record) => ({
            name: record.name,
            line: record.deviations.find((line) => entry.match.test(line)),
          }))
          .filter((record): record is { name: string; line: string } => Boolean(record.line)),
      })),
    [d],
  );

  const shown = kind ? grouped.filter((entry) => entry.key === kind) : grouped;
  const total = records.filter((record) => record.deviations.length > 0).length;

  return (
    <>
      <div className="dev__kinds">
        <button
          type="button"
          className={`dev__kind${kind === null ? " is-on" : ""}`}
          onClick={() => setKind(null)}
        >
          {fmt(d.all, { n: total })}
        </button>
        {grouped
          .filter((entry) => entry.records.length > 0)
          .map((entry) => (
            <button
              key={entry.key}
              type="button"
              className={`dev__kind${kind === entry.key ? " is-on" : ""}`}
              onClick={() => setKind(entry.key)}
            >
              {entry.label} {entry.records.length}
            </button>
          ))}
      </div>
      <p className="dev__note">{fmt(d.note, { total })}</p>

      <div className="dev__list">
        {shown
          .filter((entry) => entry.records.length > 0)
          .map((entry) => (
            <div className="dev__group" key={entry.key}>
              <div className="dev__group-head">
                <span className="dev__group-label">{entry.label}</span>
                <span className="dev__group-count">{fmt(d.records, { n: entry.records.length })}</span>
              </div>
              <p className="dev__why">{entry.why}</p>
              <ul className="dev__names">
                {entry.records.slice(0, 8).map((record) => (
                  <li key={record.name} className="mono">
                    {record.name}
                    <span className="dev__line">{record.line}</span>
                  </li>
                ))}
              </ul>
              {entry.records.length > 8 ? (
                <span className="dev__more">{fmt(d.more, { n: entry.records.length - 8 })}</span>
              ) : null}
            </div>
          ))}
      </div>
    </>
  );
}
