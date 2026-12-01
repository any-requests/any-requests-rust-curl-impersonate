import { useMemo } from "react";
import { handshakes } from "../data/handshakes";
import { cipherKind } from "../data/handshakes";
import { fmt, useMessages } from "../i18n";

// The library's cipher suites, ordered by how many records offer them. The
// long tail matters: a suite only a few records send is exactly the field a
// server would use to tell those few apart.

export function SuiteFrequency() {
  const { t } = useMessages();
  const kindLabel = t.library.suite.kinds as Record<string, string>;
  const rows = useMemo(() => {
    const counts = new Map<string, number>();
    for (const handshake of handshakes) {
      for (const suite of handshake.ciphers) {
        counts.set(suite, (counts.get(suite) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .map(([suite, count]) => ({ suite, count, kind: cipherKind(suite) }))
      .sort((a, b) => b.count - a.count);
  }, []);

  const total = handshakes.length;
  const rare = rows.filter((row) => row.count <= total / 5).length;
  const common = rows.filter((row) => row.count > total / 2).length;

  return (
    <section className="section">
      <div className="section__head">
        <span className="section__kicker">{t.library.suite.kicker}</span>
        <h2 className="section__title">
          {fmt(t.library.suite.title, { n: rows.length, common })}
        </h2>
        <p className="section__lede">
          {fmt(t.library.suite.lede, { rare, fifth: Math.round(total / 5) })}
        </p>
      </div>

      <div className="suite__list">
        {rows.map((row) => (
          <div className="suite__row" key={row.suite} title={`${row.suite} · ${kindLabel[row.kind]}`}>
            <span className={`suite__kind suite__kind--${row.kind}`} />
            <span className="suite__name mono">{row.suite.replace(/^TLS_/, "")}</span>
            <span className="suite__bar">
              <span
                className={`suite__fill suite__fill--${row.kind}`}
                style={{ width: `${(row.count / total) * 100}%` }}
              />
            </span>
            <span className="suite__count mono">{row.count}</span>
          </div>
        ))}
      </div>

      <div className="suite__legend">
        {Object.entries(kindLabel).map(([kind, label]) => (
          <span className="suite__legend-item" key={kind}>
            <span className={`suite__kind suite__kind--${kind}`} />
            {label}
          </span>
        ))}
      </div>
    </section>
  );
}
