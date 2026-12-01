import { useState } from "react";
import { records } from "../data/library";
import { FidelityTag } from "./FidelityTag";
import { familyLabel, familySummary } from "../data/library";
import { fmt, useMessages } from "../i18n";

// Where the exact / close / partial split falls, family by family. The numbers
// are counted from the library at render time, so they follow the records.

const LEVELS = ["exact", "close", "partial"] as const;
type Level = (typeof LEVELS)[number];

export function FidelityBreakdown() {
  const { t } = useMessages();
  const f = t.library.fidelity;
  const LEVEL_LABEL = f.levels as Record<Level, string>;
  const [level, setLevel] = useState<Level | null>(null);

  const rows = familySummary.map((family) => {
    const list = records.filter((record) => record.family === family.key);
    const counts = {
      exact: list.filter((record) => record.fidelity === "exact").length,
      close: list.filter((record) => record.fidelity === "close").length,
      partial: list.filter((record) => record.fidelity === "partial").length,
    };
    return { family, total: list.length, counts };
  });

  const shown = level ? rows.filter((row) => row.counts[level] > 0) : rows;
  // A selected level redraws each bar as that level alone, on the same scale,
  // so the comparison is between families rather than inside one bar.
  const widthOf = (row: (typeof rows)[number]) =>
    level ? row.counts[level] : row.total;
  const max = Math.max(...shown.map(widthOf), 1);

  return (
    <section className="section">
      <div className="section__head">
        <span className="section__kicker">{f.kicker}</span>
        <h2 className="section__title">{f.title}</h2>
        <p className="section__lede">{f.lede}</p>
      </div>

      <div className="fab__legend">
        <button
          type="button"
          className={`fab__legend-item${level === null ? " is-on" : ""}`}
          onClick={() => setLevel(null)}
        >
          {fmt(f.all, { n: records.length })}
        </button>
        {LEVELS.map((entry) => (
          <button
            key={entry}
            type="button"
            className={`fab__legend-item fab__legend-item--${entry}${level === entry ? " is-on" : ""}`}
            onClick={() => setLevel(entry)}
          >
            <FidelityTag value={entry} />
            {fmt(f.entry, {
              label: LEVEL_LABEL[entry],
              n: records.filter((record) => record.fidelity === entry).length,
            })}
          </button>
        ))}
      </div>

      <div className="fab__rows">
        {shown.map((row) => (
          <div className="fab__row" key={row.family.key}>
            <span className="fab__name">{familyLabel(t, row.family.key)}</span>
            <span className="fab__bar" style={{ width: `${(widthOf(row) / max) * 100}%` }}>
              {(level ? [level] : LEVELS).map((entry) =>
                row.counts[entry] > 0 ? (
                  <span
                    key={entry}
                    className={`fab__seg fab__seg--${entry}`}
                    style={{ flexGrow: row.counts[entry] }}
                    title={fmt(f.tooltip, { label: LEVEL_LABEL[entry], n: row.counts[entry] })}
                  />
                ) : null,
              )}
            </span>
            <span className="fab__count">{widthOf(row)}</span>
          </div>
        ))}
      </div>
    </section>
  );
}
