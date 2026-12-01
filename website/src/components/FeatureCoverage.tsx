import { handshakes } from "../data/handshakes";
import { familySummary } from "../data/library";
import { fmt, useMessages } from "../i18n";

// What the records of one page actually enable, counted rather than claimed.
// A feature the family never sends (GREASE in Firefox, ALPS in Safari) is worth
// knowing before someone picks a record expecting it.

const FEATURES = [
  "grease",
  "echGrease",
  "alps",
  "permuteExtensions",
  "certCompression",
  "http2",
] as const;

/** Which member families a page owns, from the family summary keys. */
export function FeatureCoverage({ members }: { members: string[] }) {
  const { t } = useMessages();
  const bundle = t.coverage;
  const records = handshakes.filter((handshake) => members.includes(handshake.family));
  if (records.length === 0) return null;

  return (
    <section className="section">
      <div className="section__head">
        <span className="section__kicker">{bundle.kicker}</span>
        <h2 className="section__title">{bundle.title}</h2>
        <p className="section__lede">{fmt(bundle.lede, { n: records.length })}</p>
      </div>
      <div className="coverage__grid">
        {FEATURES.map((key) => {
          const [label, why] = bundle.features[key];
          const on = records.filter((record) => {
            const value = record[key];
            if (typeof value === "boolean") return value;
            if (Array.isArray(value)) return value.length > 0;
            return value !== null;
          }).length;
          const ratio = on / records.length;
          return (
            <div className="coverage__item" key={key}>
              <div className="coverage__head">
                <span className="coverage__label">{label}</span>
                <span className="coverage__count mono">
                  {on} / {records.length}
                </span>
              </div>
              <span className="coverage__bar">
                <span
                  className={`coverage__fill${ratio === 0 ? " coverage__fill--zero" : ""}`}
                  style={{ width: `${Math.max(ratio * 100, ratio === 0 ? 2 : 6)}%` }}
                />
              </span>
              <span className="coverage__why">{why}</span>
            </div>
          );
        })}
      </div>
      <p className="coverage__note">
        {fmt(bundle.note, { families: familySummary.length })}
      </p>
    </section>
  );
}
