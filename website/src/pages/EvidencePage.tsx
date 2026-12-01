import { AreaMark } from "../components/icons";
import { CodeBlock, Comment } from "../components/CodeBlock";
import { records, totals } from "../data/library";
import { DeviationList } from "../components/DeviationList";
import { fillLink, fmt, useMessages } from "../i18n";

// What makes the records trustworthy: the audit, the fidelity vocabulary, and
// the limits stated plainly. The claim sentences live in the bundle; the
// page supplies the counts they name.

export function EvidencePage() {
  const { t } = useMessages();
  const e = t.evidence;
  const exact = records.filter((r) => r.fidelity === "exact").length;
  const close = records.filter((r) => r.fidelity === "close").length;
  const partial = records.filter((r) => r.fidelity === "partial").length;

  return (
    <>
      <section className="hero hero--compact">
        <div className="hero__eyebrow">{e.eyebrow}</div>
        <h1 className="hero__title">
          {e.titleLine1}
          <br />
          {e.title.pre}
          <b>{e.title.bold}</b>
          {e.title.post}
        </h1>
        <p className="hero__lede">{e.lede}</p>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="audit" />
          {e.claims.kicker}
        </span>
        <h2 className="section__title">{e.claims.title}</h2>
        <div className="issue-grid">
          {e.claims.items.map(([title, body]) => (
            <div className="issue-card" key={title}>
              <div className="issue-card__title">{title}</div>
              <div className="issue-card__body">
                {fmt(body, { records: totals.records, android: totals.android })}
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="evidence" />
          {e.result.kicker}
        </span>
        <h2 className="section__title">{e.result.title}</h2>
        <CodeBlock>
          <Comment>{"$ python3 -I tools/audit_provenance.py\n"}</Comment>
          {"233 base records, 0 problems\n202 stored JA4s recomputed from their capture,\n233 records checked against their capture\n31 records came from a local socket, not a server\n"}
        </CodeBlock>
        <div className="fact-list" style={{ marginTop: 22 }}>
          <div className="fact">
            <span className="fact__num">{exact}</span>
            <span className="fact__text">{e.result.exact}</span>
          </div>
          <div className="fact">
            <span className="fact__num">{close}</span>
            <span className="fact__text">{e.result.close}</span>
          </div>
          <div className="fact">
            <span className="fact__num">{partial}</span>
            <span className="fact__text">{e.result.partial}</span>
          </div>
        </div>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="audit" />
          {e.deviations.kicker}
        </span>
        <h2 className="section__title">{e.deviations.title}</h2>
        <p className="section__lede">{e.deviations.lede}</p>
        <DeviationList />
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="limits" />
          {e.limits.kicker}
        </span>
        <h2 className="section__title">{e.limits.title}</h2>
        <ul className="plain-list">
          {e.limits.items.map((limit) => (
            <li key={limit}>{limit}</li>
          ))}
        </ul>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="evidence" />
          {e.live.kicker}
        </span>
        <h2 className="section__title">{e.live.title}</h2>
        <p className="section__lede">{fillLink(e.live.lede, e.live.link, "/verification")}</p>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="evidence" />
          {e.where.kicker}
        </span>
        <h2 className="section__title">{e.where.title}</h2>
        <CodeBlock>
          <Comment>{e.where.comments.raw}</Comment>
          <Comment>{e.where.comments.goal}</Comment>
          <Comment>{e.where.comments.matrix}</Comment>
          <Comment>{e.where.comments.matrixNote}</Comment>
          {""}
        </CodeBlock>
      </section>
    </>
  );
}
