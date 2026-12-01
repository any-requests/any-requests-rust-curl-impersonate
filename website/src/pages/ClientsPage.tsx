import { Link } from "react-router-dom";
import { FAMILY_PAGES, recordsOf } from "../data/families";
import { familyIcon } from "../components/icons";
import { fillLink, fmt, fmtCount, useMessages } from "../i18n";

// The directory of client families. The header menu offers the same entries in
// one slot; this page is where a reader lands when they want the whole picture
// rather than one family's records.

// The count comes from the data, but a headline reads better as a word than
// starting a line with a digit: Chinese uses its numerals up to ten, English
// spells the number (`fmtCount`).
export function ClientsPage() {
  const { t, lang } = useMessages();
  const c = t.clients;

  return (
    <>
      <section className="hero hero--compact">
        <div className="hero__eyebrow">{c.eyebrow}</div>
        <h1 className="hero__title">
          {fmtCount(lang, c.titleLine1, { count: FAMILY_PAGES.length })}
          <br />
          {c.title.pre}
          <b>{c.title.bold}</b>
          {c.title.post}
        </h1>
        <p className="hero__lede">{c.lede}</p>
      </section>

      <section className="section">
        <span className="section__kicker">{c.browse.kicker}</span>
        <h2 className="section__title">{c.browse.title}</h2>
        <div className="client-card-grid">
          {FAMILY_PAGES.map((page) => {
            const text = t.data.families[page.key as keyof typeof t.data.families];
            const all = recordsOf(page);
            const exact = all.filter((record) => record.fidelity === "exact").length;
            const close = all.filter((record) => record.fidelity !== "exact").length;
            // One record per distinct client, so the card shows the range
            // (Chrome / Edge / Brave, or NSURLSession / SwiftNIO / Safari) rather
            // than three versions of the same program.
            const seen = new Set<string>();
            const sample: string[] = [];
            for (const record of all) {
              if (seen.has(record.client)) continue;
              seen.add(record.client);
              sample.push(record.name);
              if (sample.length === 3) break;
            }

            return (
              <Link key={page.key} to={page.path} className="client-card">
                <div className="client-card__head">
                  <span className="client-card__icon">{familyIcon(page.members[0])}</span>
                  <span className="client-card__nav">{text.nav}</span>
                  <span className="client-card__count">{fmt(c.card.count, { n: all.length })}</span>
                </div>
                <span className="client-card__title">{text.title}</span>
                <span className="client-card__body">{text.lede}</span>
                {sample.length > 0 ? (
                  <span className="client-card__sample">
                    {sample.map((name) => (
                      <span className="client-card__sample-name mono" key={name}>
                        {name}
                      </span>
                    ))}
                  </span>
                ) : null}
                <span className="client-card__foot">
                  {close === 0
                    ? fmt(c.card.allExact, { n: all.length })
                    : fmt(c.card.mixed, { exact, close })}
                  {page.members.length > 1 ? fmt(c.card.shared, { n: page.members.length }) : ""}
                </span>
              </Link>
            );
          })}
        </div>
      </section>

      <section className="section">
        <span className="section__kicker">{c.how.kicker}</span>
        <h2 className="section__title">{c.how.title}</h2>
        <p className="section__lede">
          {fillLink(c.how.lede, c.how.libraryLink, "/library")}
        </p>
      </section>
    </>
  );
}
