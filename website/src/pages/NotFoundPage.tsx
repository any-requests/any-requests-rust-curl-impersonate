import { Link } from "react-router-dom";
import { FAMILY_PAGES } from "../data/families";
import { familyIcon } from "../components/icons";
import { fmtCount, useMessages } from "../i18n";

// A route nobody wrote. Rather than an apology, it offers the two things a
// visitor is most likely looking for: the client families and the library.

export function NotFoundPage() {
  const { t, lang } = useMessages();
  const n = t.notFound;

  return (
    <>
      <section className="hero hero--compact">
        <div className="hero__eyebrow">{n.eyebrow}</div>
        <h1 className="hero__title">
          {n.titleLine1}
          <br />
          {n.title.pre}
          <b>{n.title.bold}</b>
          {n.title.post}
        </h1>
        <p className="hero__lede">{n.lede}</p>
        <div className="hero__actions">
          <Link className="cta" to="/">
            {n.home}
          </Link>
          <Link className="cta cta--ghost" to="/library">
            {n.library}
          </Link>
        </div>
      </section>

      <section className="section">
        <span className="section__kicker">{n.browse.kicker}</span>
        <h2 className="section__title">
          {fmtCount(lang, n.browse.title, { count: FAMILY_PAGES.length })}
        </h2>
        <div className="client-menu__grid notfound__families">
          {FAMILY_PAGES.map((page) => {
            const text = t.data.families[page.key as keyof typeof t.data.families];
            return (
              <Link key={page.key} to={page.path} className="client-menu__item">
                <span className="client-menu__icon">{familyIcon(page.members[0])}</span>
                <span className="client-menu__text">
                  <span className="client-menu__label">{text.nav}</span>
                  <span className="client-menu__count">{text.title}</span>
                </span>
              </Link>
            );
          })}
        </div>
      </section>
    </>
  );
}
