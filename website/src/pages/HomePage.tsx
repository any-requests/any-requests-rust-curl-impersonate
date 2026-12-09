import { Link } from "react-router-dom";
import { CodeBlock, Comment, Str } from "../components/CodeBlock";
import { totals } from "../data/library";
import { FAMILY_PAGES } from "../data/families";
import { familyIcon } from "../components/icons";
import { Reveal } from "../components/Reveal";
import { HandshakeAnatomy } from "../components/HandshakeAnatomy";
import { Faq } from "../components/Faq";
import { fmt, useMessages } from "../i18n";

// The landing page: what this is, the problem it removes, and where to read
// next. Details live on their own pages.

const REPO = "https://github.com/any-requests/any-requests-rust-curl-impersonate";
const RELEASES = `${REPO}/releases`;
const LATEST_VERSION = "v0.2.0";

export function HomePage() {
  const { t } = useMessages();
  const h = t.home;
  const routes = h.routes;

  const ROUTES = [
    { to: "/problem", ...routes.problem },
    { to: "/clients", ...routes.clients },
    { to: "/library", ...routes.library },
    { to: "/usage", ...routes.usage },
    { to: "/evidence", ...routes.evidence },
    { to: "/limits", ...routes.limits },
  ];

  return (
    <>
      <section className="hero">
        <div className="hero__eyebrow">{h.eyebrow}</div>
        <h1 className="hero__title">
          {h.titleTop}
          <br />
          {h.title.pre}
          <b>{h.title.bold}</b>
          {h.title.post}
        </h1>
        <p className="hero__lede">{h.lede}</p>
        <div className="hero__stats">
          <div>
            <div className="stat__value">{totals.records}</div>
            <div className="stat__label">{h.stats.records}</div>
          </div>
          <div>
            <div className="stat__value">{totals.presets}</div>
            <div className="stat__label">{h.stats.presets}</div>
          </div>
          <div>
            <div className="stat__value">{totals.families}</div>
            <div className="stat__label">{h.stats.families}</div>
          </div>
          <div>
            <div className="stat__value">{totals.exact}</div>
            <div className="stat__label">{h.stats.exact}</div>
          </div>
          <div>
            <div className="stat__value">9</div>
            <div className="stat__label">{h.stats.platforms}</div>
          </div>
          <div>
            <div className="stat__value">17</div>
            <div className="stat__label">{h.stats.abi}</div>
          </div>
        </div>
        <div className="hero__actions">
          <Link className="cta" to="/usage">
            {h.start}
          </Link>
          <a className="cta cta--ghost" href={RELEASES} target="_blank" rel="noreferrer noopener">
            {h.downloads}
          </a>
        </div>
        <p className="hero__install">{fmt(h.install, { version: LATEST_VERSION })}</p>
        <CodeBlock>
          <Comment>{h.installCode.git}</Comment>
          {"any-requests-rust-curl-impersonate = { git = "}
          <Str>{`"${REPO}"`}</Str>
          {" }\n\n"}
          <Comment>{h.installCode.abi}</Comment>
          <Str>{RELEASES}</Str>
          {"\n"}
        </CodeBlock>
      </section>

      <Reveal>
        <section className="section">
          <span className="section__kicker">{h.presets.kicker}</span>
          <h2 className="section__title">{h.presets.title}</h2>
          <CodeBlock>
            <Comment>{h.presets.browserComment}</Comment>
            {"let profile = Profile::find("}
            <Str>"chrome150"</Str>
            {").unwrap();"}
            <Comment>{h.presets.known}</Comment>
            {"let client = Client::new(profile)?;\nlet response = client.get("}
            <Str>"https://example.com"</Str>
            {").send().await?;\n\n"}
            <Comment>{h.presets.recordsComment}</Comment>
            {"let client = Client::new(Profile::find("}
            <Str>"android_okhttp13"</Str>
            {").unwrap())?;"}
            <Comment>{h.presets.exists}</Comment>
            {"let client = Client::new(Profile::find("}
            <Str>"python"</Str>
            {").unwrap())?;"}
            <Comment>{h.presets.aliasNote}</Comment>
          </CodeBlock>
        </section>
      </Reveal>

      <Reveal>
        <section className="section">
          <span className="section__kicker">{h.abi.kicker}</span>
          <h2 className="section__title">{h.abi.title}</h2>
          <p className="section__lede">{h.abi.lede}</p>
          <div className="lang-grid">
            {h.abi.langs.map(([lang, how]) => (
              <div className="lang-card" key={lang}>
                <span className="lang-card__name">{lang}</span>
                <span className="lang-card__how">{how}</span>
              </div>
            ))}
          </div>
          <p className="section__lede">
            {h.abi.tail}{" "}
            {(() => {
              const [before, after = ""] = h.abi.fullTable.split("{link}");
              return (
                <>
                  {before}
                  <Link className="inline-link" to="/usage">
                    {h.abi.usageLink}
                  </Link>
                  {after}
                </>
              );
            })()}
          </p>
        </section>
      </Reveal>

      <Reveal>
        <HandshakeAnatomy
          kicker={h.anatomy.kicker}
          title={h.anatomy.title}
          lede={h.anatomy.lede}
        />
      </Reveal>

      <Reveal delay={90}>
        <section className="section">
          <span className="section__kicker">{h.clients.kicker}</span>
          <h2 className="section__title">{h.clients.title}</h2>
          <p className="section__lede">{h.clients.lede}</p>
          <div className="support-grid">
            {FAMILY_PAGES.map((page) => {
              const text = t.data.families[page.key as keyof typeof t.data.families];
              return (
                <Link key={page.key} to={page.path} className="support-card">
                  <span className="support-card__icon">{familyIcon(page.members[0])}</span>
                  <span className="support-card__title">{text.nav}</span>
                  <span className="support-card__body">{text.lede}</span>
                </Link>
              );
            })}
          </div>
        </section>
      </Reveal>

      <Reveal>
        <Faq />
      </Reveal>

      <Reveal delay={90}>
        <section className="section">
          <span className="section__kicker">{h.more.kicker}</span>
          <h2 className="section__title">{h.more.title}</h2>
          <div className="route-grid">
            {ROUTES.map((route) => (
              <Link className="route-card" key={route.to} to={route.to}>
                <span className="route-card__kicker">{route.kicker}</span>
                <span className="route-card__title">
                  {fmt(route.title, { records: totals.records })}
                </span>
                <span className="route-card__body">{route.body}</span>
              </Link>
            ))}
          </div>
        </section>
      </Reveal>
    </>
  );
}
