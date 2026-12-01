import { CodeBlock, Comment, Str } from "../components/CodeBlock";
import { WithCode } from "../components/WithCode";
import { totals } from "../data/library";
import { FingerprintLeak } from "../components/FingerprintLeak";
import { Ja4Breakdown } from "../components/Ja4Breakdown";
import { fmt, useMessages } from "../i18n";

// The page the site exists for: what problem the library removes.

export function ProblemPage() {
  const { t } = useMessages();
  const p = t.problem;

  return (
    <>
      <section className="hero hero--compact">
        <div className="hero__eyebrow">{p.eyebrow}</div>
        <h1 className="hero__title">
          {p.titleTop}
          <br />
          {p.title.pre}
          <b>{p.title.bold}</b>
          {p.title.post}
        </h1>
        <p className="hero__lede">{p.lede}</p>
      </section>

      <section className="section">
        <span className="section__kicker">{p.one.kicker}</span>
        <h2 className="section__title">{p.one.title}</h2>
        <p className="section__lede">{p.one.lede}</p>
        <div className="compare">
          <div className="compare__col compare__col--bad">
            <div className="compare__title">{p.one.compare.badTitle}</div>
            {p.one.compare.rows.map(([bad]) => (
              <div className="compare__row" key={bad}>
                {bad}
              </div>
            ))}
            <div className="compare__verdict">{p.one.compare.badVerdict}</div>
          </div>
          <div className="compare__col compare__col--good">
            <div className="compare__title">{p.one.compare.goodTitle}</div>
            {p.one.compare.rows.map(([, good]) => (
              <div className="compare__row" key={good}>
                {good}
              </div>
            ))}
            <div className="compare__verdict">{p.one.compare.goodVerdict}</div>
          </div>
        </div>
      </section>

      <FingerprintLeak />

      <section className="section">
        <span className="section__kicker">{p.two.kicker}</span>
        <h2 className="section__title">{p.two.title}</h2>
        <p className="section__lede">{p.two.lede}</p>
        <div className="fact-list">
          {p.two.facts.map((fact, index) => (
            <div className="fact" key={fact.text}>
              <span className="fact__num">
                {fmt(fact.n, { records: totals.records, android: totals.android, presets: totals.presets })}
              </span>
              <span className="fact__text">
                {index === 0 ? <WithCode text={fact.text} mark="tools/capture/raw/" /> : fact.text}
              </span>
            </div>
          ))}
        </div>
      </section>

      <Ja4Breakdown />

      <section className="section">
        <span className="section__kicker">{p.three.kicker}</span>
        <h2 className="section__title">{p.three.title}</h2>
        <p className="section__lede">{p.three.lede}</p>
        <CodeBlock>
          <Comment>{p.three.comments.preset}</Comment>
          {"let client = Client::new(Profile::find("}
          <Str>"chrome150"</Str>
          {").unwrap())?;"}
          <Comment>{p.three.known}</Comment>
          {"\n"}
          <Comment>{p.three.comments.h3}</Comment>
          {"let endpoint = client.http3_endpoint()?;\nlet response = endpoint.get(addr, host, "}
          <Str>"/"</Str>
          {").await?;\n\n"}
          <Comment>{p.three.comments.pseudo}</Comment>
          {"assert!(client.prepared().pseudo_order().is_none());\n"}
        </CodeBlock>
      </section>

      <section className="section">
        <span className="section__kicker">{p.four.kicker}</span>
        <h2 className="section__title">{p.four.title}</h2>
        <p className="section__lede">{p.four.lede}</p>
        <div className="fact-list">
          {p.four.facts.map((fact) => (
            <div className="fact" key={fact.text}>
              <span className="fact__num">
                {fmt(fact.n, { families: totals.families, aliases: totals.aliases })}
              </span>
              <span className="fact__text">{fact.text}</span>
            </div>
          ))}
        </div>
        <CodeBlock>
          <Comment>{p.four.comment}</Comment>
          {"register_provider(JsonProvider::from_path("}
          <Str>"team-records.json"</Str>
          {"));\nlet client = Client::new(Profile::find("}
          <Str>"our-internal-app"</Str>
          {")?)?;\n"}
        </CodeBlock>
      </section>

      <section className="section">
        <span className="section__kicker">{p.conclusion.kicker}</span>
        <h2 className="section__title">{p.conclusion.title}</h2>
        <ul className="plain-list">
          {p.conclusion.items.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </section>
    </>
  );
}
