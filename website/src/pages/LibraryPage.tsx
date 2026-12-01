import { familyLabel, familySummary, totals } from "../data/library";
import { CodeBlock, Comment, Str } from "../components/CodeBlock";
import { LibraryExplorer } from "../components/LibraryExplorer";
import { FidelityBreakdown } from "../components/FidelityBreakdown";
import { SuiteFrequency } from "../components/SuiteFrequency";
import { PlatformSplit } from "../components/PlatformSplit";
import { familyIcon } from "../components/icons";
import { fmt, useMessages } from "../i18n";

export function LibraryPage() {
  const { t } = useMessages();
  const l = t.library;
  const maxFamily = familySummary[0]?.count ?? 1;

  return (
    <>
      <section className="hero hero--compact">
        <div className="hero__eyebrow">{l.eyebrow}</div>
        <h1 className="hero__title">
          {fmt(l.titleLine1, { records: totals.records })}
          <br />
          {l.title.pre}
          <b>{l.title.bold}</b>
          {l.title.post}
        </h1>
        <p className="hero__lede">{fmt(l.lede, { aliases: totals.aliases })}</p>
      </section>

      <LibraryExplorer />

      <section className="section">
        <span className="section__kicker">{l.coverage.kicker}</span>
        <h2 className="section__title">{l.coverage.title}</h2>
        <p className="section__lede">{fmt(l.coverage.lede, { families: totals.families })}</p>
        <div className="family-grid">
          {familySummary.map((family) => (
            <div className="family-tile" key={family.key}>
              <div className="family-tile__head">
                <span className="family-tile__icon" style={{ color: family.tint }}>
                  {familyIcon(family.key)}
                </span>
                <span className="family-tile__name">{familyLabel(t, family.key)}</span>
              </div>
              <div className="family-tile__count">{fmt(l.coverage.tileCount, { n: family.count })}</div>
              <div
                className="family-tile__bar"
                style={{
                  background: family.tint,
                  width: `${Math.max(18, (family.count / maxFamily) * 100)}%`,
                }}
              />
            </div>
          ))}
        </div>
      </section>

      <FidelityBreakdown />

      <SuiteFrequency />

      <PlatformSplit />

      <section className="section">
        <span className="section__kicker">{l.usage.kicker}</span>
        <h2 className="section__title">{l.usage.title}</h2>
        <CodeBlock>
          {"let client = Client::new(Profile::find("}
          <Str>"go1.26"</Str>
          {").unwrap())?;"}
          <Comment>{l.usage.exists}</Comment>
          {"\n"}
          <Comment>{l.usage.commentChange}</Comment>
          {"Profile::find("}
          <Str>"python3.12_requests"</Str>
          {");\n"}
          {"Profile::find("}
          <Str>"node22_http2"</Str>
          {");\n\n"}
          <Comment>{l.usage.commentHeaders}</Comment>
          {"let response = client.get("}
          <Str>"https://api.example.com"</Str>
          {")?.header("}
          <Str>"accept"</Str>
          {", "}
          <Str>"application/json"</Str>
          {").send().await?;\n"}
        </CodeBlock>
      </section>

    </>
  );
}
