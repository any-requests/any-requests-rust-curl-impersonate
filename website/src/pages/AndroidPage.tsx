import { CodeBlock, Comment, Str } from "../components/CodeBlock";
import { AndroidLibraries } from "../components/AndroidLibraries";
import { HelloExplorer } from "../components/HelloExplorer";
import { androidFidelity, androidRecordCount } from "../data/library";
import { FeatureCoverage } from "../components/FeatureCoverage";
import { HandshakeAnatomy } from "../components/HandshakeAnatomy";
import { handshakeFor } from "../data/handshakes";
import { fmt, useMessages } from "../i18n";

// The Android page: what makes the platform's TLS stacks hard to pin down, how
// each record was checked, and every built-in Android record. The prose lives
// in the bundle; this file only lays it out and carries the real numbers.

export function AndroidPage() {
  const { t } = useMessages();
  const a = t.android;

  return (
    <>
      <section className="hero hero--compact">
        <div className="hero__eyebrow">{a.eyebrow}</div>
        <h1 className="hero__title">
          {a.titleTop}
          <br />
          {a.title.pre}
          <b>{a.title.bold}</b>
          {a.title.post}
        </h1>
        <p className="hero__lede">
          {fmt(a.lede, {
            records: androidRecordCount,
            exact: androidFidelity.exact,
            close: androidFidelity.close,
          })}
        </p>
      </section>

      <section className="section">
        <span className="section__kicker">{a.issues.kicker}</span>
        <h2 className="section__title">{a.issues.title}</h2>
        <div className="issue-grid">
          {a.issues.items.map(([title, body]) => (
            <div className="issue-card" key={title}>
              <div className="issue-card__title">{title}</div>
              <div className="issue-card__body">{body}</div>
            </div>
          ))}
        </div>
      </section>

      <section className="section">
        <span className="section__kicker">{a.methods.kicker}</span>
        <h2 className="section__title">{a.methods.title}</h2>
        <div className="issue-grid">
          {a.methods.items.map(([title, body]) => (
            <div className="issue-card" key={title}>
              <div className="issue-card__title">{title}</div>
              <div className="issue-card__body">{body}</div>
            </div>
          ))}
        </div>
      </section>

      <HelloExplorer />

      <HandshakeAnatomy
        picks={[
          { key: "android_webview125", label: a.picks.webview },
          { key: "android_conscrypt13", label: a.picks.conscrypt },
          { key: "android_okhttp13", label: a.picks.okhttp },
          { key: "android_cronet119", label: a.picks.cronet },
        ].filter((pick) => handshakeFor(pick.key))}
        kicker={a.anatomy.kicker}
        title={a.anatomy.title}
        lede={a.anatomy.lede}
      />

      <FeatureCoverage members={["android", "okhttp"]} />

      <AndroidLibraries />

      <section className="section">
        <span className="section__kicker">{a.choose.kicker}</span>
        <h2 className="section__title">{a.choose.title}</h2>
        <CodeBlock>
          <Comment>{a.choose.comment}</Comment>
          {"Client::new(Profile::find("}
          <Str>"android_conscrypt13"</Str>
          {").unwrap())?;"}
          <Comment>{a.choose.exists}</Comment>
          {"\n"}
          <Comment>{a.choose.okhttpComment}</Comment>
          {"Profile::find("}
          <Str>"android_okhttp8"</Str>
          {");    "}
          <Comment>{a.choose.v8}</Comment>
          {"Profile::find("}
          <Str>"android_okhttp13"</Str>
          {");   "}
          <Comment>{a.choose.v13}</Comment>
          {"Profile::find("}
          <Str>"android10"</Str>
          {");          "}
          <Comment>{a.choose.alias}</Comment>
          {"\n"}
          <Comment>{a.choose.stacks}</Comment>
          {"Profile::find("}
          <Str>"android_webview125"</Str>
          {");\nProfile::find("}
          <Str>"android_cronet119"</Str>
          {");\n"}</CodeBlock>
      </section>
    </>
  );
}
