import { Link } from "react-router-dom";
import { AreaMark } from "../components/icons";
import { CodeBlock, Comment } from "../components/CodeBlock";
import { echoRuns, segments, verdict } from "../data/echo";
import { DocSlots } from "../components/WithCode";
import { fmt, useMessages } from "../i18n";

// The page that answers "how do you know it works?" with the actual runs: each
// record impersonated, echoed back by tls.peet.ws, compared field by field with
// the capture it came from.

export function VerificationPage() {
  const { t, list } = useMessages();
  const v = t.verify;
  const identical = echoRuns.filter((run) => verdict(run) === "identical").length;

  return (
    <>
      <section className="hero hero--compact">
        <div className="hero__eyebrow">{v.eyebrow}</div>
        <h1 className="hero__title">
          {v.titleTop}
          <br />
          {v.title.pre}
          <b>{v.title.bold}</b>
          {v.title.post}
        </h1>
        <p className="hero__lede">
          {fmt(v.lede, { runs: echoRuns.length, identical })}
        </p>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="evidence" />
          {v.round.kicker}
        </span>
        <h2 className="section__title">{v.round.title}</h2>
        <div className="verify__list">
          {echoRuns.map((run) => {
            const state = verdict(run);
            const info = v.verdicts[state];
            return (
              <article className="verify__row" key={run.name}>
                <div className="verify__head">
                  <span className="verify__name mono">{run.name}</span>
                  <span className={`verify__badge verify__badge--${info.tone}`}>{info.label}</span>
                  <span className="verify__http mono">
                    {run.status} · {run.httpVersion}
                  </span>
                </div>
                <div className="verify__segments">
                  {segments(run).map((part, index) => (
                    <span
                      key={`${run.name}-${index}`}
                      className={`verify__seg${part.same ? " is-same" : ""}`}
                      title={fmt(v.captureTooltip, { capture: part.capture, echo: part.echo })}
                    >
                      <span className="verify__seg-label">
                        {index === 0 ? v.segments.proto : index === 1 ? v.segments.ciphers : v.segments.sigalgs}
                      </span>
                      <span className="mono">{part.same ? part.capture : part.echo}</span>
                      {part.same ? null : (
                        <span className="verify__seg-was mono">
                          {fmt(v.was, { value: part.capture })}
                        </span>
                      )}
                    </span>
                  ))}
                </div>
                <div className="verify__meta">
                  <span>
                    {fmt(v.extensions, {
                      capture: run.captureExtensions,
                      echo: run.echoExtensions,
                    })}
                  </span>
                  {run.missing.length > 0 ? (
                    <span className="verify__missing">
                      {fmt(v.missing, { list: list(run.missing) })}
                    </span>
                  ) : null}
                  {run.extra.length > 0 ? (
                    <span className="verify__missing">
                      {fmt(v.extra, { list: list(run.extra) })}
                    </span>
                  ) : null}
                  <span>{info.note}</span>
                </div>
              </article>
            );
          })}
        </div>
        <p className="verify__conclusion">{v.conclusion}</p>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="audit" />
          {v.how.kicker}
        </span>
        <h2 className="section__title">{v.how.title}</h2>
        <CodeBlock>
          <Comment>{v.how.comments.run}</Comment>
          {"cargo build --release --example echo\n"}
          {"target/release/examples/echo chrome160 https://tls.peet.ws/api/all\n\n"}
          <Comment>{v.how.comments.compare}</Comment>
          {"python3 -I tools/compare_echo.py tools/capture/raw goal-evidence/echo-latest chrome\n"}
        </CodeBlock>
        <p className="section__lede" style={{ marginTop: 22 }}>
          <DocSlots
            text={v.how.lede}
            slots={{
              library: <Link to="/library">{v.how.libraryLink}</Link>,
              limits: <Link to="/limits">{v.how.limitsLink}</Link>,
            }}
          />
        </p>
      </section>
    </>
  );
}
