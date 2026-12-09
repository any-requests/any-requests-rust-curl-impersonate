import { Link } from "react-router-dom";
import { CodeBlock, Comment } from "../components/CodeBlock";
import { AreaMark } from "../components/icons";
import { records } from "../data/library";
import { WithCode } from "../components/WithCode";
import { Fragment } from "react";
import type { ReactNode } from "react";
import { fillLink, fmt, useMessages } from "../i18n";

// The honest edge of the library: what BoringSSL cannot put on the wire, and
// what the crate does about it. Everything here is from README's "Fields the
// transport cannot send" and "BoringSSL patches" sections. The rows are data:
// a field, a kind, a state key and a note; the words are the bundle's.

/** Splits a bundle sentence at its `{slot}` names and fills each with a node. */
function splitSlots(template: string, slots: Record<string, ReactNode>): ReactNode {
  const names = Object.keys(slots);
  const pattern = new RegExp(`(${names.map((name) => `\\{${name}\\}`).join("|")})`, "g");
  return template.split(pattern).map((piece, index) => {
    const name = piece.startsWith("{") && piece.endsWith("}") ? piece.slice(1, -1) : "";
    if (name && slots[name]) {
      return <Fragment key={index}>{slots[name]}</Fragment>;
    }
    return piece;
  });
}

const STATE_CLASS: Record<string, string> = {
  ok: "limits__state--ok",
  grease: "limits__state--part",
  no: "limits__state--no",
  resume: "limits__state--part",
  out: "limits__state--no",
  none: "limits__state--part",
};

export function LimitsPage() {
  const { t } = useMessages();
  const l = t.limits;
  const README = "https://github.com/any-requests/any-requests-rust-curl-impersonate#boringssl-patches-a-fingerprint-identical-to-the-real-browser";
  const ZH_README = "https://any-requests.github.io/any-requests-rust-curl-impersonate/README.zh-CN.md";

  // The patch paragraph names two commands, a hash and two documents inline;
  // the bundle supplies the prose and the `{slot}` names, this fills them.
  const patchSentence = () => {
    const slots: Record<string, ReactNode> = {
      echo: <span className="mono">echo chrome160</span>,
      tls: <span className="mono">t13d1518h2_8daaf6152771_4980c97edce0</span>,
      readme: (
        <a href={README} target="_blank" rel="noreferrer noopener">
          README
        </a>
      ),
      zh: (
        <a href={ZH_README} target="_blank" rel="noreferrer noopener">
          {l.patch.zhReadme}
        </a>
      ),
    };
    return splitSlots(l.patch.lede, slots);
  };

  return (
    <>
      <section className="hero hero--compact">
        <div className="hero__eyebrow">{l.eyebrow}</div>
        <h1 className="hero__title">
          {l.titleTop}
          <br />
          {l.title.pre}
          <b>{l.title.bold}</b>
          {l.title.post}
        </h1>
        <p className="hero__lede">{l.lede}</p>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="limits" />
          {l.table.kicker}
        </span>
        <h2 className="section__title">{l.table.title}</h2>
        <p className="section__lede">
          <WithCode text={l.table.lede} mark="scripts/boringssl/chrome4832.patch" />
        </p>
        <div className="limits__table-wrap">
          <table className="limits__table">
            <thead>
              <tr>
                <th>{l.table.headers.field}</th>
                <th>{l.table.headers.kind}</th>
                <th>{l.table.headers.state}</th>
                <th>{l.table.headers.body}</th>
              </tr>
            </thead>
            <tbody>
              {l.table.rows.map(([field, kind, state, body]) => (
                <tr key={field}>
                  <td className="mono">{field}</td>
                  <td>{kind}</td>
                  <td>
                    <span className={`limits__state ${STATE_CLASS[state] ?? ""}`}>
                      {l.table.states[state as keyof typeof l.table.states] ?? state}
                    </span>
                  </td>
                  <td className="limits__body">
                    <WithCode
                      text={body}
                      mark={[
                        "SSL_CTX_set_server_padding_request",
                        "scripts/boringssl/chrome4832.patch",
                        "pre_shared_key",
                        "HEADERS",
                      ]}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="audit" />
          {l.patch.kicker}
        </span>
        <h2 className="section__title">{l.patch.title}</h2>
        <CodeBlock>
          <Comment>{l.patch.comments.build}</Comment>
          {"cargo build --release --example echo\n"}
          {"target/release/examples/echo chrome160 https://tls.peet.ws/api/all\n\n"}
          <Comment>{l.patch.comments.nopatch}</Comment>
          {"eval \"$(scripts/boringssl/build.sh --env)\"\n"}
        </CodeBlock>
        <p className="section__lede" style={{ marginTop: 22 }}>
          {patchSentence()}
        </p>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="evidence" />
          {l.reflected.kicker}
        </span>
        <h2 className="section__title">{l.reflected.title}</h2>
        <p className="section__lede">
          {fillLink(
            fmt(l.reflected.lede, {
              n: records.filter((record) => record.deviations.length > 0).length,
            }),
            l.reflected.evidenceLink,
            "/evidence",
          )}
        </p>
        <div className="hero__actions">
          <Link className="cta" to="/evidence">
            {l.reflected.evidenceCta}
          </Link>
          <Link className="cta cta--ghost" to="/library">
            {l.reflected.libraryCta}
          </Link>
        </div>
      </section>
    </>
  );
}
