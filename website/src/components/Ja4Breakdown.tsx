import { useMemo, useState } from "react";
import { handshakes } from "../data/handshakes";
import { fmt, useMessages } from "../i18n";

// One JA4, taken apart. Its three underscores divide the string into what the
// server can fingerprint: a coarse type letter, the cipher and extension counts,
// and two hash prefixes — one over the ciphers and extensions, one over the
// signature algorithms and SNI.

const EXAMPLES = ["chrome158", "firefox160", "ios_safari26", "android_okhttp13", "go1.26"];

export function Ja4Breakdown() {
  const { t } = useMessages();
  const j = t.ja4;
  const [name, setName] = useState("chrome158");
  const record = useMemo(
    () => handshakes.find((handshake) => handshake.name === name && handshake.ja4),
    [name],
  );

  if (!record) return null;

  const [a, b, c] = record.ja4.split("_");
  const version = a.slice(1, 3);
  const sni = a.slice(3, 4);
  const ciphers = Number(a.slice(4, 6));
  const extensions = Number(a.slice(6, 8));
  const alpn = a.slice(8);

  const parts = [
    {
      value: a,
      label: j.parts.a.label,
      note: fmt(j.parts.a.note, {
        letter: (j.letters as Record<string, string>)[a[0]] ?? a[0],
        version: version === "13" ? "1.3" : version === "12" ? "1.2" : "1.0",
      }),
      detail: [
        { k: j.parts.a.sni, v: sni === "d" ? j.parts.a.sniYes : j.parts.a.sniNo },
        { k: j.parts.a.ciphers, v: String(ciphers) },
        { k: j.parts.a.extensions, v: String(extensions) },
        { k: j.parts.a.alpn, v: alpn || j.parts.a.alpnNone },
      ],
    },
    {
      value: b,
      label: j.parts.b.label,
      note: j.parts.b.note,
      detail: [
        {
          k: j.parts.b.source,
          v: Boolean(record.ja4r) ? j.parts.b.sourceRaw : j.parts.b.sourceNone,
        },
        { k: j.parts.b.fields, v: j.parts.b.fieldsValue },
      ],
    },
    {
      value: c,
      label: j.parts.c.label,
      note: j.parts.c.note,
      detail: [{ k: j.parts.c.fields, v: j.parts.c.fieldsValue }],
    },
  ];

  return (
    <section className="section ja4">
      <div className="section__head">
        <span className="section__kicker">{j.kicker}</span>
        <h2 className="section__title">{j.title}</h2>
        <p className="section__lede">{j.lede}</p>
      </div>

      <div className="ja4__switch">
        {EXAMPLES.map((example) => (
          <button
            key={example}
            type="button"
            className={`ja4__pick${example === name ? " is-on" : ""}`}
            onClick={() => setName(example)}
          >
            {example}
          </button>
        ))}
      </div>

      <div className="ja4__string mono" aria-label={`JA4 ${record.ja4}`}>
        {parts.map((part, index) => (
          <span key={part.label} className={`ja4__seg ja4__seg--${index}`}>
            {part.value}
            {index < parts.length - 1 ? <span className="ja4__sep">_</span> : null}
          </span>
        ))}
      </div>

      <div className="ja4__parts">
        {parts.map((part, index) => (
          <div className={`ja4__part ja4__part--${index}`} key={part.label}>
            <div className="ja4__part-head">
              <span className="ja4__part-label">{part.label}</span>
              <span className="ja4__part-value mono">{part.value}</span>
            </div>
            <p className="ja4__note">{part.note}</p>
            {part.detail.length > 0 ? (
              <ul className="ja4__detail">
                {part.detail.map((row) => (
                  <li key={row.k}>
                    <span>{row.k}</span>
                    <span className="mono">{row.v}</span>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        ))}
      </div>

      {record.ja4r ? (
        <div className="ja4__raw">
          <span className="ja4__raw-label">{j.rawLabel}</span>
          <span className="mono ja4__raw-value">{record.ja4r.split("_").slice(1, 3).join("_")}</span>
        </div>
      ) : null}
    </section>
  );
}
