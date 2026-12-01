import { useState } from "react";
import { Segmented } from "antd";
import { handshakeFor } from "../data/handshakes";
import { extensionLabel } from "../data/extensions";
import { fmt, useMessages } from "../i18n";

// The page's central claim, made switchable: a request that only changes its
// User-Agent still sends its own ClientHello, and this panel shows exactly
// which fields give it away.

// The "before" side is not invented: it is the Go record the library ships,
// which sends the short OpenSSL-era list with no GREASE, ECH or ALPS. Any
// client that only swaps its User-Agent looks like this on the wire.
const plain = handshakeFor("go1.26");
const PLAIN = {
  ciphers: plain?.ciphers.length ?? 13,
  extensions: plain?.extensionOrder.length ?? 10,
};

export function FingerprintLeak() {
  const { t } = useMessages();
  const l = t.leak;
  const [mode, setMode] = useState("ua");
  const chrome = handshakeFor("chrome158");
  const full = mode === "full";

  const compare = [
    { label: l.rows.cipherCount, plain: PLAIN.ciphers, target: chrome?.ciphers.length ?? PLAIN.ciphers },
    { label: l.rows.curves, plain: plain?.curves.length ?? 5, target: chrome?.curves.length ?? 5 },
    {
      label: l.rows.extCount,
      plain: PLAIN.extensions,
      target: chrome?.extensionOrder.length ?? PLAIN.extensions,
    },
    { label: l.rows.grease, plain: false, target: chrome?.grease ?? false },
    { label: l.rows.echGrease, plain: false, target: chrome?.echGrease ?? false },
    { label: l.rows.alps, plain: false, target: chrome?.alps ?? false },
    { label: l.rows.permute, plain: false, target: chrome?.permuteExtensions ?? false },
  ];

  return (
    <section className="section leak" id="leak">
      <div className="section__head">
        <span className="section__kicker">{l.kicker}</span>
        <h2 className="section__title">{l.title}</h2>
        <p className="section__lede">{l.lede}</p>
      </div>

      <Segmented
        className="leak__switch"
        value={mode}
        onChange={(value) => setMode(String(value))}
        options={[
          { value: "ua", label: l.modes.ua },
          { value: "full", label: l.modes.full },
        ]}
      />

      <div className="leak__body">
        <div className="leak__col">
          <div className="leak__col-head">
            <span>{l.yours}</span>
            <span className="mono">requests::get(url)</span>
          </div>
          <ul className="leak__facts">
            <li>
              <span>{l.ua}</span>
              <span className={`mono${full ? " leak__ok" : " leak__bad"}`}>
                {full ? "Chrome/158.0.8127.18" : "chrome/1.0"}
              </span>
            </li>
            <li>
              <span>{l.ciphers}</span>
              <span className={`mono${full ? " leak__ok" : " leak__bad"}`}>
                {fmt(l.countOne, { n: full && chrome ? chrome.ciphers.length : PLAIN.ciphers })}
              </span>
            </li>
            <li>
              <span>{l.extensions}</span>
              <span className={`mono${full ? " leak__ok" : " leak__bad"}`}>
                {fmt(full && chrome ? l.extMatch : l.extPlain, {
                  n: full && chrome ? chrome.extensionOrder.length : PLAIN.extensions,
                })}
              </span>
            </li>
          </ul>
        </div>

        <div className="leak__col">
          <div className="leak__col-head">
            <span>{l.server}</span>
            <span className="mono">JA4 / JA3 / Akamai</span>
          </div>
          <ul className="leak__compare">
            {compare.map((row) => (
              <li key={row.label}>
                <span className="leak__compare-label">{row.label}</span>
                <span className={`leak__compare-value${full ? " leak__ok" : " leak__bad"}`}>
                  {typeof row.plain === "boolean" ? (row.plain ? l.on : l.off) : row.plain}
                </span>
                <span className="leak__arrow">→</span>
                <span className={`leak__compare-value${full ? " leak__ok" : ""}`}>
                  {typeof row.target === "boolean" ? (row.target ? l.on : l.off) : row.target}
                </span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {full && chrome ? (
        <div className="leak__reveal">
          <span className="leak__reveal-label">{l.reveal}</span>
          <div className="anatomy__tags">
            {chrome.extensionOrder
              .filter((id) => ["4832", "51764", "65037", "17613", "17513", "41", "27", "28"].includes(id))
              .map((id) => (
                <span className="anatomy__tag anatomy__tag--mono" key={id}>
                  {id} {extensionLabel(t, id).name}
                </span>
              ))}
          </div>
        </div>
      ) : (
        <p className="leak__note">{l.note}</p>
      )}
    </section>
  );
}


