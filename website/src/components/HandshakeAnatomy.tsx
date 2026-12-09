import { useMemo, useState } from "react";
import { Segmented } from "antd";
import type { Handshake } from "../data/handshakes";
import { cipherKind, handshakeFor } from "../data/handshakes";
import { extensionLabel } from "../data/extensions";
import { familyIcon } from "./icons";
import { FileSearchOutlined } from "@ant-design/icons";
import { fmt, useMessages } from "../i18n";
import { DocSlots } from "./WithCode";

// One ClientHello, laid out the way a server reads it. Switching the record
// redraws every part of it: the cipher list shortens or grows, the extension
// order moves, key shares appear or not. Nothing is illustrative — each pane
// reads straight from the capture the record names.

/** A labelled fact: a boolean renders as on/off, a string verbatim. */
function fact(label: string, value: string | boolean, a: ReturnType<typeof useMessages>): {
  label: string;
  on: boolean | null;
  text: string;
} {
  if (typeof value === "boolean") {
    return { label, on: value, text: value ? a.t.anatomy.facts.on : a.t.anatomy.facts.off };
  }
  return { label, on: null, text: value };
}

export interface AnatomyPick {
  key: string;
  label: string;
}

// The family pages pass their own records; the client directory uses the
// six-family set so a reader can compare across stacks in one place.
export function HandshakeAnatomy({
  picks,
  initial,
  kicker,
  title,
  lede,
}: {
  picks?: AnatomyPick[];
  initial?: string;
  kicker?: string;
  title?: string;
  lede?: string;
} = {}) {
  const bundle = useMessages();
  const t = bundle.t;
  const a = t.anatomy;
  const DEFAULT_PICKS: AnatomyPick[] = [
    { key: "chrome158", label: "Chrome 158" },
    { key: "firefox160", label: "Firefox 160" },
    { key: "ios_safari26", label: "iOS Safari 26" },
    { key: "android_okhttp13", label: "OkHttp 4.12" },
    { key: "go1.26", label: "Go 1.26" },
    { key: "python3.12_requests", label: "Python requests" },
  ];
  const chosen = picks ?? DEFAULT_PICKS;
  const available = useMemo(
    () => chosen.filter((pick) => handshakeFor(pick.key)),
    [chosen],
  );
  const [selected, setSelected] = useState(initial ?? available[0]?.key ?? "");
  // Once the panel is showing the props' first pick, it follows the props
  // when they change: navigating from /chrome to /runtimes keeps the same
  // component mounted, and a stale selection would show Chrome's hello under
  // a runtimes heading.
  const record: Handshake | undefined =
    handshakeFor(selected) && available.some((pick) => pick.key === selected)
      ? handshakeFor(selected)
      : handshakeFor(available[0]?.key ?? "");

  const [copied, setCopied] = useState(false);

  if (!record || available.length === 0) return null;

  // The record names the capture it was read from:
  // "tls.peet.ws capture, tools/capture/raw/chrome158.json".
  const sourcePath = record.source.match(/tools\/capture\/raw\/[^\s,]+/)?.[0] ?? "";

  const facts = [
    fact(a.facts.grease, record.grease, bundle),
    fact(a.facts.echGrease, record.echGrease, bundle),
    fact(a.facts.alps, record.alps, bundle),
    fact(a.facts.permute, record.permuteExtensions, bundle),
    fact(
      a.facts.certCompression,
      record.certCompression.length ? record.certCompression.join(" / ") : false,
      bundle,
    ),
    fact(a.facts.delegated, record.delegatedCredentials > 0, bundle),
  ];

  const copyOrder = async () => {
    try {
      await navigator.clipboard.writeText(record.extensionOrder.join("-"));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // A blocked clipboard leaves the value on screen, which is enough.
    }
  };

  return (
    <section className="section anatomy" id="anatomy">
      <div className="section__head">
        <span className="section__kicker">{kicker}</span>
        <h2 className="section__title">{title}</h2>
        <p className="section__lede anatomy__lede">{lede}</p>
      </div>

      {available.length > 1 ? (
        <Segmented
          className="anatomy__switch"
          value={selected}
          onChange={(value) => setSelected(String(value))}
          options={available.map((pick) => ({ label: pick.label, value: pick.key }))}
        />
      ) : null}

      <div className="anatomy__record">
        <span className="anatomy__icon">{familyIcon(record.family)}</span>
        <div className="anatomy__record-text">
          <span className="anatomy__record-name mono">{record.name}</span>
          <span className="anatomy__record-meta">
            {record.client}
            {record.version ? ` · ${record.version}` : ""} · {record.platform}
          </span>
        </div>
        <button type="button" className="anatomy__copy" onClick={copyOrder}>
          {copied ? t.code.copiedOrder : t.code.copyOrder}
        </button>
      </div>
      {sourcePath ? (
        <a
          className="anatomy__source"
          href={`https://github.com/any-requests/any-requests-rust-curl-impersonate/blob/main/${sourcePath}`}
          target="_blank"
          rel="noreferrer noopener"
        >
          <FileSearchOutlined />
          {a.source} <span className="mono">{sourcePath}</span>
          {record.ja4 ? <span className="anatomy__source-ja4 mono">JA4 {record.ja4}</span> : null}
        </a>
      ) : null}

      <div className="anatomy__grid">
        <div className="anatomy__pane anatomy__pane--ciphers">
          <div className="anatomy__pane-head">
            <span>{a.panes.ciphers}</span>
            <span className="anatomy__count">{record.ciphers.length}</span>
          </div>
          <div
            className="anatomy__strip"
            role="img"
            aria-label={fmt(a.legendAria, { n: record.ciphers.length })}
          >
            {record.ciphers.map((suite, index) => (
              <span
                key={`${suite}-${index}`}
                className={`anatomy__cell anatomy__cell--${cipherKind(suite)}`}
                title={suite}
              />
            ))}
          </div>
          <div className="anatomy__legend">
            {(Object.entries(a.cipherKinds) as [string, string][]).map(([kind, label]) => (
              <span className="anatomy__legend-item" key={kind}>
                <span className={`anatomy__cell anatomy__cell--${kind}`} />
                {label}
              </span>
            ))}
          </div>
          <div className="anatomy__mono-block mono">
            {record.ciphers.map((suite, index) => (
              <span key={`${suite}-line`} className="anatomy__mono-line">
                <span className="anatomy__mono-index">{index + 1}</span>
                {suite}
              </span>
            ))}
          </div>
        </div>

        <div className="anatomy__pane">
          <div className="anatomy__pane-head">
            <span>{a.panes.extensions}</span>
            <span className="anatomy__count">{record.extensionOrder.length}</span>
          </div>
          <ol className="anatomy__exts">
            {record.extensionOrder.map((id, index) => {
              const info = extensionLabel(t, id);
              return (
                <li className="anatomy__ext" key={`${id}-${index}`}>
                  <span className="anatomy__ext-pos">{index + 1}</span>
                  <span className="anatomy__ext-id mono">{id}</span>
                  <span className="anatomy__ext-name">{info.name}</span>
                </li>
              );
            })}
          </ol>
          {record.permuteExtensions ? (
            <p className="anatomy__aside">{a.permuteNote}</p>
          ) : null}
        </div>

        <div className="anatomy__pane">
          <div className="anatomy__pane-head">
            <span>{a.panes.groups}</span>
          </div>
          <div className="anatomy__tags">
            {record.curves.map((curve) => {
              const shared = record.keyShares.includes(curve);
              return (
                <span
                  className={`anatomy__tag${shared ? " anatomy__tag--shared" : ""}`}
                  key={curve}
                  title={shared ? a.titleHintShared : a.titleHintDeclared}
                >
                  {curve}
                </span>
              );
            })}
          </div>
          <p className="anatomy__aside">{a.sharedNote}</p>

          <div className="anatomy__pane-head anatomy__pane-head--spaced">
            <span>{a.panes.sigalgs}</span>
            <span className="anatomy__count">{record.sigalgs.length}</span>
          </div>
          <div className="anatomy__tags">
            {record.sigalgs.map((alg) => (
              <span className="anatomy__tag anatomy__tag--mono" key={alg}>
                {alg}
              </span>
            ))}
          </div>
        </div>

        <div className="anatomy__pane">
          <div className="anatomy__pane-head">
            <span>{a.panes.switches}</span>
            {record.deviations.length > 0 ? (
              <span className="anatomy__count">{record.fidelity}</span>
            ) : null}
          </div>
          <ul className="anatomy__facts">
            <li>
              <span>{a.facts.version}</span>
              <span className="mono">
                TLS {record.minVersion} – {record.maxVersion}
              </span>
            </li>
            <li>
              <span>{a.facts.alpn}</span>
              <span className="mono">{record.alpn.join(", ") || a.facts.noAlpn}</span>
            </li>
            {facts.map((entry) => (
              <li key={entry.label}>
                <span>{entry.label}</span>
                {"on" in entry && entry.on !== null ? (
                  <span className={`anatomy__flag${entry.on ? " anatomy__flag--on" : ""}`}>
                    {entry.text}
                  </span>
                ) : (
                  <span className="mono">{entry.text}</span>
                )}
              </li>
            ))}
          </ul>

          {record.deviations.length > 0 ? (
            <div className="anatomy__deviation">
              <span className="anatomy__deviation-label">{a.deviationLabel}</span>
              <ul>
                {record.deviations.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
              <span className="anatomy__deviation-foot">
                {fmt(a.deviationFoot, {
                  fidelity: record.fidelity === "close" ? " close" : " partial",
                })}
              </span>
            </div>
          ) : null}

          <div className="anatomy__pane-head anatomy__pane-head--spaced">
            <span>{a.panes.h2}</span>
          </div>
          {record.http2 ? (
            <>
              <div className="anatomy__tags">
                {record.http2.settings.map((setting) => (
                  <span className="anatomy__tag anatomy__tag--mono" key={setting.id}>
                    {setting.id}:{setting.value}
                  </span>
                ))}
              </div>
              <p className="anatomy__aside">
                {record.http2.windowUpdate !== null ? (
                  <DocSlots
                    text={a.h2Pseudo}
                    slots={{
                      order: <span className="mono">{record.http2.pseudoOrder}</span>,
                      window: <span className="mono">{record.http2.windowUpdate}</span>,
                    }}
                  />
                ) : (
                  <DocSlots
                    text={a.h2PseudoNoWindow}
                    slots={{ order: <span className="mono">{record.http2.pseudoOrder}</span> }}
                  />
                )}
              </p>
            </>
          ) : (
            <p className="anatomy__aside">{a.h2Missing}</p>
          )}
        </div>
      </div>
    </section>
  );
}
