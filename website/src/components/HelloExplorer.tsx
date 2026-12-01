import { useMemo, useState } from "react";
import { Segmented, Typography } from "antd";
import { records } from "../data/library";
import type { FingerprintRecord } from "../data/library";
import { useMessages } from "../i18n";

// A ClientHello the visitor can change. JA4's a-segment is a count of ciphers
// and extensions, so switching those two currencies redraws the fingerprint in
// front of them: the bars change length and the hash changes with it.

const MONO_SAMPLE = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256";

interface Variant {
  key: string;
  why: string;
  record: FingerprintRecord;
}

function pick(name: string): FingerprintRecord | undefined {
  return records.find((record) => record.name === name);
}

const KEYS = [
  "android_webview125",
  "android_conscrypt13",
  "android_okhttp13",
  "android_okhttp5",
  "android_cronet76",
];

function segment(ja4: string, index: number): string {
  return ja4.split("_")[index] ?? "";
}

/** The a-segment reads t, version, d/i, cipher count, extension count, ALPN. */
function aParts(ja4: string) {
  const a = segment(ja4, 0);
  return {
    version: a.slice(1, 3),
    sni: a.slice(3, 4),
    ciphers: Number(a.slice(4, 6)),
    extensions: Number(a.slice(6, 8)),
    alpn: a.slice(8),
  };
}

export function HelloExplorer() {
  const { t } = useMessages();
  const h = t.hello;

  const candidates = KEYS.map((key) => ({
    key,
    why: (h.why as Record<string, string>)[key] ?? "",
    record: pick(key),
  }));
  const VARIANTS = candidates.filter((variant): variant is Variant => Boolean(variant.record));

  const labels = h.labels as Record<string, string>;
  const [selected, setSelected] = useState<string>(VARIANTS[0]?.key ?? "");
  const variant = VARIANTS.find((item) => item.key === selected) ?? VARIANTS[0];

  const shape = useMemo(() => aParts(variant.record.ja4), [variant]);

  const maxCiphers = Math.max(...VARIANTS.map((item) => aParts(item.record.ja4).ciphers));
  const maxExtensions = Math.max(...VARIANTS.map((item) => aParts(item.record.ja4).extensions));

  return (
    <section className="section hello-explorer" id="hello">
      <div className="section__head">
        <span className="section__kicker">{h.kicker}</span>
        <h2 className="section__title">{h.title}</h2>
        <Typography.Paragraph className="section__lede">{h.lede}</Typography.Paragraph>
      </div>

      <Segmented
        className="hello-explorer__switch"
        value={selected}
        onChange={(value) => setSelected(String(value))}
        options={VARIANTS.map((item) => ({ label: labels[item.key] ?? item.key, value: item.key }))}
      />

      <div className="hello-explorer__body">
        <div className="hello-explorer__why">{variant.why}</div>

        <div className="hello-explorer__ja4">
          <span className="hello-explorer__ja4-a">{segment(variant.record.ja4, 0)}</span>
          <span className="hello-explorer__sep">_</span>
          <span>{segment(variant.record.ja4, 1)}</span>
          <span className="hello-explorer__sep">_</span>
          <span>{segment(variant.record.ja4, 2)}</span>
        </div>

        <div className="hello-explorer__bars">
          <div className="bar-row">
            <span className="bar-row__label">{h.suites}</span>
            <span className="bar-track">
              <span
                className="bar-fill"
                style={{ width: `${(shape.ciphers / maxCiphers) * 100}%` }}
              />
            </span>
            <span className="bar-row__value">{shape.ciphers}</span>
          </div>
          <div className="bar-row">
            <span className="bar-row__label">{h.extensions}</span>
            <span className="bar-track">
              <span
                className="bar-fill bar-fill--ext"
                style={{ width: `${(shape.extensions / maxExtensions) * 100}%` }}
              />
            </span>
            <span className="bar-row__value">{shape.extensions}</span>
          </div>
          <div className="hello-explorer__facts">
            <span>{shape.version === "13" ? h.tls13 : h.tls12}</span>
            <span>{shape.sni === "d" ? h.sniYes : h.sniNo}</span>
            <span>{h.alpn.replace("{value}", shape.alpn || "00")}</span>
          </div>
        </div>
      </div>

      <div className="hello-explorer__sample">
        <span className="hello-explorer__sample-label">{h.sampleLabel}</span>
        <span className="mono">{MONO_SAMPLE}</span>
      </div>
    </section>
  );
}
