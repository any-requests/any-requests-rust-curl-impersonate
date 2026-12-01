import { useMemo } from "react";
import { records } from "../data/library";
import { useMessages } from "../i18n";

// Where each record came from: which OS ran the client, and for mobile, which
// TLS library inside it shaped the hello. Both are read off the record fields,
// so the split moves when the library does.

const LIBRARY_LABEL: Record<string, string> = {
  conscrypt: "Conscrypt",
  webkit: "WebKit",
  cfnetwork: "CFNetwork",
  webview: "WebView",
  cronet: "Cronet",
  "webkit-macos": "WebKit (macOS)",
  webkitgtk: "WebKitGTK",
  swiftnio: "SwiftNIO",
};

export function PlatformSplit() {
  const { t } = useMessages();
  const p = t.platformSplit;
  const platforms = useMemo(() => {
    const counts = new Map<string, number>();
    for (const record of records) {
      const key = record.platform || "other";
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([key, count]) => ({
        key,
        count,
        label: (p.names as Record<string, string>)[key] ?? key,
      }))
      .sort((a, b) => b.count - a.count);
  }, [p]);

  const libraries = useMemo(() => {
    const counts = new Map<string, number>();
    for (const record of records) {
      if (!record.library) continue;
      counts.set(record.library, (counts.get(record.library) ?? 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([key, count]) => ({ key, count, label: LIBRARY_LABEL[key] ?? key }))
      .sort((a, b) => b.count - a.count);
  }, [p]);

  const total = records.length;

  return (
    <section className="section">
      <div className="section__head">
        <span className="section__kicker">{p.kicker}</span>
        <h2 className="section__title">{p.title}</h2>
        <p className="section__lede">{p.lede}</p>
      </div>

      <div className="split__grid">
        <div className="split__col">
          <div className="split__title">{p.platform}</div>
          {' '}
          {platforms.map((entry) => (
            <div className="split__row" key={entry.key}>
              <span className="split__label">{entry.label}</span>
              <span className="split__bar">
                <span className="split__fill" style={{ width: `${(entry.count / total) * 100}%` }} />
              </span>
              <span className="split__count mono">{entry.count}</span>
            </div>
          ))}
        </div>
        <div className="split__col">
          <div className="split__title">{p.libraries}</div>
          {libraries.map((entry) => (
            <div className="split__row" key={entry.key}>
              <span className="split__label">{entry.label}</span>
              <span className="split__bar">
                <span
                  className="split__fill split__fill--alt"
                  style={{ width: `${(entry.count / Math.max(...libraries.map((l) => l.count))) * 100}%` }}
                />
              </span>
              <span className="split__count mono">{entry.count}</span>
            </div>
          ))}
          {libraries.length === 0 ? <p className="split__empty">{p.noLib}</p> : null}
        </div>
      </div>
    </section>
  );
}
