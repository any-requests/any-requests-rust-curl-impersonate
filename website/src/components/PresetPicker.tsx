import { useMemo, useState } from "react";
import { Segmented } from "antd";
import { Link } from "react-router-dom";
import { handshakes } from "../data/handshakes";
import { useMessages } from "../i18n";

// "Which name should I pass to Profile::find?" answered by the kind of target
// rather than by an alphabetical list. Each answer is a record the library
// actually ships, and clicking through lands on the family page that owns it.

const FAMILY_OF: Record<string, "browser" | "runtime" | "mobile"> = {
  chrome: "browser",
  firefox: "browser",
  safari: "browser",
  edge: "browser",
  brave: "browser",
  opera: "browser",
  "360": "browser",
  qq: "browser",
  android: "mobile",
  okhttp: "mobile",
  ios: "mobile",
  go: "runtime",
  python: "runtime",
  node: "runtime",
  php: "runtime",
  java: "runtime",
  dotnet: "runtime",
  ruby: "runtime",
  curl: "runtime",
  wget: "runtime",
  openssl: "runtime",
  rust: "runtime",
  perl: "runtime",
  erlang: "runtime",
  bun: "runtime",
  deno: "runtime",
  dart: "runtime",
  cloudflare: "runtime",
};

const H3_PRESETS = ["chrome145", "chrome146", "chrome150", "firefox147"];

export function PresetPicker() {
  const { t } = useMessages();
  const p = t.usage.picker;
  type Scenario = keyof typeof p.scenarios;
  const [scenario, setScenario] = useState<Scenario>("browser");
  const scenarios = (Object.keys(p.scenarios) as (keyof typeof p.scenarios)[]).map((value) => ({
    value,
    label: p.scenarios[value],
  }));

  const picks = useMemo(() => {
    if (scenario === "h3") {
      return handshakes.filter((handshake) => handshake.http3).slice(0, 6);
    }
    const inGroup = handshakes.filter((handshake) => FAMILY_OF[handshake.family] === scenario);
    // Walk the families in turn instead of sorting by name: the mobile group
    // is mostly Android, and a plain sort would fill every card with it and
    // hide that iOS has records too. Within a family, exact comes first.
    const byFamily = new Map<string, typeof inGroup>();
    for (const handshake of inGroup) {
      const list = byFamily.get(handshake.family) ?? [];
      list.push(handshake);
      byFamily.set(handshake.family, list);
    }
    for (const list of byFamily.values()) {
      list.sort((a, b) => {
        const byFidelity = Number(a.fidelity !== "exact") - Number(b.fidelity !== "exact");
        return byFidelity !== 0 ? byFidelity : b.version.localeCompare(a.version, undefined, { numeric: true });
      });
    }
    const out: typeof inGroup = [];
    const limit = 8;
    let row = 0;
    while (out.length < limit) {
      let added = false;
      for (const list of byFamily.values()) {
        if (out.length >= limit) break;
        if (row < list.length) {
          out.push(list[row]);
          added = true;
        }
      }
      if (!added || row > 4) break;
      row += 1;
    }
    return out;
  }, [scenario]);

  return (
    <section className="section picker">
      <div className="section__head">
        <span className="section__kicker">{p.kicker}</span>
        <h2 className="section__title">{p.title}</h2>
        <p className="section__lede">{p.advice[scenario]}</p>
      </div>

      <Segmented
        className="picker__switch"
        value={scenario}
        onChange={(value) => setScenario(String(value) as Scenario)}
        options={scenarios}
      />

      {scenario === "h3" ? (
        <div className="picker__presets">
          <span className="picker__presets-label">{p.presetsNote}</span>
          <div className="anatomy__tags">
            {H3_PRESETS.map((preset) => (
              <span className="anatomy__tag anatomy__tag--mono" key={preset}>
                {preset}
              </span>
            ))}
          </div>
        </div>
      ) : null}

      {picks.length === 0 ? (
        <p className="anatomy__aside">{p.empty}</p>
      ) : (
        <div className="picker__grid">
          {picks.map((pick) => (
            <Link key={pick.name} to={`/${pick.family}`} className="picker__card">
              <span className="picker__name mono">{pick.name}</span>
              <span className="picker__client">{pick.client}</span>
              <span className="picker__meta">
                {pick.version || "—"}
                {pick.http3 ? p.hasH3 : ""}
                {pick.fidelity !== "exact" ? ` · ${pick.fidelity}` : ""}
              </span>
            </Link>
          ))}
        </div>
      )}
    </section>
  );
}
