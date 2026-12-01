import { Tag } from "antd";
import type { Fidelity } from "../data/library";
import { useMessages } from "../i18n";

// Fidelity says how closely the record reproduces its capture: exact means
// every cipher, extension, signature algorithm and the HTTP/2 or quic
// parameters match; close means something a build cannot send was dropped and
// the record names what.

// The short tag text stays in English on both languages: exact / close /
// partial are the vocabulary the crate itself uses in its deviations output,
// so translating them would disconnect the page from the JSON. Only the
// tooltip is localised.
export function FidelityTag({ value }: { value: Fidelity }) {
  const t = useMessages().t.fidelity.tags;
  const entry =
    value === "exact" || value === "close" || value === "partial"
      ? { text: value, hint: t[value].hint }
      : { text: value || "—", hint: t.unmarked };
  return (
    <Tag
      bordered={false}
      title={entry.hint}
      style={
        value === "exact"
          ? { background: "#e8efe9", color: "#3f7d5a" }
          : value === "close"
            ? { background: "#f3e4dc", color: "#8f4a30" }
            : undefined
      }
    >
      {entry.text}
    </Tag>
  );
}
