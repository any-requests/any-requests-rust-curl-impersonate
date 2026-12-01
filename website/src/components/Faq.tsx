import { useState } from "react";
import { PlusOutlined, MinusOutlined } from "@ant-design/icons";
import { Link } from "react-router-dom";
import { totals } from "../data/library";
import { handshakeTotals } from "../data/handshakes";
import { fmt, useMessages } from "../i18n";

// The questions a reader has after the pitch, answered where they are asked.
// Each answer points at the page that holds the full version; the answer text
// lives in the bundle, and the optional `link` names the phrase inside it that
// should be a link to `to`.

export function Faq() {
  const { t } = useMessages();
  const [open, setOpen] = useState<number | null>(0);

  const values = {
    records: totals.records,
    ciphers: handshakeTotals.ciphers,
    extensions: handshakeTotals.extensions,
  };
  const ITEMS = t.faq.items.map((item) => ({
    ...item,
    q: fmt(item.q, values),
    answer: fmt(item.a, values),
  }));

  return (
    <section className="section faq">
      <div className="section__head">
        <span className="section__kicker">{t.faq.kicker}</span>
        <h2 className="section__title">{t.faq.title}</h2>
      </div>
      <div className="faq__list">
        {ITEMS.map((item, index) => {
          const expanded = open === index;
          return (
            <div className={`faq__item${expanded ? " is-open" : ""}`} key={item.q}>
              <button
                type="button"
                className="faq__q"
                aria-expanded={expanded}
                aria-controls={`faq-answer-${index}`}
                onClick={() => setOpen(expanded ? null : index)}
              >
                <span>{item.q}</span>
                {expanded ? <MinusOutlined /> : <PlusOutlined />}
              </button>
              {expanded ? (
                <div className="faq__a" id={`faq-answer-${index}`}>
                  {item.link && item.to ? (
                    (<LinkedAnswer text={item.answer} mark={item.link} to={item.to} />)
                  ) : (
                    item.answer
                  )}
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
    </section>
  );
}

/** The answer with the `mark` phrase turned into a link; the rest is text. */
function LinkedAnswer({ text, mark, to }: { text: string; mark: string; to: string }) {
  const at = text.indexOf(mark);
  if (at < 0) return text;
  return (
    <>
      {text.slice(0, at)}
      <Link to={to}>{mark}</Link>
      {text.slice(at + mark.length)}
    </>
  );
}
