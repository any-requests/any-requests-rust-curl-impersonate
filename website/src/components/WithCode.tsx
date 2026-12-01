import { Fragment } from "react";
import type { ReactNode } from "react";

// Sentences from the bundle that name a path, an identifier or a page inline.
// The bundle stays plain text — a translator should not have to write JSX —
// and these helpers mark the named span instead. The bundle's `{where}`
// placeholder says what text belongs there.

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Wraps every occurrence of `mark` in a `<code>`. */
export function WithCode({ text, mark }: { text: string; mark: string | string[] }): ReactNode {
  const marks = Array.isArray(mark) ? mark : [mark];
  if (marks.length === 0) return text;
  const pattern = new RegExp(`(${marks.map(escapeRegExp).join("|")})`);
  return text.split(pattern).map((piece, index) =>
    marks.includes(piece) ? (
      <code key={`${piece}-${index}`} className="mono">
        {piece}
      </code>
    ) : (
      piece
    ),
  );
}

/** One `<code>` occurrence; the rest of the sentence is text. */
export function WithInlineCode({ text, mark }: { text: string; mark: string }): ReactNode {
  const at = text.indexOf(mark);
  if (at < 0) return text;
  return (
    <>
      {text.slice(0, at)}
      <code className="mono">{mark}</code>
      {text.slice(at + mark.length)}
    </>
  );
}



/**
 * A bundle sentence with `{slot}` placeholders, each rendered as `<code>` with
 * the value the page supplies. A translation only moves the slot.
 */
export function WithSlots({
  text,
  slots,
}: {
  text: string;
  slots: Record<string, string>;
}): ReactNode {
  const names = Object.keys(slots);
  const pattern = new RegExp(`(${names.map((name) => `\\{${escapeRegExp(name)}\\}`).join("|")})`, "g");
  return text.split(pattern).map((piece, index) => {
    const name = piece.startsWith("{") && piece.endsWith("}") ? piece.slice(1, -1) : "";
    return name && slots[name] ? (
      <code key={index} className="mono">
        {slots[name]}
      </code>
    ) : (
      piece
    );
  });
}

/** Like `WithSlots`, but each slot is a node (a link, say) rather than text. */
export function DocSlots({
  text,
  slots,
}: {
  text: string;
  slots: Record<string, ReactNode>;
}): ReactNode {
  const pattern = new RegExp(
    `(${Object.keys(slots).map((name) => `\\{${escapeRegExp(name)}\\}`).join("|")})`,
    "g",
  );
  return text.split(pattern).map((piece, index) => {
    const name = piece.startsWith("{") && piece.endsWith("}") ? piece.slice(1, -1) : "";
    return name && slots[name] ? (
      <Fragment key={index}>{slots[name]}</Fragment>
    ) : (
      piece
    );
  });
}
