import type { Messages } from "../i18n";

// What a family's ClientHello is recognisable by. One entry per family owner;
// the page shows three, which is what a reader can hold.
//
// These are facts about the TLS stacks, not about the records: they explain
// why two families with the same version number still differ. The text lives
// in the language bundles under `data.traits`.

export interface Trait {
  title: string;
  body: string;
}

/** The first member family that has traits; the page key is one of them. */
export function traitsFor(t: Messages, members: string[]): Trait[] {
  const traits = t.data.traits as Record<string, Trait[] | undefined>;
  for (const member of members) {
    const found = traits[member];
    if (found) return found;
  }
  return [];
}
