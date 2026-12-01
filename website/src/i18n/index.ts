// The site's import surface: `../i18n` gives the provider, hooks and helpers.
//
// This module holds no JSX itself. React and the router are loaded through
// the modules below, which keeps a plain `.ts` here: the data modules import
// this path for types, and a `.tsx` index would put JSX into their graph.

export * from "./messages";
export { LanguageProvider, useLanguage, useMessages, fillLink } from "./provider";
