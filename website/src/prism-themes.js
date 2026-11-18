// Code colours for the docs, in the site's palette: warm neutrals, the ember
// accent for keywords, muted green strings, blue functions. Backgrounds come
// from custom.css (surface-2 in light mode, the near-black band in dark).
const theme = (c) => ({
  plain: { color: c.fg, backgroundColor: c.bg },
  styles: [
    { types: ["comment", "prolog", "doctype", "cdata"], style: { color: c.comment, fontStyle: "italic" } },
    { types: ["punctuation", "operator"], style: { color: c.punct } },
    { types: ["keyword", "builtin", "important", "atrule", "selector"], style: { color: c.keyword } },
    { types: ["string", "char", "attr-value", "inserted", "regex", "url"], style: { color: c.string } },
    { types: ["number", "boolean", "constant", "symbol"], style: { color: c.number } },
    { types: ["function", "class-name", "maybe-class-name"], style: { color: c.fn } },
    { types: ["tag", "property", "attr-name", "key", "variable", "parameter"], style: { color: c.prop } },
    { types: ["deleted"], style: { color: c.keyword } },
  ],
});

module.exports = {
  light: theme({
    bg: "#f7f6f4",
    fg: "#2b2724",
    comment: "#8a837d",
    punct: "#6b645e",
    keyword: "#c2410c",
    string: "#2f7a4f",
    number: "#9a5b00",
    fn: "#2563a8",
    prop: "#7c3f8c",
  }),
  dark: theme({
    bg: "#151311",
    fg: "#ece8e3",
    comment: "#8a837d",
    punct: "#aaa29b",
    keyword: "#f08a5d",
    string: "#8fd1a6",
    number: "#f2c46d",
    fn: "#8cb8f0",
    prop: "#d6a6e3",
  }),
};
