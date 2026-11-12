// The documentation site (GAP-016): docs/ as pages, plus the API reference
// that `pnpm run api` builds from api/openapi.yaml into static/api/.
const repoLinks = require("./src/remark/repo-links");

const url = process.env.DOCS_URL || "http://localhost:3000";
const baseUrl = process.env.DOCS_BASE_URL || "/";
const repo = process.env.DOCS_REPO || "https://github.com/bograh/og-auth";

/** @type {import('@docusaurus/types').Config} */
module.exports = {
  title: "Og-Auth",
  tagline: "Self-hosted authentication for your apps and APIs",
  url,
  baseUrl,
  trailingSlash: false,
  onBrokenLinks: "throw",
  onBrokenAnchors: "throw",
  markdown: {
    // The docs are plain Markdown (CommonMark), not MDX: text such as
    // <SignIn> stays text.
    format: "detect",
    hooks: { onBrokenMarkdownLinks: "throw" },
  },
  i18n: { defaultLocale: "en", locales: ["en"] },
  presets: [
    [
      "classic",
      {
        docs: {
          path: "../docs",
          routeBasePath: "/",
          sidebarPath: require.resolve("./sidebars.js"),
          beforeDefaultRemarkPlugins: [[repoLinks, { repo, apiReference: "pathname:///api/" }]],
          editUrl: undefined,
        },
        blog: false,
        pages: false,
        theme: { customCss: require.resolve("./src/css/custom.css") },
      },
    ],
  ],
  themeConfig: {
    colorMode: { respectPrefersColorScheme: true },
    navbar: {
      title: "Og-Auth",
      items: [
        { type: "docSidebar", sidebarId: "docs", position: "left", label: "Docs" },
        { href: "pathname:///api/", label: "API reference", position: "left", target: "_self" },
        { href: repo, label: "GitHub", position: "right" },
      ],
    },
    footer: { style: "light", copyright: "Og-Auth" },
    prism: { additionalLanguages: ["bash", "go", "python", "yaml", "json"] },
  },
};
