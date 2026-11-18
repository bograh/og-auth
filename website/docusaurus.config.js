// The documentation site (GAP-016): a landing page at /, docs/ under /docs,
// and the API reference that `pnpm run api` builds from api/openapi.yaml into
// static/api/. It shares the dashboard's design: stone neutrals, one ember
// accent, Instrument Sans and Serif.
const repoLinks = require("./src/remark/repo-links");
const prismThemes = require("./src/prism-themes");

const url = process.env.DOCS_URL || "http://localhost:3000";
const baseUrl = process.env.DOCS_BASE_URL || "/";
const repo = process.env.DOCS_REPO || "https://github.com/bograh/og-auth";

/** @type {import('@docusaurus/types').Config} */
module.exports = {
  title: "Og-Auth",
  tagline: "Authentication you can own",
  favicon: "img/favicon.svg",
  customFields: { repo },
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
          routeBasePath: "docs",
          sidebarPath: require.resolve("./sidebars.js"),
          beforeDefaultRemarkPlugins: [[repoLinks, { repo, apiReference: "pathname:///api/" }]],
          editUrl: undefined,
        },
        blog: false,
        pages: {},
        theme: { customCss: require.resolve("./src/css/custom.css") },
      },
    ],
  ],
  themeConfig: {
    colorMode: { respectPrefersColorScheme: true },
    metadata: [
      {
        name: "description",
        content: "Sign-in, sessions, organizations and enterprise SSO for your apps. Open source, one binary, tokens your services verify on their own.",
      },
    ],
    navbar: {
      title: "Og-Auth",
      logo: { alt: "", src: "img/logo.svg", width: 26, height: 26 },
      items: [
        { type: "docSidebar", sidebarId: "docs", position: "left", label: "Docs" },
        { to: "/docs/quickstart", label: "Quickstart", position: "left" },
        { href: "pathname:///api/", label: "API reference", position: "left", target: "_self" },
        { href: "pathname:///playground/", label: "Try it", position: "left", target: "_self" },
        { href: repo, label: "GitHub", position: "right" },
        { to: "/docs/quickstart", label: "Get started", position: "right", className: "navbar__cta" },
      ],
    },
    footer: {
      style: "dark",
      links: [
        {
          title: "Start",
          items: [
            { label: "Quickstart", to: "/docs/quickstart" },
            { label: "Try it in your browser", href: "pathname:///playground/", target: "_self" },
            { label: "Demo apps", to: "/docs/examples" },
            { label: "Documentation", to: "/docs" },
            { label: "API reference", href: "pathname:///api/", target: "_self" },
          ],
        },
        {
          title: "SDKs",
          items: [
            { label: "Go", to: "/docs/sdk-go" },
            { label: "JavaScript and React", to: "/docs/sdk-js" },
            { label: "Node.js", to: "/docs/sdk-node" },
            { label: "Python", to: "/docs/sdk-python" },
            { label: "Next.js", to: "/docs/nextjs" },
          ],
        },
        {
          title: "Run it",
          items: [
            { label: "Configuration", to: "/docs/configuration" },
            { label: "Kubernetes", to: "/docs/kubernetes" },
            { label: "Hosted mode", to: "/docs/saas" },
            { label: "Operations", to: "/docs/operations" },
          ],
        },
        {
          title: "Project",
          items: [
            { label: "GitHub", href: repo },
            { label: "Known gaps", to: "/docs/gaps" },
          ],
        },
      ],
      copyright: "Og-Auth · open source under the Apache License 2.0",
    },
    prism: { theme: prismThemes.light, darkTheme: prismThemes.dark, additionalLanguages: ["bash", "go", "python", "yaml", "json"] },
  },
};
