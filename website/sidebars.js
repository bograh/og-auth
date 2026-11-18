// The order a newcomer reads in; every page in docs/ must appear here.
module.exports = {
  docs: [
    "README",
    "quickstart",
    "examples",
    {
      type: "category",
      label: "SDKs",
      items: ["sdk-js", "sdk-node", "sdk-go", "sdk-python", "nextjs"],
    },
    {
      type: "category",
      label: "Guides",
      items: [
        "projects",
        "hosted-pages",
        "social-sign-in",
        "sso",
        "organizations",
        "mfa-policies",
        "machine-to-machine",
        "oidc-provider",
        "webhooks",
        "hooks",
        "audit-streaming",
      ],
    },
    {
      type: "category",
      label: "Running Og-Auth",
      items: ["configuration", "saas", "billing", "platform-console", "operations", "kubernetes", "performance"],
    },
    "gaps",
  ],
};
