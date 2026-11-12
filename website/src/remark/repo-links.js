// Rewrites links that leave docs/ (../server/…, ../PRD.md): the OpenAPI file
// becomes the site's API reference, anything else a link to the repository.
function repoLinks({ repo, apiReference }) {
  const visit = (node) => {
    if ((node.type === "link" || node.type === "definition") && typeof node.url === "string" && node.url.startsWith("../")) {
      const path = node.url.slice(3);
      node.url = path === "api/openapi.yaml" ? apiReference : `${repo}/blob/main/${path}`;
    }
    for (const child of node.children ?? []) visit(child);
  };
  return (tree) => visit(tree);
}

module.exports = repoLinks;
