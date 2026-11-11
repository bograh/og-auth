import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { adminApi, errorMessage } from "../api";
import { useCan } from "../scopes";
import { Badge, Button, Card, ConfirmButton, Copyable, Dialog, Empty, ErrorNote, PageHeader, TextArea, TextField } from "../ui";

interface Connection {
  id: string;
  name: string;
  domains: string[];
  idp_entity_id: string;
  idp_sso_url: string;
  email_attribute?: string | null;
  org_id?: string | null;
  default_role?: string | null;
  enabled: boolean;
  enforce?: boolean;
  groups_attribute?: string | null;
  group_roles?: { group: string; role: string }[];
  scim_enabled?: boolean;
  scim_base_url?: string;
  sp_entity_id: string;
  acs_url: string;
  metadata_url: string;
  idp_certificate_fingerprints?: string[];
  idp_slo_url?: string | null;
  idp_initiated_app_id?: string | null;
  idp_initiated_redirect_uri?: string | null;
  sign_requests?: boolean;
  sp_certificate?: string | null;
  slo_url?: string;
}

const lines = (s: string) => s.split(/[\n,]/).map((l) => l.trim()).filter(Boolean);

// "Group name = role-key", one per line, in priority order.
const parseMappings = (s: string) =>
  s.split("\n").flatMap((line) => {
    const [group = "", role = "", ...rest] = line.split("=").map((p) => p.trim());
    return group && role && rest.length === 0 ? [{ group, role }] : [];
  });

function ConnectionDialog({ conn, onClose }: { conn: Connection | null; onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const [name, setName] = useState(conn?.name ?? "");
  const [domains, setDomains] = useState(conn?.domains.join("\n") ?? "");
  const [metadata, setMetadata] = useState("");
  const [entityId, setEntityId] = useState(conn?.idp_entity_id ?? "");
  const [ssoUrl, setSsoUrl] = useState(conn?.idp_sso_url ?? "");
  const [cert, setCert] = useState("");
  const [emailAttr, setEmailAttr] = useState(conn?.email_attribute ?? "");
  const [enforce, setEnforce] = useState(conn?.enforce ?? false);
  const [orgId, setOrgId] = useState(conn?.org_id ?? "");
  const [defaultRole, setDefaultRole] = useState(conn?.default_role ?? "");
  const [groupsAttr, setGroupsAttr] = useState(conn?.groups_attribute ?? "");
  const [sloUrl, setSloUrl] = useState(conn?.idp_slo_url ?? "");
  const [signRequests, setSignRequests] = useState(conn?.sign_requests ?? false);
  const [idpApp, setIdpApp] = useState(conn?.idp_initiated_app_id ?? "");
  const [idpRedirect, setIdpRedirect] = useState(conn?.idp_initiated_redirect_uri ?? "");
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => api<{ data: { id: string; name: string; type: string; redirect_uris: string[] }[] }>("/apps") });
  const browserApps = apps.data?.data.filter((a) => a.type === "spa" || a.type === "web") ?? [];
  const chosenApp = browserApps.find((a) => a.id === idpApp);
  const [mappings, setMappings] = useState((conn?.group_roles ?? []).map((m) => `${m.group} = ${m.role}`).join("\n"));
  const orgs = useQuery({ queryKey: ["orgs", ""], queryFn: () => api<{ data: { id: string; name: string }[] }>("/orgs?limit=100") });
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => api<{ data: { key: string; name: string }[] }>("/roles") });
  const save = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = {
        name, domains: lines(domains), email_attribute: emailAttr.trim() || null, enabled: conn?.enabled ?? true, enforce,
        org_id: orgId || null, default_role: orgId && defaultRole ? defaultRole : null,
        groups_attribute: groupsAttr.trim() || null, group_roles: orgId ? parseMappings(mappings) : [],
        idp_slo_url: sloUrl.trim() || null, sign_requests: signRequests,
        idp_initiated_app_id: idpApp || null, idp_initiated_redirect_uri: idpApp ? idpRedirect || null : null,
      };
      if (metadata.trim()) body["idp_metadata_xml"] = metadata;
      else {
        Object.assign(body, { idp_entity_id: entityId, idp_sso_url: ssoUrl });
        // Editing: a blank certificate keeps the current one.
        if (cert.trim() || !conn) body["idp_certificate"] = cert.trim() ? [cert.trim()] : [];
      }
      return conn ? api(`/sso/connections/${conn.id}`, { method: "PUT", body }) : api("/sso/connections", { body });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["sso"] });
      onClose();
    },
  });
  return (
    <Dialog title={conn ? `Edit ${conn.name}` : "New SSO connection"} open onClose={onClose}>
      <form className="flex flex-col gap-4" onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate(); }}>
        <TextField label="Name" required value={name} onChange={(e) => setName(e.target.value)} hint="For example “Acme Okta”." />
        <TextArea label="Email domains" value={domains} onChange={setDomains} hint="One per line. This identity provider is trusted only for these domains." />
        <TextArea label="IdP metadata XML" value={metadata} onChange={setMetadata} rows={4} hint="Paste the identity provider’s metadata, or fill in the three fields below instead." />
        {!metadata.trim() && (
          <>
            <TextField label="IdP entity ID (issuer)" value={entityId} onChange={(e) => setEntityId(e.target.value)} />
            <TextField label="IdP single sign-on URL" value={ssoUrl} onChange={(e) => setSsoUrl(e.target.value)} hint="HTTP-Redirect binding." />
            <TextArea label="IdP signing certificate (PEM)" value={cert} onChange={setCert} rows={4}
              {...(conn?.idp_certificate_fingerprints?.length ? { hint: `Leave empty to keep the current one (SHA-256 ${conn.idp_certificate_fingerprints[0]?.slice(0, 23)}…).` } : {})} />
          </>
        )}
        <TextField label="IdP single logout URL" value={sloUrl} onChange={(e) => setSloUrl(e.target.value)} hint="Optional. Where logout responses go when people sign out at the IdP." />
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-1" checked={signRequests} onChange={(e) => setSignRequests(e.target.checked)} />
          <span><span className="font-medium text-slate-800">Sign authentication requests</span>
            <span className="block text-slate-500">For IdPs that require it. They need the SP certificate, shown on the connection.</span></span>
        </label>
        <div className="flex flex-col gap-1 text-sm">
          <label htmlFor="sso-idp-app" className="font-medium text-slate-800">Sign-in started at the IdP (IdP-initiated)</label>
          <select id="sso-idp-app" value={idpApp} onChange={(e) => { setIdpApp(e.target.value); setIdpRedirect(browserApps.find((a) => a.id === e.target.value)?.redirect_uris[0] ?? ""); }}
            className="rounded-md border border-slate-300 bg-white px-3 py-2">
            <option value="">Refused</option>
            {browserApps.map((a) => <option key={a.id} value={a.id}>Into {a.name}</option>)}
          </select>
        </div>
        {chosenApp && (
          <div className="flex flex-col gap-1 text-sm">
            <label htmlFor="sso-idp-redirect" className="font-medium text-slate-800">Landing page</label>
            <select id="sso-idp-redirect" value={idpRedirect} onChange={(e) => setIdpRedirect(e.target.value)} className="rounded-md border border-slate-300 bg-white px-3 py-2">
              {chosenApp.redirect_uris.map((u) => <option key={u} value={u}>{u}</option>)}
            </select>
          </div>
        )}
        <TextField label="Email attribute" value={emailAttr} onChange={(e) => setEmailAttr(e.target.value)} hint="Leave empty if the NameID is the email address." />
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-1" checked={enforce} onChange={(e) => setEnforce(e.target.checked)} />
          <span>
            <span className="font-medium text-slate-800">Require single sign-on for these domains</span>
            <span className="block text-slate-500">Passwords, email links and codes, social sign-in and passkeys stop working for them. Existing sessions continue.</span>
          </span>
        </label>
        <div className="flex flex-col gap-1 text-sm">
          <label htmlFor="sso-org" className="font-medium text-slate-800">Organization</label>
          <select id="sso-org" value={orgId} onChange={(e) => setOrgId(e.target.value)} className="rounded-md border border-slate-300 bg-white px-3 py-2">
            <option value="">None</option>
            {orgs.data?.data.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
          </select>
          <span className="text-slate-500">People signing in through this connection join it.</span>
        </div>
        {orgId && (
          <>
            <div className="flex flex-col gap-1 text-sm">
              <label htmlFor="sso-role" className="font-medium text-slate-800">Default role</label>
              <select id="sso-role" value={defaultRole} onChange={(e) => setDefaultRole(e.target.value)} className="rounded-md border border-slate-300 bg-white px-3 py-2">
                <option value="">None (only mapped groups join)</option>
                {roles.data?.data.map((r) => <option key={r.key} value={r.key}>{r.name} ({r.key})</option>)}
              </select>
            </div>
            <TextField label="Groups attribute" value={groupsAttr} onChange={(e) => setGroupsAttr(e.target.value)} hint="The SAML attribute listing the user’s groups, e.g. groups." />
            <TextArea
              label="Group to role mappings"
              value={mappings}
              onChange={setMappings}
              rows={3}
              hint="One per line, as Group name = role-key. The first group the user is in wins; roles follow groups at every sign-in and through SCIM."
            />
          </>
        )}
        <ErrorNote>{save.isError && errorMessage(save.error)}</ErrorNote>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={save.isPending}>Save</Button>
        </div>
      </form>
    </Dialog>
  );
}

/** SCIM provisioning: issue (or replace) the token, shown once, or turn it off. */
function ScimControls({ conn }: { conn: Connection }) {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const [issued, setIssued] = useState<{ token: string; base_url: string } | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["sso"] });
  return (
    <div className="flex flex-col gap-2">
      <p>
        <span className="text-slate-500">Provisioning (SCIM):</span> {conn.scim_enabled ? "On" : "Off"}
      </p>
      <div className="flex gap-2">
        <ConfirmButton
          variant="secondary"
          label={conn.scim_enabled ? "New SCIM token" : "Turn on SCIM"}
          title={conn.scim_enabled ? "Replace the SCIM token?" : "Turn on SCIM provisioning?"}
          body="The identity provider can then create, update and deactivate users in this connection’s domains. Deactivating signs them out everywhere. A new token replaces the old one at once."
          confirmLabel="Create token"
          onConfirm={() => api<{ token: string; base_url: string }>(`/sso/connections/${conn.id}/scim-token`, { method: "POST" }).then((r) => { setIssued(r); void refresh(); })}
        />
        {conn.scim_enabled && (
          <ConfirmButton
            label="Turn off"
            title="Turn off SCIM provisioning?"
            body="The identity provider can no longer change users. Existing users stay as they are."
            confirmLabel="Turn off"
            onConfirm={() => api(`/sso/connections/${conn.id}/scim-token`, { method: "DELETE" }).then(refresh)}
          />
        )}
      </div>
      <Dialog title="SCIM token" open={issued !== null} onClose={() => setIssued(null)}>
        <p className="mb-3 text-sm text-slate-600">Give these to the identity provider. The token won’t be shown again.</p>
        {issued && (
          <div className="flex flex-col gap-3 text-sm">
            <div><p className="mb-1 text-slate-500">Base URL</p><Copyable value={issued.base_url} label="SCIM base URL" /></div>
            <div><p className="mb-1 text-slate-500">Token</p><Copyable value={issued.token} label="SCIM token" /></div>
          </div>
        )}
        <div className="mt-5 flex justify-end"><Button variant="primary" onClick={() => setIssued(null)}>Done</Button></div>
      </Dialog>
    </div>
  );
}

export function SsoPage() {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const conns = useQuery({ queryKey: ["sso"], queryFn: () => api<{ data: Connection[] }>("/sso/connections") });
  const [editing, setEditing] = useState<Connection | "new" | null>(null);
  return (
    <>
      <PageHeader
        title="Single sign-on"
        description="Let a company’s people sign in through their own identity provider (SAML 2.0): Okta, Microsoft Entra ID, Google Workspace and others."
        actions={can("providers:write") && <Button variant="primary" onClick={() => setEditing("new")}>New connection</Button>}
      />
      <ErrorNote>{conns.isError && errorMessage(conns.error)}</ErrorNote>
      <div className="flex flex-col gap-4">
        {conns.isPending && <Empty>Loading…</Empty>}
        {conns.data?.data.length === 0 && <Empty>No connections yet.</Empty>}
        {conns.data?.data.map((c) => (
          <Card
            key={c.id}
            title={c.name}
            actions={
              <div className="flex items-center gap-2">
                <Badge tone={c.enabled ? "green" : "slate"}>{c.enabled ? "On" : "Off"}</Badge>
                {can("providers:write") && <Button onClick={() => setEditing(c)}>Edit</Button>}
                {can("providers:write") && (
                  <ConfirmButton
                    label="Delete"
                    title={`Delete ${c.name}?`}
                    body="People from these domains can no longer use single sign-on. Their accounts stay, and they can sign in another way."
                    confirmLabel="Delete connection"
                    onConfirm={() => api(`/sso/connections/${c.id}`, { method: "DELETE" }).then(() => qc.invalidateQueries({ queryKey: ["sso"] }))}
                  />
                )}
              </div>
            }
          >
            <div className="flex flex-col gap-3 text-sm">
              <p><span className="text-slate-500">Domains:</span> {c.domains.join(", ")}</p>
              {c.enforce && <p><Badge tone="amber">Single sign-on required</Badge></p>}
              {c.group_roles && c.group_roles.length > 0 && (
                <p><span className="text-slate-500">Group mappings:</span> {c.group_roles.map((m) => `${m.group} → ${m.role}`).join(", ")}</p>
              )}
              <p className="text-slate-600">Give these to the company’s IT team:</p>
              <div><p className="mb-1 text-slate-500">Entity ID (audience)</p><Copyable value={c.sp_entity_id} label={`entity ID for ${c.name}`} /></div>
              <div><p className="mb-1 text-slate-500">ACS URL</p><Copyable value={c.acs_url} label={`ACS URL for ${c.name}`} /></div>
              <div><p className="mb-1 text-slate-500">Metadata URL</p><Copyable value={c.metadata_url} label={`metadata URL for ${c.name}`} /></div>
              {c.slo_url && <div><p className="mb-1 text-slate-500">Single logout URL (HTTP-POST)</p><Copyable value={c.slo_url} label={`logout URL for ${c.name}`} /></div>}
              {c.sp_certificate && (
                <details>
                  <summary className="cursor-pointer text-slate-500">SP certificate (for signed requests and encrypted assertions)</summary>
                  <pre className="mt-1 overflow-x-auto rounded bg-slate-100 p-2 text-xs">{c.sp_certificate}</pre>
                </details>
              )}
              {c.idp_certificate_fingerprints?.map((f) => <p key={f} className="font-mono text-xs text-slate-500">IdP certificate SHA-256 {f}</p>)}
              {can("providers:write") && <ScimControls conn={c} />}
            </div>
          </Card>
        ))}
      </div>
      {editing && <ConnectionDialog key={editing === "new" ? "new" : editing.id} conn={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </>
  );
}
