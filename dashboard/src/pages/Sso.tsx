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
  enabled: boolean;
  scim_enabled?: boolean;
  scim_base_url?: string;
  sp_entity_id: string;
  acs_url: string;
  metadata_url: string;
}

const lines = (s: string) => s.split(/[\n,]/).map((l) => l.trim()).filter(Boolean);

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
  const save = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = {
        name, domains: lines(domains), email_attribute: emailAttr.trim() || null, enabled: conn?.enabled ?? true,
      };
      if (metadata.trim()) body["idp_metadata_xml"] = metadata;
      else Object.assign(body, { idp_entity_id: entityId, idp_sso_url: ssoUrl, idp_certificate: cert.trim() ? [cert.trim()] : [] });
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
            <TextArea label="IdP signing certificate (PEM)" value={cert} onChange={setCert} rows={4} />
          </>
        )}
        <TextField label="Email attribute" value={emailAttr} onChange={(e) => setEmailAttr(e.target.value)} hint="Leave empty if the NameID is the email address." />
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
              <p className="text-slate-600">Give these to the company’s IT team:</p>
              <div><p className="mb-1 text-slate-500">Entity ID (audience)</p><Copyable value={c.sp_entity_id} label={`entity ID for ${c.name}`} /></div>
              <div><p className="mb-1 text-slate-500">ACS URL</p><Copyable value={c.acs_url} label={`ACS URL for ${c.name}`} /></div>
              <div><p className="mb-1 text-slate-500">Metadata URL</p><Copyable value={c.metadata_url} label={`metadata URL for ${c.name}`} /></div>
              {can("providers:write") && <ScimControls conn={c} />}
            </div>
          </Card>
        ))}
      </div>
      {editing && <ConnectionDialog key={editing === "new" ? "new" : editing.id} conn={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </>
  );
}
