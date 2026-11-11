import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { adminApi, ALL_SCOPES, DASHBOARD_APP_ID, errorMessage, formatDate, type ApiKey, type App, type OAuthProvider } from "../api";
import { Badge, Button, Card, cell, ConfirmButton, Copyable, Dialog, Empty, ErrorNote, PageHeader, Table, TextArea, TextField } from "../ui";

import { AppearanceButton } from "./Appearance";
import { OidcClientButton } from "./OidcClient";

const lines = (s: string) => s.split("\n").map((l) => l.trim()).filter(Boolean);

const appTypes: Record<string, string> = {
  spa: "Single-page app (browser)",
  web: "Server-rendered web app",
  native: "Mobile, desktop or CLI",
  m2m: "Machine to machine",
  oidc: "Third-party app (OpenID Connect)",
};

interface OIDCSettings {
  portal_app_id?: string | null;
  hosted?: boolean;
  hosted_url?: string | null;
  issuer: string;
  discovery_url: string;
}

const HOSTED = "__hosted__";

/** "Sign in with <you>": which page third-party apps send users to. */
function ProviderSettingsCard({ apps }: { apps: App[] }) {
  const api = adminApi(useOgAuth());
  const queryClient = useQueryClient();
  const settings = useQuery({ queryKey: ["oidc"], queryFn: () => api<OIDCSettings>("/oidc") });
  const save = useMutation({
    mutationFn: (portal: string | null) =>
      api<OIDCSettings>("/oidc", { method: "PUT", body: portal === HOSTED ? { hosted: true } : { portal_app_id: portal } }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["oidc"] }),
  });
  const portals = apps.filter(
    (a) => (a.type === "spa" || a.type === "web") && a.app_url && a.id !== DASHBOARD_APP_ID && !(settings.data?.hosted && a.id === settings.data.portal_app_id),
  );
  return (
    <Card title="Sign in with this project (OpenID Connect)">
      <div className="flex flex-col gap-3 text-sm">
        <p className="text-slate-600">
          Third-party apps (type “Third-party app”) can sign your users in. They send people to your portal app, where the
          SDK’s <code>&lt;OAuthConsent&gt;</code> component signs them in and asks for consent.
        </p>
        {settings.data && (
          <>
            <div>
              <p className="mb-1 text-slate-500">Discovery URL</p>
              <Copyable value={settings.data.discovery_url} label="discovery URL" />
            </div>
            <label className="flex flex-col gap-1">
              <span className="font-medium text-slate-800">Portal app</span>
              <select
                className="rounded-md border border-slate-300 bg-white px-3 py-2"
                value={settings.data.hosted ? HOSTED : (settings.data.portal_app_id ?? "")}
                onChange={(e) => save.mutate(e.target.value || null)}
              >
                <option value="">None (third-party sign-in is off)</option>
                <option value={HOSTED}>Og-Auth hosted pages (no UI to build)</option>
                {portals.map((a) => (
                  <option key={a.id} value={a.id}>{a.name}</option>
                ))}
              </select>
              <span className="text-slate-500">
                The hosted pages sign people in, sign them up, reset passwords and ask for consent. Or choose a browser app of your own.
              </span>
            </label>
            {settings.data.hosted_url && (
              <div>
                <p className="mb-1 text-slate-500">Hosted pages (also where people manage their account)</p>
                <Copyable value={settings.data.hosted_url} label="hosted pages URL" />
              </div>
            )}
          </>
        )}
        <ErrorNote>{(settings.isError && errorMessage(settings.error)) || (save.isError && errorMessage(save.error))}</ErrorNote>
      </div>
    </Card>
  );
}

/** Issues a relying party a new client secret, shown once. */
function ClientSecretButton({ app }: { app: App }) {
  const api = adminApi(useOgAuth());
  const queryClient = useQueryClient();
  const [secret, setSecret] = useState<string | null>(null);
  const rotate = useMutation({
    mutationFn: () => api<{ client_secret: string }>(`/apps/${app.id}/client-secret`, { method: "POST" }),
    onSuccess: (r) => {
      setSecret(r.client_secret);
      void queryClient.invalidateQueries({ queryKey: ["apps"] });
    },
  });
  return (
    <>
      <ConfirmButton
        variant="secondary"
        label={app.has_client_secret ? "New client secret" : "Add client secret"}
        title={app.has_client_secret ? `Replace ${app.name}’s client secret?` : `Make ${app.name} a confidential client?`}
        body={
          app.type === "m2m"
            ? "A machine app authenticates with its secret. Any current secret stops working immediately."
            : app.has_client_secret
              ? "The current secret stops working immediately. Update the app before its next sign-in."
              : "Server-side apps should authenticate with a secret. Once set, the app must send it on every token request."
        }
        confirmLabel="Create secret"
        onConfirm={() => rotate.mutateAsync()}
      />
      <Dialog title="Client secret" open={secret !== null} onClose={() => setSecret(null)}>
        <p className="mb-3 text-sm text-slate-600">Copy it now: it won’t be shown again.</p>
        {secret && <Copyable value={secret} label="client secret" />}
        <div className="mt-5 flex justify-end">
          <Button variant="primary" onClick={() => setSecret(null)}>Done</Button>
        </div>
      </Dialog>
    </>
  );
}

function AppDialog({ app, open, onClose }: { app: App | null; open: boolean; onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const queryClient = useQueryClient();
  const [name, setName] = useState(app?.name ?? "");
  const [type, setType] = useState<string>(app?.type ?? "spa");
  const [redirects, setRedirects] = useState(app?.redirect_uris.join("\n") ?? "");
  const [origins, setOrigins] = useState(app?.allowed_origins.join("\n") ?? "");
  const [appUrl, setAppUrl] = useState(app?.app_url ?? "");
  const [requireMfa, setRequireMfa] = useState(app?.mfa_policy === "required");
  const [audience, setAudience] = useState(app?.audience ?? "");
  const [scopes, setScopes] = useState((app?.allowed_scopes ?? []).join("\n"));
  const save = useMutation({
    mutationFn: () => {
      const body =
        type === "m2m"
          ? { name, audience: audience.trim() || null, allowed_scopes: lines(scopes) }
          : {
              name,
              redirect_uris: lines(redirects),
              allowed_origins: lines(origins),
              app_url: appUrl.trim() || null,
              mfa_policy: requireMfa ? "required" : "optional",
            };
      return app ? api<App>(`/apps/${app.id}`, { method: "PATCH", body }) : api<App>("/apps", { body: { ...body, type } });
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["apps"] });
      onClose();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };
  return (
    <Dialog title={app ? `Edit ${app.name}` : "New app"} open={open} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <TextField label="Name" required value={name} onChange={(e) => setName(e.target.value)} hint="Shown to users in emails." />
        {!app && (
          <div className="flex flex-col gap-1 text-sm">
            <label htmlFor="app-type" className="font-medium text-slate-800">
              Type
            </label>
            <select id="app-type" value={type} onChange={(e) => setType(e.target.value)} className="rounded-md border border-slate-300 bg-white px-3 py-2">
              {Object.entries(appTypes).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
            <span className="text-slate-500">Browser apps keep the refresh token in a secure cookie. This can’t be changed later.</span>
          </div>
        )}
        {type === "m2m" ? (
          <>
            <TextField
              label="Audience"
              value={audience}
              placeholder="https://api.example.com"
              onChange={(e) => setAudience(e.target.value)}
              hint="The API this service calls. Its tokens carry it as aud; set your API’s verifier to the same value."
            />
            <TextArea label="Allowed scopes" value={scopes} onChange={setScopes} hint="One per line, e.g. invoices:read. Tokens carry these, or the subset asked for." />
          </>
        ) : (
          <>
            <TextField
              label="App URL"
              type="url"
              placeholder="https://app.example.com/"
              value={appUrl}
              onChange={(e) => setAppUrl(e.target.value)}
              hint="Where links in emails (confirm email, reset password) send the user."
            />
            <TextArea label="Allowed origins" value={origins} onChange={setOrigins} hint="One per line, e.g. https://app.example.com. Needed for browser apps." />
            <TextArea label="Redirect URIs" value={redirects} onChange={setRedirects} hint="One per line, matched exactly. Needed for social sign-in." />
          </>
        )}
        {type !== "m2m" && (
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-1" checked={requireMfa} onChange={(e) => setRequireMfa(e.target.checked)} />
            <span>
              <span className="font-medium text-slate-800">Require two-step verification</span>
              <span className="block text-slate-500">Users without it set it up at their next sign-in. Sessions without it end at their next refresh.</span>
            </span>
          </label>
        )}
        <ErrorNote>{save.isError && errorMessage(save.error)}</ErrorNote>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={save.isPending}>
            {save.isPending ? "Saving…" : app ? "Save changes" : "Create app"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function AppsPage() {
  const api = adminApi(useOgAuth());
  const queryClient = useQueryClient();
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => api<{ data: App[] }>("/apps") });
  const [editing, setEditing] = useState<App | "new" | null>(null);
  return (
    <>
      <PageHeader
        title="Apps"
        description="Each app that signs users in gets its own ID, allowed origins and redirect URIs."
        actions={
          <Button variant="primary" onClick={() => setEditing("new")}>
            New app
          </Button>
        }
      />
      <ErrorNote>{apps.isError && errorMessage(apps.error)}</ErrorNote>
      <div className="flex flex-col gap-4">
        {apps.isPending && <Empty>Loading apps…</Empty>}
        {apps.data && <ProviderSettingsCard apps={apps.data.data} />}
        {apps.data?.data.map((a) => (
          <Card
            key={a.id}
            title={a.name}
            actions={
              <div className="flex items-center gap-2">
                <Badge>{appTypes[a.type] ?? a.type}</Badge>
                {(a.type === "oidc" || a.type === "m2m") && <ClientSecretButton app={a} />}
                {(a.type === "spa" || a.type === "web") && <AppearanceButton app={a} />}
                {a.type === "oidc" && <OidcClientButton app={a} />}
                <Button onClick={() => setEditing(a)}>Edit</Button>
                {a.id !== DASHBOARD_APP_ID && (
                  <ConfirmButton
                    label="Delete"
                    title={`Delete ${a.name}?`}
                    body="Everyone signed in to this app is signed out, and the app ID stops working. This can’t be undone."
                    confirmLabel="Delete app"
                    onConfirm={() => api(`/apps/${a.id}`, { method: "DELETE" }).then(() => queryClient.invalidateQueries({ queryKey: ["apps"] }))}
                  />
                )}
              </div>
            }
          >
            <div className="flex flex-col gap-3 text-sm">
              <div>
                <p className="mb-1 text-slate-500">{a.type === "oidc" ? "Client ID" : "App ID"}</p>
                <Copyable value={a.id} label={`app ID for ${a.name}`} />
              </div>
              {a.type === "oidc" && (
                <p className="text-slate-600">{a.has_client_secret ? "Confidential client: authenticates with its secret." : "Public client: no secret, PKCE only."}</p>
              )}
              {a.type === "m2m" && (
                <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-[9rem_1fr]">
                  <dt className="text-slate-500">Client secret</dt>
                  <dd>{a.has_client_secret ? "Set" : "Not set: create one to get tokens."}</dd>
                  <dt className="text-slate-500">Audience</dt>
                  <dd className="break-all">{a.audience ?? "Not set: tokens can’t be issued yet."}</dd>
                  <dt className="text-slate-500">Allowed scopes</dt>
                  <dd className="break-all">{a.allowed_scopes?.join(", ") || "None"}</dd>
                </dl>
              )}
              {a.type !== "m2m" && (
              <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-[9rem_1fr]">
                <dt className="text-slate-500">App URL</dt>
                <dd className="break-all">{a.app_url ?? "Not set: emails will show a code instead of a link."}</dd>
                <dt className="text-slate-500">Allowed origins</dt>
                <dd className="break-all">{a.allowed_origins.join(", ") || "None"}</dd>
                <dt className="text-slate-500">Redirect URIs</dt>
                <dd className="break-all">{a.redirect_uris.join(", ") || "None"}</dd>
                <dt className="text-slate-500">Two-step verification</dt>
                <dd>{a.mfa_policy === "required" ? "Required for everyone" : "Optional"}</dd>
              </dl>
              )}
            </div>
          </Card>
        ))}
      </div>
      {editing && <AppDialog key={editing === "new" ? "new" : editing.id} app={editing === "new" ? null : editing} open onClose={() => setEditing(null)} />}
    </>
  );
}

const providerNames: Record<string, string> = { google: "Google", github: "GitHub", microsoft: "Microsoft", apple: "Apple" };

function ProviderCard({ type, provider, onCreated }: { type: string; provider: OAuthProvider | undefined; onCreated?: () => void }) {
  const client = useOgAuth();
  const api = adminApi(client);
  const queryClient = useQueryClient();
  const [clientId, setClientId] = useState(provider?.client_id ?? "");
  const [secret, setSecret] = useState("");
  const [tenant, setTenant] = useState(provider?.tenant ?? "common");
  const [teamId, setTeamId] = useState(provider?.team_id ?? "");
  const [keyId, setKeyId] = useState(provider?.key_id ?? "");
  const [slug, setSlug] = useState(provider?.slug ?? "");
  const [label, setLabel] = useState(provider?.name ?? "");
  const [issuer, setIssuer] = useState(provider?.issuer ?? "");
  const invalidate = () => queryClient.invalidateQueries({ queryKey: ["providers"] });
  const extra = () => {
    switch (type) {
      case "microsoft":
        return { tenant };
      case "apple":
        return { team_id: teamId, key_id: keyId };
      case "oidc":
        return provider ? { name: label, issuer } : { slug, name: label, issuer };
      default:
        return {};
    }
  };
  const save = useMutation({
    mutationFn: (enabled: boolean) =>
      provider
        ? api(`/providers/${provider.id}`, { method: "PATCH", body: { client_id: clientId, enabled, ...extra(), ...(secret ? { client_secret: secret } : {}) } })
        : api("/providers", { body: { type, client_id: clientId, client_secret: secret, enabled, ...extra() } }),
    onSuccess: () => {
      setSecret("");
      void invalidate();
      if (!provider) onCreated?.();
    },
  });
  const name = type === "oidc" ? provider?.name ?? "OpenID Connect provider" : (providerNames[type] ?? type);
  const key = type === "oidc" ? (provider?.slug ?? slug) : type;
  return (
    <Card
      title={name}
      actions={
        <div className="flex items-center gap-2">
          {provider?.enabled ? <Badge tone="green">Enabled</Badge> : <Badge>Off</Badge>}
          {provider && type === "oidc" && (
            <ConfirmButton label="Delete" title={`Delete ${name}?`} body="People can no longer sign in with it. Their accounts stay." confirmLabel="Delete"
              onConfirm={() => api(`/providers/${provider.id}`, { method: "DELETE" }).then(invalidate)} />
          )}
        </div>
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate(true);
        }}
      >
        {type === "oidc" && (
          <>
            {!provider && (
              <TextField label="Slug" required pattern="[a-z0-9][a-z0-9\-]{1,39}" value={slug} onChange={(e) => setSlug(e.target.value)}
                hint="Used in URLs, e.g. acme-keycloak. Can’t be changed later." />
            )}
            <TextField label="Button label" required value={label} onChange={(e) => setLabel(e.target.value)} hint="Shown as “Continue with …”." />
            <TextField label="Issuer" type="url" required value={issuer} onChange={(e) => setIssuer(e.target.value)}
              hint="Endpoints and keys come from its /.well-known/openid-configuration." />
          </>
        )}
        {key && (
          <div className="text-sm">
            <p className="mb-1 text-slate-500">Callback URL to register with {name}</p>
            <Copyable value={`${client.issuer}/v1/oauth/${key}/callback`} label={`${name} callback URL`} />
          </div>
        )}
        {type === "microsoft" && (
          <TextField label="Tenant" value={tenant} onChange={(e) => setTenant(e.target.value)}
            hint="common for any account, organizations for work accounts, or your tenant ID. Add the xms_edov optional claim so addresses can be trusted." />
        )}
        {type === "apple" && (
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField label="Team ID" required value={teamId} onChange={(e) => setTeamId(e.target.value)} />
            <TextField label="Key ID" required value={keyId} onChange={(e) => setKeyId(e.target.value)} />
          </div>
        )}
        <TextField label={type === "apple" ? "Services ID" : "Client ID"} required value={clientId} onChange={(e) => setClientId(e.target.value)} />
        {type === "apple" ? (
          <TextArea label="Private key (.p8)" value={secret} onChange={setSecret} rows={4}
            hint={provider ? "Stored encrypted and never shown. Leave empty to keep the current key." : "Stored encrypted and never shown again."} />
        ) : (
          <TextField
            label="Client secret"
            type="password"
            autoComplete="off"
            required={!provider}
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            hint={provider ? "Stored encrypted and never shown. Leave empty to keep the current secret." : "Stored encrypted and never shown again."}
          />
        )}
        <ErrorNote>{save.isError && errorMessage(save.error)}</ErrorNote>
        <div className="flex gap-2">
          <Button type="submit" variant="primary" disabled={save.isPending}>
            {provider?.enabled ? "Save" : `Enable ${name} sign-in`}
          </Button>
          {provider?.enabled && (
            <Button disabled={save.isPending} onClick={() => save.mutate(false)}>
              Turn off
            </Button>
          )}
        </div>
      </form>
    </Card>
  );
}

export function ProvidersPage() {
  const api = adminApi(useOgAuth());
  const providers = useQuery({ queryKey: ["providers"], queryFn: () => api<{ data: OAuthProvider[] }>("/providers") });
  const [adding, setAdding] = useState(false);
  const generic = providers.data?.data.filter((x) => x.type === "oidc") ?? [];
  return (
    <>
      <PageHeader
        title="Social sign-in"
        description="Let people sign in with an account they already have. Applies to every browser app."
        actions={<Button onClick={() => setAdding(true)}>Add OpenID Connect provider</Button>}
      />
      <ErrorNote>{providers.isError && errorMessage(providers.error)}</ErrorNote>
      {providers.isPending ? (
        <Empty>Loading providers…</Empty>
      ) : (
        <div className="grid gap-5 lg:grid-cols-2">
          {["google", "github", "microsoft", "apple"].map((type) => {
            const p = providers.data?.data.find((x) => x.type === type);
            return <ProviderCard key={`${type}-${p?.updated_at ?? "new"}`} type={type} provider={p} />;
          })}
          {generic.map((p) => (
            <ProviderCard key={`${p.id}-${p.updated_at}`} type="oidc" provider={p} />
          ))}
          {adding && <ProviderCard key="new-oidc" type="oidc" provider={undefined} onCreated={() => setAdding(false)} />}
        </div>
      )}
    </>
  );
}

function NewKeyDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>(["revocations:read"]);
  const [created, setCreated] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => api<{ key: string }>("/api-keys", { body: { name, scopes } }),
    onSuccess: (res) => {
      setCreated(res.key);
      void queryClient.invalidateQueries({ queryKey: ["api-keys"] });
    },
  });
  if (created) {
    return (
      <Dialog title="Copy your API key" open={open} onClose={onClose}>
        <p className="mb-3 text-sm text-slate-600">This is the only time the key is shown. Store it in your secret manager now.</p>
        <Copyable value={created} label="API key" />
        <div className="mt-5 flex justify-end">
          <Button variant="primary" onClick={onClose}>
            Done
          </Button>
        </div>
      </Dialog>
    );
  }
  return (
    <Dialog title="New API key" open={open} onClose={onClose}>
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <TextField label="Name" required value={name} onChange={(e) => setName(e.target.value)} hint="What uses this key, e.g. “orders-api production”." />
        <fieldset className="text-sm">
          <legend className="mb-1 font-medium text-slate-800">Scopes</legend>
          <p className="mb-2 text-slate-500">Grant only what the service needs. SDK strict mode needs just revocations:read.</p>
          <div className="grid grid-cols-2 gap-x-4 gap-y-1.5">
            {ALL_SCOPES.map((s) => (
              <label key={s} className="flex items-center gap-2 font-mono text-xs">
                <input type="checkbox" checked={scopes.includes(s)} onChange={(e) => setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))} />
                {s}
              </label>
            ))}
          </div>
        </fieldset>
        <ErrorNote>{create.isError && errorMessage(create.error)}</ErrorNote>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={create.isPending || scopes.length === 0}>
            {create.isPending ? "Creating…" : "Create key"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function ApiKeysPage() {
  const api = adminApi(useOgAuth());
  const queryClient = useQueryClient();
  const keys = useQuery({ queryKey: ["api-keys"], queryFn: () => api<{ data: ApiKey[] }>("/api-keys") });
  const [creating, setCreating] = useState(false);
  return (
    <>
      <PageHeader
        title="API keys"
        description="Keys for your backend services: the Admin API and the revocation feed used by SDK strict mode."
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            New API key
          </Button>
        }
      />
      <section className="rounded-lg border border-slate-200 bg-white">
        {keys.isError ? (
          <div className="p-5">
            <ErrorNote>{errorMessage(keys.error)}</ErrorNote>
          </div>
        ) : keys.isPending ? (
          <Empty>Loading API keys…</Empty>
        ) : keys.data.data.length === 0 ? (
          <Empty>No API keys yet. Create one to connect a backend service.</Empty>
        ) : (
          <Table label="API keys" head={["Name", "Key", "Scopes", "Last used", ""]}>
            {keys.data.data.map((k) => (
              <tr key={k.id}>
                <td className={`${cell} font-medium`}>{k.name}</td>
                <td className={`${cell} font-mono text-xs`}>ogk_{k.prefix}_…</td>
                <td className={`${cell} text-xs text-slate-600`}>{k.scopes.join(", ")}</td>
                <td className={`${cell} whitespace-nowrap text-slate-600`}>{k.last_used_at ? formatDate(k.last_used_at) : "Never"}</td>
                <td className={`${cell} text-right`}>
                  {k.revoked_at ? (
                    <Badge tone="red">Revoked</Badge>
                  ) : (
                    <ConfirmButton
                      label="Revoke"
                      title={`Revoke “${k.name}”?`}
                      body="Services using this key will be rejected immediately. This can’t be undone."
                      confirmLabel="Revoke key"
                      onConfirm={() => api(`/api-keys/${k.id}`, { method: "DELETE" }).then(() => queryClient.invalidateQueries({ queryKey: ["api-keys"] }))}
                    />
                  )}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </section>
      {creating && <NewKeyDialog open onClose={() => setCreating(false)} />}
    </>
  );
}
