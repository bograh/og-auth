# Projects (multi-project tenancy)

One Og-Auth deployment can host several **projects**. Each is a separate
user pool, suited to agencies and platforms that run sign-in for several
products or customers.

## What a project owns

Everything except the deployment itself:

- users and their credentials, sessions and devices;
- apps;
- organizations, roles and permissions;
- social sign-in settings;
- webhooks;
- email templates;
- API keys;
- audit entries.

An email address is unique per project, so `ama@example.com` can have an
unrelated account in each one.

These are shared by all projects:

- **Issuer, signing keys and JWKS.** A token's `aud` (the app ID) ties it to
  one app, and so to one project. Tokens also carry the project as `pid`.
- **Configuration.** Password policy, rate limits, session lifetimes and
  email sending.
- **Operators.** Dashboard operators belong to the deployment and can work
  in any project.

Every existing deployment has a `default` project, which holds everything
created before projects existed. It also holds the operators and the
dashboard app, so it can't be deleted.

## Which project a request acts in

| Caller | Project |
|---|---|
| Public endpoints (sign-up, sign-in, magic links, social, passkeys) | The project of the `app_id`. No change for client code. |
| Signed-in users (`/v1/me/*`) | The project of their session |
| API keys | The key's own project. Naming another project is refused (`project_forbidden`). |
| Operators (dashboard) | The project picked in the header (the `Og-Auth-Project` header, by ID or slug), else `default` |
| Default-project API key with `projects:manage` | Any project named by `Og-Auth-Project` |

```go
admin, _ := ogauth.NewAdminClient(issuer, os.Getenv("OGAUTH_API_KEY"))
acme := admin.ForProject("acme")       // or ogauth.WithProject("acme")
u, err := acme.Users.Get(ctx, userID)
```

```ts
const acme = new AdminClient({ issuer, apiKey }).forProject("acme");
```

## Managing projects

In the dashboard, **Projects** is visible to owners and admins. It
creates, renames and deletes projects, and the switcher in the header
moves between them.

The Admin API equivalents:

| Endpoint | Does |
|---|---|
| `POST /v1/admin/projects` `{name, slug?}` | Creates an empty project. The slug is permanent; leave it out and one is made from the name (`acme-shop`, or `acme-shop-2` if that is taken). |
| `GET /v1/admin/projects` | Lists projects |
| `PATCH /v1/admin/projects/{id}` `{name}` | Renames a project |
| `DELETE /v1/admin/projects/{id}` | Deletes the project and everything in it. Its users are signed out at once. |

To provision a new customer from code:

1. Use a default-project key with `projects:manage` to create the project.
2. With the same key and `Og-Auth-Project: <slug>`, create the project's
   app and its own API key.
3. Hand the customer that key. It only works in their project.

## Project settings

A project can override some deployment settings (Settings in the
dashboard, or `GET`/`PUT /v1/admin/project-settings` with `apps:read` /
`apps:write`). Leave a setting out to use the deployment's value. Unknown
settings are refused, and each one is checked:

| Setting | Values |
|---|---|
| `email_from` | The project's sender address. Your email provider must accept it. |
| `password_min_length` | 10 to 128 characters. |
| `access_ttl`, `refresh_ttl`, `session_absolute_ttl`, `session_idle_ttl` | Seconds. An app's own token settings still take precedence. |
| `new_device_alerts`, `auto_link_verified_email` | On or off. |
| `webauthn_rp_id` | The passkey domain: the server's host or a parent domain of it. |

Rate limits, the Argon2 cost, the breached-password check and trusted
proxies stay deployment-wide, because they protect the shared servers.
Two-step verification is set per app, role and organization with
[MFA policies](mfa-policies.md). Settings are cached for 15 seconds, so
other server nodes pick up a change within that time.

## A project's own issuer

By default every project shares the deployment's issuer
(`server.public_url`) and signing keys: tokens are kept apart by `aud`
(each app belongs to one project) and carry `pid`. A project can instead
have an issuer of its own (Settings → Token issuer, or
`PUT /v1/admin/project-issuer {"own_issuer": true}`):

- **Issuer:** `{public_url}/p/{slug}`. Its tokens and ID tokens carry this
  `iss`.
- **Keys:** a key ring of its own, rotated on the same schedule, published
  at `{public_url}/p/{slug}/.well-known/jwks.json`. Revoking or rotating
  its keys doesn't touch other projects, and the shared JWKS never lists
  them. The server refuses a project key that signs another project's
  token.
- **The whole API under the prefix:** discovery, the JWKS, `/v1/...`,
  `/oauth2/...` and the revocation feed. Give SDKs the project's issuer as
  their issuer URL and they find everything there. Through the prefix,
  only the project's apps, tokens and API keys are accepted.
- **Switching:** tokens already issued keep working until they expire.
  Point resource servers at the new issuer before switching, or they will
  refuse new tokens. Other server nodes follow within 15 seconds.

Custom domains per project are described in
[hosted-pages.md](hosted-pages.md).

## Isolation guarantees

- **Queries.** Every lookup by ID or email is filtered by project. Asking
  for another project's user, session, app or webhook gets "not found",
  exactly as for something that doesn't exist.
- **The database.** It refuses rows that link two projects: a session
  joining one project's user to another project's app, or a membership,
  role grant or invitation across projects.
- **Fail-closed code.** Code that needs a project and doesn't have one
  stops with an error instead of falling back to a default.
- **Emergency controls.** The revocation feed, the kill switch and
  webhooks are all per project. A project's strict-mode SDKs only see its
  own revocations, plus the instance-wide ones.
- **Deployment-level scopes.** `signing_keys:rotate`, `operators:write` and
  `projects:manage` are only accepted from keys in the default project.

## Emergencies

| Scope | How | Who |
|---|---|---|
| One project | Security → "Sign everyone out" | Anyone with `sessions:write` in that project |
| Every project | The same, with "Every project at once" (`{"instance": true}`) | Owners only, from the dashboard |

Signing-key revocation always affects every project, because the keys are
shared.

## Audit log

Each project's actions are in its own audit log. Deployment-level events
are listed with `GET /v1/admin/audit-events?instance=true`, for owners and
admins: projects created and deleted, signing keys, operator roles.

## Limiting operators to some projects

By default an operator can work in every project. To give an agency's
customer, or a team, access to only their own projects, open
**Operators**, choose **Change** next to the operator, and pick the
projects. Or use the API:

```sh
curl -X PUT "$OG/v1/admin/operators/$USER_ID/projects" -H "Authorization: Bearer $OWNER_KEY" \
  -d '{"projects": ["acme", "acme-staging"]}'   # null lifts the limit
```

A limited operator:

- keeps their role (admin, support or viewer) inside those projects, and
  starts in the first of them;
- can't enter any other project, even by naming it in `Og-Auth-Project`;
- can't create, rename or delete projects, manage operators, rotate signing
  keys, list operators, or read deployment-wide audit events.

Owners can't be limited, so someone can always manage the deployment. If
a limited operator's last project is deleted, they have no access at all
until an owner assigns another.
