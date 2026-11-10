# Organizations, roles and permissions

## Model

- A **role** has a key (for example `billing:admin`) and a set of
  permission keys (for example `invoices:read`, `invoices:write`).
- A role can be granted **globally** to a user, or **per organization**
  through membership. A member has exactly one role in each organization.
- A session acts for **one organization at a time**. The user can switch,
  and personal mode means no organization.

## What tokens carry

| Claim | Contents |
|---|---|
| `org_id` | The active organization, if any |
| `roles` | Global role keys, plus the role in `org_id` |
| `perms` | The union of those roles' permissions |

Changes to roles and memberships reach tokens at their next refresh, within
10 minutes by default. Removing a member also revokes their sessions that
are acting for that organization, so the change is immediate.

Check claims in your API:

```go
r.With(ogauth.RequirePermission("invoices:write")).Post("/invoices", h)
```

```ts
app.post("/invoices", expressAuth(verifier, requirePermission("invoices:write")), h);
```

## Switching the active organization

In React, `<OrganizationSwitcher />` or `useOrganization().switchTo(id)`.
Without React, use `client.switchOrganization(id)` or
`PUT /v1/me/organization {"org_id": …}`. Either way you get a new access
token; the refresh token stays the same.

## Invitations

`POST /v1/admin/orgs/{org_id}/invitations {email, role, app_id}` emails a
link valid for 7 days. The link opens the app's App URL with
`og_action=accept_invitation`.

`<OgAuthProvider>` accepts the invitation for a signed-in user. An
invitation only works for the account whose verified email it was sent to,
so a forwarded link is useless to anyone else.
