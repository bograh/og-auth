# Platform console

In hosted mode ([saas.md](saas.md)), the dashboard has a **Platform**
section for the deployment's own operators: everyone who signed up, every
workspace, what they pay for and what they use, and the actions a service
needs when a customer must be stopped or removed.

## Who can use it

| Caller | Can |
|---|---|
| Operator **owners** | Everything, including deleting a workspace |
| Operator **admins** | Everything but deleting a workspace |
| Default-project API keys with `projects:manage` | Everything but deleting a workspace |
| Operators limited to projects, support, viewers | Nothing: `403` |
| Workspace members (customers) | Nothing: `403` |

The section shows only when hosted mode is on and the signed-in operator
may use it. The server checks every request either way.

## Pages

- **Overview**: workspaces (and how many are suspended), new workspaces in
  the last 30 days and per day, dashboard accounts, monthly active users
  across every workspace's production environments this month (UTC), the
  plan mix, and the ten workspaces with the most monthly active users.
- **Workspaces**: every workspace, newest first (up to 500). Search by
  part of the name, the slug or a member's email; show only active or only
  suspended ones; change a plan in place.
- **A workspace**: its members and open invitations, its projects with
  both environments and their user counts, usage against the plan, and the
  actions: change the plan, suspend or lift a suspension, delete.
- **Accounts**: dashboard accounts (developers and operators, all users of
  the default project) whose email starts with what you type, with their
  workspaces and roles, and whether they're operators. Up to 50 by email.
  Password hashes, factors and other secrets are never returned.

## Suspending a workspace

Suspend a workspace when a customer must stop now (abuse, fraud, unpaid
bills) but may come back. A reason is required; operators see it, the
customer doesn't.

While suspended:

- its members get `403 workspace_suspended` from the Admin API, and the
  dashboard tells them the workspace is suspended. Members of other
  workspaces too land in one that isn't;
- its projects' end users can't sign up, sign in (any method), refresh a
  session or call `/v1/me` with their access token: `403 project_suspended`.
  OpenID Connect relying parties and machine clients of its projects get
  the same from `/oauth2/token`;
- nothing is deleted and sessions are kept, so lifting the suspension
  restores everything as it was, the same refresh tokens included.

Access tokens already issued stay valid until they expire (the access
token lifetime, 10 minutes by default) for SDKs that verify them locally
against the JWKS, since nothing changes in the token. To cut those off at
once as well, use the project's kill switch
(`POST /v1/admin/sessions/revoke` `{"all": true}` with the project in the
`Og-Auth-Project` header), which strict-mode SDKs act on through the
revocation feed; users then sign in again after the suspension is lifted.

A suspension reaches the node that made it at once and other nodes within
5 seconds: the refresh path reads it from a short-lived per-project cache,
so it costs no extra database round trip.

## Deleting a workspace

Only operator owners can, and they type the workspace's slug to confirm
(`?confirm=<slug>` in the API). Deleting:

1. revokes every session in all the workspace's projects, both
   environments, and publishes the revocations on the feed, so SDKs in
   strict mode drop them at once;
2. deletes the projects, with their users, apps, API keys, webhooks and
   settings;
3. deletes the workspace, its memberships and invitations.

Members keep their dashboard accounts. An instance-level audit entry,
`workspace.deleted`, records the slug, the number of projects and of
sessions revoked. It can't be undone.

## API

| Endpoint | Does |
|---|---|
| `GET /v1/admin/platform/overview` | The overview |
| `GET /v1/admin/workspaces?q=&suspended=` | Every workspace, filtered |
| `GET /v1/admin/workspaces/{id}` | A workspace in detail |
| `PATCH /v1/admin/workspaces/{id}` `{plan}` | Sets the plan |
| `POST /v1/admin/workspaces/{id}/suspend` `{reason}` | Suspends it (again: replaces the reason) |
| `POST /v1/admin/workspaces/{id}/unsuspend` | Lifts the suspension |
| `DELETE /v1/admin/workspaces/{id}?confirm=<slug>` | Deletes it (operator owners) |
| `GET /v1/admin/platform/accounts?q=` | Searches dashboard accounts by email prefix |

```sh
curl -X POST "$OG/v1/admin/workspaces/$WORKSPACE_ID/suspend" \
  -H "Authorization: Bearer $OPERATOR_TOKEN" -d '{"reason": "Chargeback, ticket 4411"}'
```

Suspensions, lifts, plan changes and deletions go to the deployment's
audit log (`workspace.suspended`, `workspace.unsuspended`,
`workspace.plan_set`, `workspace.deleted`), read with
`GET /v1/admin/audit-events?instance=true`.
