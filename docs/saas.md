# Hosted mode (running Og-Auth as a service)

Og-Auth can run as a hosted authentication service, the way Clerk or
WorkOS do: developers sign up on your deployment, create a workspace, and
build their apps' sign-in on it, without running anything themselves.

Hosted mode is off by default. A self-hosted deployment behaves exactly as
it always has.

## Turn it on

```yaml
saas:
  enabled: true               # OGAUTH_SAAS_ENABLED=true
  max_workspaces_per_user: 3  # OGAUTH_SAAS_MAX_WORKSPACES_PER_USER
```

With it on:

- `/` shows the landing page, which links to sign-up (see
  [configuration.md](configuration.md#landing-page)).
- The dashboard sign-in has a sign-up link. New accounts confirm their
  email address, then create a workspace.
- `GET /v1/platform` answers `{"self_serve": true}`, which is how the
  dashboard and the landing page know.

## Workspaces, projects and environments

A **workspace** belongs to a team. It owns **projects**, and each project
has two **environments**:

| | Production | Development |
|---|---|---|
| Slug | `acme-shop` | `acme-shop-dev` |
| Users, apps, keys, settings | its own | its own |
| Plan limit | monthly active users | users per environment |

Each environment is a full Og-Auth project, as described in
[projects.md](projects.md): separate users, apps, API keys, webhooks,
emails and settings. Customers sign in to production; developers build
against development. The dashboard switches between them from the
sidebar, and marks development with a banner. Deleting a project deletes
both environments. A workspace always keeps at least one project.

Creating a workspace also creates its first project, named after it, on
the **free** plan.

## Members and roles

Workspace members are dashboard accounts, so they are users of the
deployment's default project. Like operators, they must use two-step
verification before the dashboard opens (SEC-15).

| Role | Can |
|---|---|
| Owner | Everything an admin can, and make or unmake owners. A workspace always has at least one. |
| Admin | Configure every project in the workspace, create and delete projects, invite people, manage members. |
| Member | Read everything in the workspace's projects. Change nothing. |

Owners and admins invite people from **Members & plan**. The invitation
email links to the dashboard (`/dashboard/#/invite/<token>`; the token is
in the URL fragment, so it never reaches a server log or a `Referer`
header). It works for 7 days, once, and only for the account whose
confirmed email it was sent to. People without an account can create one
from the link.

### What members can't reach

A workspace member is held to their workspaces' projects, like an operator
limited to projects ([operations.md](operations.md)). They can't:

- enter the default project (where operators and dashboard accounts live)
  or another workspace's projects;
- see the operator list, the deployment's audit log or other workspaces;
- rotate the shared signing keys or use the instance-wide kill switch.

`GET /v1/admin/me` returns their role in the current project's workspace
as `workspace`, and `can_manage_projects: false`.

## Plans

| Plan | Projects | Members | Monthly active users | Users per development environment |
|---|---|---|---|---|
| Free | 2 | 3 | 10,000 | 100 |
| Pro | 10 | 25 | 100,000 | 500 |
| Enterprise | no limit | no limit | no limit | no limit |

- **Projects** count once, whatever their environments.
- **Members** include open invitations, which hold a seat until they're
  accepted, withdrawn or expire.
- **Monthly active users** are distinct users who signed in this calendar
  month (UTC), across the workspace's production environments. At the
  limit, new users can't be created in production: sign-ups, social and
  SSO first sign-ins, SCIM and imports get `403 plan_limit`. Users who
  already have accounts keep signing in.
- **Users per development environment** caps each development
  environment's user count the same way.

With Stripe configured, workspace owners upgrade to Pro and manage their
subscription from **Members & plan**, and the plan follows the
subscription; see [billing.md](billing.md). Enterprise, and any plan on a
deployment without billing, is set by the deployment's operators from the
dashboard's **Workspaces** page, or:

```sh
curl -X PATCH "$OG/v1/admin/workspaces/$WORKSPACE_ID" \
  -H "Authorization: Bearer $OPERATOR_TOKEN" -d '{"plan": "pro"}'
```

## API

| Endpoint | Who | Does |
|---|---|---|
| `GET /v1/platform` | anyone | Whether self-serve sign-up is on |
| `GET /v1/me/workspaces` | dashboard accounts | Their workspaces and roles |
| `POST /v1/me/workspaces` `{name}` | dashboard accounts (verified email) | Creates a workspace and its first project |
| `POST /v1/me/workspace-invites/accept` `{token}` | the invited account | Joins a workspace |
| `GET /v1/admin/workspace` | members | The current workspace, plan and usage |
| `PATCH /v1/admin/workspace` `{name}` | owners, admins | Renames it |
| `GET /v1/admin/workspace/members` | members | Members and open invitations |
| `POST /v1/admin/workspace/invites` `{email, role}` | owners, admins | Sends an invitation |
| `DELETE /v1/admin/workspace/invites/{id}` | owners, admins | Withdraws one |
| `PATCH /v1/admin/workspace/members/{user_id}` `{role}` | owners, admins | Changes a role |
| `DELETE /v1/admin/workspace/members/{user_id}` | owners, admins, or the member | Removes a member |
| `POST /v1/admin/workspace/billing/checkout` | owners | Starts upgrading to Pro ([billing.md](billing.md)) |
| `POST /v1/admin/workspace/billing/portal` | owners | Opens Stripe's billing portal |
| `GET /v1/admin/workspaces` | the deployment's owners and admins | Every workspace |
| `PATCH /v1/admin/workspaces/{id}` `{plan}` | the deployment's owners and admins | Sets a plan |

The workspace that `/v1/admin/workspace*` acts on is the one owning the
project the request is in (the `Og-Auth-Project` header, or the member's
first project).

The deployment's own operators manage workspaces from the dashboard's platform console: see [platform-console.md](platform-console.md).
