# Machine-to-machine tokens

Services that call your APIs as themselves, with no user involved, use the
OAuth 2.0 client credentials grant (M2M-2). Each service is a machine app
with its own secret, audience and scopes.

Admin API keys are a different thing: they call Og-Auth's Admin API. A
machine app's tokens are for **your** APIs.

## Set up a machine app

In the dashboard, go to **Apps → New app** and choose **Machine to
machine**. Set:

- **Audience:** the API the service calls, e.g. `https://api.example.com`.
  It becomes the token's `aud`.
- **Allowed scopes:** what the service may do, e.g. `invoices:read`.

Then choose **Add client secret** and store the secret with the service.
Through the Admin API:

```sh
curl -X POST "$OG/v1/admin/apps" -H "Authorization: Bearer $KEY" \
  -d '{"name":"Billing worker","type":"m2m","audience":"https://api.example.com","allowed_scopes":["invoices:read","invoices:write"]}'
curl -X POST "$OG/v1/admin/apps/$APP_ID/client-secret" -H "Authorization: Bearer $KEY"
```

## Get a token

```sh
curl -u "$APP_ID:$SECRET" -d grant_type=client_credentials -d scope=invoices:read \
  "$OG/oauth2/token"
```

```json
{ "access_token": "eyJ…", "token_type": "Bearer", "expires_in": 600, "scope": "invoices:read" }
```

- Leave out `scope` to get every allowed scope. Asking for a scope that
  isn't allowed fails with `invalid_scope`.
- Tokens last the app's `access_ttl` (10 minutes by default). There is no
  refresh token: ask again when the token expires.
- The Go SDK does this for you, caching the token:

```go
cc := &ogauth.ClientCredentials{Issuer: "https://auth.example.com", ClientID: appID, ClientSecret: secret}
token, err := cc.Token(ctx) // also fits the gRPC credentials helper
```

The token is an `at+jwt` signed with the usual keys:

| Claim | Value |
|---|---|
| `sub`, `client_id` | The machine app's ID |
| `aud` | The configured audience |
| `scope` | Granted scopes, space-separated |
| `pid` | The project |

It has no `sid`, `amr` or `roles`. It represents the service, not a user,
so Og-Auth's own `/v1` API refuses it.

## Accept tokens in your API

Verifiers refuse machine tokens unless you turn them on, so an API for
users never mistakes a service for a user. Set the audience to the machine
app's audience:

```go
v, _ := ogauth.NewVerifier(ctx, ogauth.Config{
	Issuer: "https://auth.example.com", Audience: "https://api.example.com", AcceptMachineTokens: true,
})
mux.Handle("/invoices", v.Middleware()(ogauth.RequireScope("invoices:read")(handler)))
```

```ts
const v = await createVerifier({ issuer, audience: "https://api.example.com", acceptMachineTokens: true });
app.get("/invoices", expressAuth(v, requireScope("invoices:read")), handler);
```

```python
v = Verifier(issuer, "https://api.example.com", accept_machine_tokens=True)
claims = v.verify(token)
if claims.is_machine and claims.has_scope("invoices:read"): ...
```

An API that serves both users and services can tell them apart with
`IsMachine()` / `clientId` / `is_machine`.

## Revocation and rotation

- Creating a new client secret stops the old one at once. Tokens already
  issued stay valid until they expire. Deleting the app does the same.
- The kill switch (REV-4) applies to machine tokens too: verifiers in strict
  mode refuse tokens issued before it.
- Every token issued is in the audit log as `oauth.client_credentials`,
  with the app as the actor.
