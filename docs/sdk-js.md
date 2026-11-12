# JavaScript and React SDKs

## `@og-auth/react`

```tsx
<OgAuthProvider issuer="https://auth.example.com" appId="<app id>">
  <SignedIn><UserButton /><App /></SignedIn>
  <SignedOut><SignIn signUpUrl="/signup" /></SignedOut>
</OgAuthProvider>
```

| Export | Purpose |
|---|---|
| `<SignIn>` | Password sign-in, two-step codes and recovery codes, social buttons, forgot password, and the reset form opened from the email link |
| `<SignUp>` | Registration, then "check your email" with resend |
| `<UserButton>` | Avatar menu with sign-out, and an optional "Manage account" item |
| `<UserProfile>` | The account page: profile, email, password, two-step (authenticator apps, passkeys, recovery codes), linked accounts, devices, data download, account deletion. Asks for the password again when the server wants fresh authentication |
| `<SessionList>` | Signed-in devices, each with sign-out |
| `<MfaSetup>` | Authenticator-app setup on its own |
| `<MfaEnrollment>` | The set-up step `<SignIn>` shows when a policy requires two-step verification (see [MFA policies](mfa-policies.md)) |
| `<OrganizationSwitcher>` | Choose the active organization |
| `<SignedIn>`, `<SignedOut>` | Render by auth state. Neither renders while the session is being restored, so the wrong UI never flashes |
| `<RequireRole role="…">` | Hides UI from users without the role. This is not access control: your API must check the role too |
| `<RedirectToSignIn url="…">` | Sends signed-out visitors to your sign-in page |
| `useSession()` | `isSignedIn`, `session`, `getToken()`, `fetch`, `signOut()` |
| `useUser()` | The profile, `update()` and `reload()` |
| `useSignIn()`, `useSignUp()` | The same flows, headless, for your own forms |
| `useSessions()` | Devices, `revoke()`, `revokeOthers()` |
| `useOrganization()` | `orgId`, `organizations`, `switchTo()` |

`<SignIn>` also offers "Email me a sign-in link" (magic links) and "Sign
in with a passkey" when the browser supports passkeys. It handles a passkey
as the second step, too. Turn these off with `magicLink={false}` and
`passkeys={false}`.

For one-time codes, pass `codes="email"`, `codes="phone"` or
`codes="both"`. That adds "Email me a code", which sends a code to the
address typed in (and signs up an address that has no account), and "Text
me a code", which asks for a phone number the user has already verified.
Codes are off by default.

### Translation

Pass `localization` to the provider to replace any of the components'
text. Keys you leave out stay English. `en` is exported as the full list.

```tsx
<OgAuthProvider localization={{ signInTitle: "Connexion", signIn: "Se connecter" }} …>
```

Every component is checked with axe-core for WCAG 2.1 A/AA issues.

### Theming

Use the `appearance` prop on the provider or on a single component:

```tsx
<OgAuthProvider appearance={{ variables: { colorPrimary: "#7c3aed", borderRadius: "4px" } }} …>
```

The components are light by default. `theme: "dark"` switches them to dark,
and `theme: "auto"` follows the visitor's system setting; colours you set in
`variables` still win. When the provider and a component both set a theme,
the component's applies.

```tsx
<OgAuthProvider appearance={{ theme: "auto" }} …>
```

You can also override the `--ogauth-*` CSS variables on `.ogauth-root` from
your own stylesheet.

## `@og-auth/js`

`@og-auth/js` is the framework-agnostic client the React SDK is built on.
It is 3 kB gzipped, against a 15 kB budget.

```ts
const auth = createOgAuth({ issuer, appId });
const action = await auth.start(); // restores the session; handles email links
const res = await auth.fetch("/api/orders"); // token attached, one retry after a 401
```

- **Where tokens live.** The refresh token is in an `HttpOnly` cookie the
  page cannot read. The access token is kept in memory only, never in
  `localStorage`.
- **Silent refresh.** Tokens refresh a minute before they expire.
  Concurrent callers share one request.
- **Across tabs.** Tabs coordinate with the Web Locks API and
  `BroadcastChannel`: one tab refreshes and the others adopt its token.
  Signing out in one tab signs out all of them.
- **Email and social links.** Links from emails and social sign-in
  redirects arrive as `og_action` / `og_token` query parameters. `start()`
  consumes them and removes them from the address bar.
- **Server-side rendering.** Importing either package touches no browser
  globals, so both are safe during server-side rendering.
- **Passkeys (SDK-JS-4).** `signInWithPasskey()`, `registerPasskey()` and
  `verifyMfaWithPasskey()` run the WebAuthn ceremony and handle the binary
  encoding.
- **One-time codes (AUTH-5).** Call
  `requestSignInCode({ email })` or `requestSignInCode({ phone })`, then
  `verifySignInCode(codeToken, code)`. SMS goes only to numbers the user
  verified with `addPhone(phone)` and `verifyPhone(codeToken, code)`.
  Requests answer the same whether or not an account exists. Each code
  works with its token only, with five tries in ten minutes.
- **Account management.** The client also covers `requestMagicLink()`,
  `reauthenticate()`, `listIdentities()` / `linkIdentity()` /
  `unlinkIdentity()`, `listOrganizations()` / `switchOrganization()`,
  `acceptInvitation()` and `exportMyData()`.
