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
| `<UserButton>` | Avatar menu with sign-out |
| `<SignedIn>`, `<SignedOut>` | Render by auth state. Neither renders while the session is being restored, so the wrong UI never flashes |
| `<RequireRole role="…">` | Hides UI from users without the role. This is not access control: your API must check the role too |
| `<RedirectToSignIn url="…">` | Sends signed-out visitors to your sign-in page |
| `useSession()` | `isSignedIn`, `session`, `getToken()`, `fetch`, `signOut()` |
| `useUser()` | The profile, `update()` and `reload()` |
| `useSignIn()`, `useSignUp()` | The same flows, headless, for your own forms |

### Theming

Use the `appearance` prop on the provider or on a single component:

```tsx
<OgAuthProvider appearance={{ variables: { colorPrimary: "#7c3aed", borderRadius: "4px" } }} …>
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
