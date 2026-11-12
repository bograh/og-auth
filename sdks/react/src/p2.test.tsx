import { createOgAuth, type OgAuthClient } from "@og-auth/js";
import { FakeOgAuth } from "@og-auth/js/testing";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import type { ReactNode } from "react";
import { beforeEach, expect, test, vi } from "vitest";

import { OAuthConsent, OgAuthProvider, OrganizationSwitcher, SessionList, SignIn, SignUp, UserProfile, type Localization } from "./index";

let server: FakeOgAuth;
let client: OgAuthClient;

beforeEach(() => {
  server = new FakeOgAuth();
  server.cookie = true;
  client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch });
  window.history.replaceState(null, "", "/");
});

const app = (children: ReactNode, localization?: Localization) => (
  <OgAuthProvider client={client} {...(localization ? { localization } : {})}>
    {children}
  </OgAuthProvider>
);

/** UI-5: no WCAG 2.1 A/AA violations that axe can detect. */
async function expectAccessible(container: HTMLElement) {
  const result = await axe.run(container, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] }, rules: { "color-contrast": { enabled: false } } });
  expect(result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
}

test("SessionList shows devices and signs one out", async () => {
  const { container } = render(app(<SessionList />));
  const list = await screen.findByRole("list");
  await within(list).findByText("Safari on iOS");
  expect(within(list).getByText("This device")).toBeInTheDocument();
  expect(within(list).getByText(/Active 3 h ago · Accra, GH · 203.0.113.9/)).toBeInTheDocument();
  await expectAccessible(container);
  await userEvent.setup().click(within(list).getByRole("button", { name: "Sign out" }));
  await waitFor(() => expect(screen.queryByText("Safari on iOS")).not.toBeInTheDocument());
  expect(screen.getByText("You’re not signed in anywhere else.")).toBeInTheDocument();
});

test("UserProfile: turn on two-step verification and see the recovery codes", async () => {
  const { container } = render(app(<UserProfile />));
  const user = userEvent.setup();
  await screen.findByRole("heading", { name: "Your account" });
  await expectAccessible(container);
  await user.click(screen.getByRole("tab", { name: "Security" }));
  expect(screen.getByRole("heading", { name: "Two-step verification: Off" })).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Add authenticator app" }));
  await user.click(await screen.findByRole("button", { name: "Add authenticator app" }));
  expect(await screen.findByLabelText("Setup key")).toHaveValue("JBSWY3DPEHPK3PXP");
  await user.type(screen.getByLabelText("Code"), "000000");
  await user.click(screen.getByRole("button", { name: "Turn on" }));
  expect(await screen.findByText(/That code is incorrect/)).toBeInTheDocument();
  await user.clear(screen.getByLabelText("Code"));
  await user.type(screen.getByLabelText("Code"), "123456");
  await user.click(screen.getByRole("button", { name: "Turn on" }));
  expect(await screen.findByText("aaaa-bbbb-cccc-dddd")).toBeInTheDocument();
  await expectAccessible(container);
});

test("UserProfile: deleting the account asks for the password when the session is stale", async () => {
  server.requireReauth = true;
  let deleted = false;
  render(app(<UserProfile onAccountDeleted={() => (deleted = true)} />));
  const user = userEvent.setup();
  await screen.findByRole("heading", { name: "Your account" });
  const del = screen.getByRole("button", { name: "Delete account" });
  expect(del).toBeDisabled(); // typed confirmation first
  await user.type(screen.getByLabelText(/Type DELETE to confirm/), "DELETE");
  await user.click(del);
  await screen.findByRole("heading", { name: "Confirm it’s you" });
  await user.type(screen.getByLabelText("Password"), server.password);
  await user.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(deleted).toBe(true));
  expect(server.count("/v1/me/reauthenticate")).toBe(1);
});

test("OrganizationSwitcher lists organizations and switches", async () => {
  server.orgs = [{ organization: { id: "org-1", name: "Acme Ltd", slug: "acme" }, role: "admin" }];
  render(app(<OrganizationSwitcher />));
  const select = await screen.findByLabelText("Switch organization");
  await waitFor(() => expect(within(select).getByRole("option", { name: "Acme Ltd" })).toBeInTheDocument());
  await userEvent.setup().selectOptions(select, "org-1");
  await waitFor(() => expect(client.getState().claims?.org_id).toBe("org-1"));
});

test("SignIn: magic link option", async () => {
  server.cookie = false;
  render(app(<SignIn />));
  const user = userEvent.setup();
  await screen.findByRole("heading", { name: "Sign in" });
  await user.click(screen.getByRole("button", { name: "Email me a sign-in link" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Enter your email address first.");
  await user.type(screen.getByLabelText("Email"), "dana@example.com");
  await user.click(screen.getByRole("button", { name: "Email me a sign-in link" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Check dana@example.com for a sign-in link.");
});

test("every component can be translated, and stays accessible", async () => {
  server.cookie = false;
  const fr: Localization = { signInTitle: "Connexion", signIn: "Se connecter", email: "Adresse e-mail", password: "Mot de passe", signUpTitle: "Créer un compte" };
  const { container } = render(app(<><SignIn /><SignUp /></>, fr));
  expect(await screen.findByRole("heading", { name: "Connexion" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Créer un compte" })).toBeInTheDocument();
  expect(screen.getAllByLabelText("Adresse e-mail")).toHaveLength(2);
  // Untranslated keys fall back to English.
  expect(screen.getByRole("button", { name: "Forgot password?" })).toBeInTheDocument();
  await expectAccessible(container);
});

test("OAuthConsent asks once, then sends the browser back to the app", async () => {
  window.history.replaceState(null, "", "/?og_action=authorize&og_token=req-1");
  const navigate = vi.fn<(url: string) => void>();
  const { container } = render(app(<OAuthConsent navigate={navigate}><p>Portal home</p></OAuthConsent>));
  const user = userEvent.setup();

  expect(await screen.findByRole("heading", { name: "Acme Forum wants to sign you in" })).toBeInTheDocument();
  const list = screen.getByRole("list", { name: "What this allows" });
  expect(list).toHaveTextContent("Confirm who you are");
  expect(list).toHaveTextContent("See your email address");
  await expectAccessible(container);
  await user.click(screen.getByRole("button", { name: "Allow" }));
  await waitFor(() => expect(navigate).toHaveBeenCalledWith("https://rp.example.com/cb?code=c-1&state=s"));
  expect(server.decisions).toEqual([true]);
});

test("OAuthConsent with prompt=none: no page, just an answer", async () => {
  // Signed out: login_required, without showing a sign-in form.
  server.cookie = false;
  window.history.replaceState(null, "", "/?og_action=authorize&og_token=req-1&og_prompt=none");
  const navigate = vi.fn<(url: string) => void>();
  const first = render(app(<OAuthConsent navigate={navigate}><p>Portal home</p></OAuthConsent>));
  await waitFor(() => expect(navigate).toHaveBeenCalledWith("https://rp.example.com/cb?error=login_required&state=s"));
  expect(screen.queryByRole("heading", { name: "Sign in" })).toBeNull();
  expect(server.silentFailures).toBe(1);
  expect(window.location.search).toBe("");
  first.unmount();
});

test("OAuthConsent with prompt=none, signed in: approved without a page", async () => {
  // The server decides whether it can be (consent, re-authentication, MFA).
  window.history.replaceState(null, "", "/?og_action=authorize&og_token=req-1&og_prompt=none");
  const again = vi.fn<(url: string) => void>();
  render(app(<OAuthConsent navigate={again}><p>Portal home</p></OAuthConsent>));
  await waitFor(() => expect(again).toHaveBeenCalledWith("https://rp.example.com/cb?code=c-1&state=s"));
  expect(screen.queryByRole("button", { name: "Allow" })).toBeNull();
  expect(server.decisions).toEqual([true]);
});

test("OAuthConsent explains when the app requires two-step verification", async () => {
  server.authorization = { ...server.authorization, consent_required: false, new_scopes: [], mfa_required: true };
  window.history.replaceState(null, "", "/?og_action=authorize&og_token=req-1");
  const navigate = vi.fn<(url: string) => void>();
  const { container } = render(app(<OAuthConsent navigate={navigate}><p>Portal home</p></OAuthConsent>));
  expect(await screen.findByText(/Acme Forum requires two-step verification/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Allow" })).toBeNull();
  // Not approved behind the user's back.
  expect(server.decisions).toEqual([]);
  await expectAccessible(container);
  await userEvent.setup().click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(navigate).toHaveBeenCalledWith("https://rp.example.com/cb?error=access_denied"));
});

test("OAuthConsent lets the user set up two-step verification in place, then continues", async () => {
  server.authorization = { ...server.authorization, consent_required: false, new_scopes: [], mfa_required: true };
  window.history.replaceState(null, "", "/?og_action=authorize&og_token=req-1");
  const navigate = vi.fn<(url: string) => void>();
  render(app(<OAuthConsent navigate={navigate}><p>Portal home</p></OAuthConsent>));
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Add authenticator app" }));
  await user.type(await screen.findByLabelText("Code"), "123456");
  await user.click(screen.getByRole("button", { name: "Turn on" }));
  await user.click(await screen.findByRole("button", { name: "Done" }));
  // Asked again: now allowed, and consent was already given.
  await waitFor(() => expect(navigate).toHaveBeenCalledWith("https://rp.example.com/cb?code=c-1&state=s"));
  expect(server.decisions).toEqual([true]);
});

test("OAuthConsent skips the question when consent was already given", async () => {
  server.authorization = { ...server.authorization, consent_required: false, new_scopes: [] };
  window.history.replaceState(null, "", "/?og_action=authorize&og_token=req-1");
  const navigate = vi.fn<(url: string) => void>();
  render(app(<OAuthConsent navigate={navigate}><p>Portal home</p></OAuthConsent>));
  await waitFor(() => expect(navigate).toHaveBeenCalledTimes(1));
  expect(server.decisions).toEqual([true]);
  expect(screen.queryByRole("button", { name: "Allow" })).toBeNull();
});

test("OAuthConsent signs the user in first, and renders its children when idle", async () => {
  server.cookie = false;
  window.history.replaceState(null, "", "/?og_action=authorize&og_token=req-1");
  const navigate = vi.fn<(url: string) => void>();
  render(app(<OAuthConsent navigate={navigate}><p>Portal home</p></OAuthConsent>));
  const user = userEvent.setup();
  expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
  await user.type(screen.getByLabelText("Email"), server.user.email);
  await user.type(screen.getByLabelText("Password"), server.password);
  await user.click(screen.getByRole("button", { name: "Sign in" }));
  await user.click(await screen.findByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(navigate).toHaveBeenCalledWith("https://rp.example.com/cb?error=access_denied"));

  // A later page load, without a request in the URL, is a fresh client.
  cleanup();
  window.history.replaceState(null, "", "/");
  client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch });
  render(app(<OAuthConsent navigate={navigate}><p>Portal home</p></OAuthConsent>));
  expect(await screen.findByText("Portal home")).toBeInTheDocument();
});

test("SignIn offers single sign-on for work emails when asked to", async () => {
  server.cookie = false;
  render(app(<SignIn sso />));
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Use single sign-on" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Enter your work email address first.");
  await user.type(screen.getByLabelText("Email"), "kofi@gmail.example");
  await user.click(screen.getByRole("button", { name: "Use single sign-on" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("isn’t set up for this email domain");
  await user.clear(screen.getByLabelText("Email"));
  await user.type(screen.getByLabelText("Email"), "kofi@acme.example");
  await user.click(screen.getByRole("button", { name: "Use single sign-on" }));
  await waitFor(() => expect(server.calls.filter((c) => c.path === "/v1/sso/start")).toHaveLength(2));
  expect(server.calls.at(-1)?.body).toMatchObject({ app_id: server.appId, email: "kofi@acme.example" });
});

test("SignIn hides single sign-on by default", async () => {
  server.cookie = false;
  render(app(<SignIn />));
  await screen.findByRole("button", { name: "Sign in" });
  expect(screen.queryByRole("button", { name: "Use single sign-on" })).toBeNull();
});

test("SignIn with codes: an emailed code signs the user in", async () => {
  server.cookie = false;
  const onSignedIn = vi.fn();
  const { container } = render(app(<SignIn codes="email" onSignedIn={onSignedIn} />));
  const user = userEvent.setup();
  await screen.findByRole("heading", { name: "Sign in" });
  expect(screen.queryByRole("button", { name: "Text me a code" })).toBeNull();
  await user.type(screen.getByLabelText("Email"), "dana@example.com");
  await user.click(screen.getByRole("button", { name: "Email me a code" }));
  await screen.findByRole("heading", { name: "Enter your code" });
  expect(server.codeSentTo).toBe("dana@example.com");
  expect(screen.getByText("We sent a 6-digit code to dana@example.com. It expires in 10 minutes.")).toBeInTheDocument();
  await expectAccessible(container);
  await user.type(screen.getByLabelText("Code"), "000000");
  await user.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("That code is incorrect or has expired.");
  await user.click(screen.getByRole("button", { name: "Send a new code" }));
  expect(await screen.findByRole("status")).toHaveTextContent("A new code is on its way.");
  await user.clear(screen.getByLabelText("Code"));
  await user.type(screen.getByLabelText("Code"), " 246810 ");
  await user.click(screen.getByRole("button", { name: "Sign in" }));
  await waitFor(() => expect(onSignedIn).toHaveBeenCalled());
  expect(client.getState().status).toBe("signedIn");
});

test("SignIn with codes: a texted code, from the phone number form", async () => {
  server.cookie = false;
  render(app(<SignIn codes="both" />));
  const user = userEvent.setup();
  await screen.findByRole("heading", { name: "Sign in" });
  expect(screen.getByRole("button", { name: "Email me a code" })).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Text me a code" }));
  await user.type(await screen.findByLabelText("Phone number"), "+233201234567");
  await user.click(screen.getByRole("button", { name: "Send code" }));
  await screen.findByText("We sent a 6-digit code to +233201234567. It expires in 10 minutes.");
  expect(server.codeSentTo).toBe("+233201234567");
  await user.click(screen.getByRole("button", { name: "Back to sign in" }));
  await screen.findByLabelText("Password");
});

test("SignIn offers no codes by default", async () => {
  server.cookie = false;
  render(app(<SignIn />));
  await screen.findByRole("button", { name: "Sign in" });
  expect(screen.queryByRole("button", { name: "Email me a code" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Text me a code" })).toBeNull();
});
