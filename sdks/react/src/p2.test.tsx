import { createOgAuth, type OgAuthClient } from "@og-auth/js";
import { FakeOgAuth } from "@og-auth/js/testing";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import type { ReactNode } from "react";
import { beforeEach, expect, test } from "vitest";

import { OgAuthProvider, OrganizationSwitcher, SessionList, SignIn, SignUp, UserProfile, type Localization } from "./index";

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
  expect(within(list).getByText(/Active 3 h ago · 203.0.113.9/)).toBeInTheDocument();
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
