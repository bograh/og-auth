import { createOgAuth } from "@og-auth/js";
import { FakeOgAuth } from "@og-auth/js/testing";
import { OgAuthProvider } from "@og-auth/react";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test } from "vitest";

import { HostedApp } from "./App";
import { toBrand } from "./brand";

let server: FakeOgAuth;

beforeEach(() => {
  server = new FakeOgAuth();
  window.history.replaceState(null, "", "/hosted/?app=" + server.appId);
});

const renderApp = () => {
  const client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch });
  return render(
    <OgAuthProvider client={client}>
      <HostedApp />
    </OgAuthProvider>,
  );
};

test("signed out: sign in, or switch to sign-up", async () => {
  renderApp();
  expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
  expect(await screen.findByText("Acme")).toBeInTheDocument();
  await waitFor(() => expect(document.title).toBe("Sign in to Acme"));
  await userEvent.setup().click(screen.getByRole("link", { name: "Create an account" }));
  expect(await screen.findByRole("heading", { name: "Create your account" })).toBeInTheDocument();
});

test("a third-party sign-in: sign in, consent, and back to the app", async () => {
  window.history.replaceState(null, "", "/hosted/?app=" + server.appId + "&og_action=authorize&og_token=req-1");
  renderApp();
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Email"), server.user.email);
  await user.type(screen.getByLabelText("Password"), server.password);
  await user.click(screen.getByRole("button", { name: "Sign in" }));
  await user.click(await screen.findByRole("button", { name: "Allow" }));
  await waitFor(() => expect(server.decisions).toEqual([true]));
});

test("signed in without a request: the account page", async () => {
  server.cookie = true;
  renderApp();
  expect(await screen.findByRole("heading", { name: "Your account" })).toBeInTheDocument();
});

test("branded: logo, colours, language and the app's own texts", async () => {
  const brand = toBrand({
    logo_url: "https://cdn.acme.example/logo.svg", color_primary: "#1d4ed8", locale: "fr",
    strings: { signInTitle: "Connexion", continueWith: "Continuer avec {1}", notAKey: "ignored" },
  });
  const client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch });
  render(
    <OgAuthProvider client={client} appearance={brand.appearance} localization={brand.localization}>
      <HostedApp brand={brand} />
    </OgAuthProvider>,
  );
  expect(await screen.findByRole("heading", { name: "Connexion" })).toBeInTheDocument();
  expect(screen.getByRole("img")).toHaveAttribute("src", "https://cdn.acme.example/logo.svg");
  await waitFor(() => expect(document.documentElement.lang).toBe("fr"));
  expect(brand.localization.continueWith?.("Google")).toBe("Continuer avec Google");
  expect(document.querySelector(".ogauth-root")?.getAttribute("style")).toContain("#1d4ed8");
});
