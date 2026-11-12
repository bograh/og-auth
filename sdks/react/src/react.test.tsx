import { createOgAuth, type OgAuthClient } from "@og-auth/js";
import { FakeOgAuth } from "@og-auth/js/testing";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StrictMode, type ReactNode } from "react";
import { renderToString } from "react-dom/server";
import { beforeEach, expect, test, vi } from "vitest";

import { OgAuthProvider, RedirectToSignIn, RequireRole, SignedIn, SignedOut, SignIn, SignUp, UserButton, useSession, useUser } from "./index";

let server: FakeOgAuth;
let client: OgAuthClient;

beforeEach(() => {
  server = new FakeOgAuth();
  client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch });
  window.history.replaceState(null, "", "/");
});

function app(children: ReactNode) {
  return (
    <StrictMode>
      <OgAuthProvider client={client}>{children}</OgAuthProvider>
    </StrictMode>
  );
}

function Greeting() {
  const { user } = useUser();
  return <p>Hello {user?.display_name}</p>;
}

async function fillAndSubmit(fields: Record<string, string>, button: string) {
  const user = userEvent.setup();
  for (const [label, value] of Object.entries(fields)) {
    await user.clear(screen.getByLabelText(label));
    await user.type(screen.getByLabelText(label), value);
  }
  await user.click(screen.getByRole("button", { name: button }));
  return user;
}

test("the PRD example: signed-out visitors see the form, signing in shows the app", async () => {
  const onSignedIn = vi.fn();
  render(
    app(
      <>
        <SignedIn>
          <Greeting />
          <UserButton />
        </SignedIn>
        <SignedOut>
          <SignIn onSignedIn={onSignedIn} />
        </SignedOut>
      </>,
    ),
  );
  // Nothing flashes while the session is being restored.
  expect(screen.queryByText(/Hello/)).not.toBeInTheDocument();
  await screen.findByRole("heading", { name: "Sign in" });

  await fillAndSubmit({ Email: server.user.email, Password: server.password }, "Sign in");
  expect(await screen.findByText("Hello Dana")).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Sign in" })).not.toBeInTheDocument();
  expect(onSignedIn).toHaveBeenCalledOnce();

  // The account menu signs out.
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Account menu for Dana" }));
  expect(screen.getByRole("menu")).toHaveTextContent("dana@example.com");
  await user.click(screen.getByRole("menuitem", { name: "Sign out" }));
  await screen.findByRole("heading", { name: "Sign in" });
  expect(server.count("/v1/signout")).toBe(1);
});

test("an existing session is restored without showing the form", async () => {
  server.cookie = true;
  render(
    app(
      <>
        <SignedIn>
          <Greeting />
        </SignedIn>
        <SignedOut>
          <SignIn />
        </SignedOut>
      </>,
    ),
  );
  expect(await screen.findByText("Hello Dana")).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Sign in" })).not.toBeInTheDocument();
});

test("wrong credentials show the server's message and keep the email", async () => {
  render(app(<SignIn />));
  await fillAndSubmit({ Email: server.user.email, Password: "wrong-password" }, "Sign in");
  expect(await screen.findByRole("alert")).toHaveTextContent("Email or password is incorrect.");
  expect(screen.getByLabelText("Email")).toHaveValue(server.user.email);
});

test("two-step verification, including a recovery code", async () => {
  server.mfaCode = "123456";
  render(
    app(
      <>
        <SignedIn>
          <Greeting />
        </SignedIn>
        <SignedOut>
          <SignIn />
        </SignedOut>
      </>,
    ),
  );
  await screen.findByRole("heading", { name: "Sign in" });
  const user = await fillAndSubmit({ Email: server.user.email, Password: server.password }, "Sign in");

  await screen.findByRole("heading", { name: "Two-step verification" });
  expect(screen.getByLabelText("Code")).toHaveAttribute("autocomplete", "one-time-code");
  await user.type(screen.getByLabelText("Code"), "000000");
  await user.click(screen.getByRole("button", { name: "Verify" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("That code is incorrect or has expired.");

  await user.click(screen.getByRole("button", { name: "Use a recovery code" }));
  expect(screen.getByLabelText("Recovery code")).toHaveValue("");
  server.mfaCode = "abcd-efgh-jklm-npqr";
  await user.type(screen.getByLabelText("Recovery code"), "abcd-efgh-jklm-npqr");
  await user.click(screen.getByRole("button", { name: "Verify" }));
  expect(await screen.findByText("Hello Dana")).toBeInTheDocument();
  expect(server.last("/v1/mfa/challenge/verify").body).toMatchObject({ method: "recovery_code" });
});

test("an MFA policy: set up an authenticator, see the recovery codes, then sign in", async () => {
  server.mfaPolicy = true;
  render(
    app(
      <>
        <SignedIn>
          <Greeting />
        </SignedIn>
        <SignedOut>
          <SignIn />
        </SignedOut>
      </>,
    ),
  );
  await screen.findByRole("heading", { name: "Sign in" });
  const user = await fillAndSubmit({ Email: server.user.email, Password: server.password }, "Sign in");

  await screen.findByRole("heading", { name: "Set up two-step verification" });
  await user.click(screen.getByRole("button", { name: "Add authenticator app" }));
  expect(await screen.findByLabelText("Setup key")).toHaveValue("JBSWY3DPEHPK3PXP");
  await user.type(screen.getByLabelText("Code"), "000000");
  await user.click(screen.getByRole("button", { name: "Turn on" }));
  expect(await screen.findByText(/That code is incorrect/)).toBeInTheDocument();
  await user.clear(screen.getByLabelText("Code"));
  await user.type(screen.getByLabelText("Code"), "135790");
  await user.click(screen.getByRole("button", { name: "Turn on" }));

  // The codes stay on screen: the sign-in form is still mounted.
  expect(await screen.findByText("AAAA-BBBB-CCCC-DDDD")).toBeInTheDocument();
  expect(screen.queryByText("Hello Dana")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Done" }));
  expect(await screen.findByText("Hello Dana")).toBeInTheDocument();
});

test("forgot password, then the reset form opened from the emailed link", async () => {
  const { unmount } = render(app(<SignIn />));
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Forgot password?" }));
  await fillAndSubmit({ Email: server.user.email }, "Send reset link");
  expect(await screen.findByRole("status")).toHaveTextContent(`If an account exists for ${server.user.email}`);
  unmount();

  // The user clicks the link in the email.
  window.history.replaceState(null, "", "/?og_action=reset_password&og_token=good-token");
  client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch });
  render(app(<SignIn />));
  await screen.findByRole("heading", { name: "Choose a new password" });
  expect(window.location.search).toBe(""); // the token is gone from the address bar
  await fillAndSubmit({ "New password": "a-brand-new-passphrase" }, "Change password");
  expect(await screen.findByRole("status")).toHaveTextContent("Password changed. Sign in with your new password.");
  expect(server.last("/v1/password/reset").body).toEqual({ token: "good-token", new_password: "a-brand-new-passphrase" });
});

test("an expired reset link offers a way forward", async () => {
  window.history.replaceState(null, "", "/?og_action=reset_password&og_token=stale");
  render(app(<SignIn />));
  await screen.findByRole("heading", { name: "Choose a new password" });
  const user = await fillAndSubmit({ "New password": "a-brand-new-passphrase" }, "Change password");
  expect(await screen.findByRole("alert")).toHaveTextContent("This link is invalid or has expired. Request a new one.");
  await user.click(screen.getByRole("button", { name: "Request a new link" }));
  await screen.findByRole("heading", { name: "Reset your password" });
});

test("a confirmed email and a failed social sign-in are both explained", async () => {
  window.history.replaceState(null, "", "/?og_action=verify_email&og_token=good-token");
  const first = render(app(<SignIn />));
  expect(await screen.findByRole("status")).toHaveTextContent("Email confirmed. You can sign in now.");
  first.unmount();

  window.history.replaceState(null, "", "/?og_error=account_exists");
  client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch });
  render(app(<SignIn />));
  expect(await screen.findByRole("alert")).toHaveTextContent("An account with this email already exists.");
});

test("social providers enabled for the app get a button", async () => {
  const assign = vi.fn();
  vi.spyOn(client, "signInWith").mockImplementation(assign);
  render(app(<SignIn redirectUri="https://app.example.com/callback" signUpUrl="/signup" />));
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Continue with Google" }));
  expect(assign).toHaveBeenCalledWith("google", "https://app.example.com/callback");
  expect(screen.getByRole("button", { name: "Continue with Microsoft" })).toBeInTheDocument();
  // Generic OIDC providers use their name for the label and their slug in the URL.
  await user.click(screen.getByRole("button", { name: "Continue with Acme ID" }));
  expect(assign).toHaveBeenCalledWith("acme-id", "https://app.example.com/callback");
  expect(screen.getByRole("link", { name: "Create an account" })).toHaveAttribute("href", "/signup");
});

test("sign-up: field errors sit next to their field, success asks to check email", async () => {
  render(app(<SignUp signInUrl="/signin" />));
  const user = await fillAndSubmit({ Email: "new@example.com", Password: "short12345" }, "Create account");
  expect(await screen.findByRole("heading", { name: "Check your email" })).toBeInTheDocument();
  expect(screen.getByText(/We sent a confirmation link to new@example.com/)).toBeInTheDocument();
  expect(server.last("/v1/signup").body).toMatchObject({ app_id: server.appId, email: "new@example.com" });
  await user.click(screen.getByRole("button", { name: "Resend email" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Sent again.");
  expect(server.last("/v1/email/verify/resend").body).toMatchObject({ email: "new@example.com" });
});

test("sign-up: a server-side validation error is attached to the password field", async () => {
  // The browser's own minlength check is bypassed by a form submitted programmatically.
  render(app(<SignUp />));
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Email"), "new@example.com");
  const password = screen.getByLabelText("Password");
  password.removeAttribute("minlength");
  await user.type(password, "short");
  await user.click(screen.getByRole("button", { name: "Create account" }));
  await waitFor(() => expect(password).toHaveAttribute("aria-invalid", "true"));
  expect(password).toHaveAccessibleDescription("Password must be at least 10 characters.");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument(); // not duplicated as a banner
});

test("RequireRole shows content only to holders of the role", async () => {
  server.cookie = true;
  server.roles = ["editor"];
  render(
    app(
      <>
        <RequireRole role="editor">
          <p>Editor tools</p>
        </RequireRole>
        <RequireRole role="admin" fallback={<p>Admins only</p>}>
          <p>Admin tools</p>
        </RequireRole>
      </>,
    ),
  );
  expect(await screen.findByText("Editor tools")).toBeInTheDocument();
  expect(screen.getByText("Admins only")).toBeInTheDocument();
  expect(screen.queryByText("Admin tools")).not.toBeInTheDocument();
});

test("RedirectToSignIn sends signed-out visitors away, and leaves signed-in users alone", async () => {
  const assign = vi.fn();
  vi.stubGlobal("location", { ...window.location, assign, href: window.location.href });
  const first = render(app(<RedirectToSignIn url="/signin" />));
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/signin"));
  first.unmount();

  assign.mockClear();
  server.cookie = true;
  client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch });
  render(app(<><RedirectToSignIn url="/signin" /><SignedIn><p>in</p></SignedIn></>));
  await screen.findByText("in");
  expect(assign).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});

test("useSession exposes a working token getter", async () => {
  server.cookie = true;
  let getToken: (() => Promise<string | null>) | undefined;
  function Probe() {
    const session = useSession();
    getToken = session.getToken;
    return <p>{session.isSignedIn ? `session ${session.session?.id}` : "none"}</p>;
  }
  render(app(<Probe />));
  expect(await screen.findByText("session sess-1")).toBeInTheDocument();
  expect(await getToken?.()).toMatch(/^ey/);
});

test("the appearance prop themes components through CSS variables", async () => {
  render(
    <OgAuthProvider client={client} appearance={{ variables: { colorPrimary: "#7c3aed" } }}>
      <SignIn appearance={{ variables: { borderRadius: "0px" }, className: "my-signin" }} />
    </OgAuthProvider>,
  );
  const root = (await screen.findByRole("heading", { name: "Sign in" })).closest(".ogauth-root") as HTMLElement;
  expect(root).toHaveClass("my-signin");
  expect(root.style.getPropertyValue("--ogauth-color-primary")).toBe("#7c3aed");
  expect(root.style.getPropertyValue("--ogauth-radius")).toBe("0px");
  expect(root).not.toHaveClass("ogauth-dark");
});

test("appearance.theme picks a colour scheme, the innermost one winning", async () => {
  render(
    <OgAuthProvider client={client} appearance={{ theme: "dark" }}>
      <SignIn appearance={{ theme: "auto" }} />
    </OgAuthProvider>,
  );
  const root = (await screen.findByRole("heading", { name: "Sign in" })).closest(".ogauth-root") as HTMLElement;
  expect(root).toHaveClass("ogauth-auto");
  expect(root).not.toHaveClass("ogauth-dark");
});

test("renders on the server without touching browser globals (SDK-RE-6)", () => {
  const ssrClient = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch });
  const html = renderToString(
    <OgAuthProvider client={ssrClient}>
      <SignedIn>
        <p>private</p>
      </SignedIn>
      <SignedOut>
        <SignIn />
      </SignedOut>
    </OgAuthProvider>,
  );
  // Before the session is known, neither branch renders: no flash of the wrong UI.
  expect(html).not.toContain("private");
  expect(html).not.toContain("Sign in");
  expect(server.calls).toHaveLength(0);
});

test("hooks outside the provider fail with a clear message", () => {
  const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
  expect(() => render(<SignIn />)).toThrow(/inside <OgAuthProvider>/);
  spy.mockRestore();
});
