import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

import { ServerStatus } from "./ServerStatus";

function renderWithResponse(response: Response | Error) {
  vi.stubGlobal(
    "fetch",
    vi.fn(() => (response instanceof Error ? Promise.reject(response) : Promise.resolve(response))),
  );
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <ServerStatus />
    </QueryClientProvider>,
  );
}

function readiness(status: number, postgres: "ok" | "fail", redis: "ok" | "fail") {
  const body = { status: status === 200 ? "ok" : "unavailable", checks: { postgres, redis } };
  return new Response(JSON.stringify(body), { status });
}

afterEach(() => vi.unstubAllGlobals());

test("shows every dependency as connected when the server is ready", async () => {
  renderWithResponse(readiness(200, "ok", "ok"));
  const items = await screen.findAllByRole("listitem");
  expect(items).toHaveLength(2);
  expect(within(items[0]!).getByText("PostgreSQL")).toBeInTheDocument();
  expect(within(items[0]!).getByText("Connected")).toBeInTheDocument();
  expect(within(items[1]!).getByText("Redis")).toBeInTheDocument();
  expect(within(items[1]!).getByText("Connected")).toBeInTheDocument();
});

test("a 503 still reports which dependency is down", async () => {
  renderWithResponse(readiness(503, "ok", "fail"));
  const items = await screen.findAllByRole("listitem");
  expect(within(items[0]!).getByText("Connected")).toBeInTheDocument();
  expect(within(items[1]!).getByText("Unreachable")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("explains when the server cannot be reached", async () => {
  renderWithResponse(new TypeError("Failed to fetch"));
  expect(await screen.findByRole("alert")).toHaveTextContent("Can’t reach the Og-Auth server");
  expect(screen.queryByRole("listitem")).not.toBeInTheDocument();
});

test("treats an unexpected status as unreachable rather than trusting the body", async () => {
  renderWithResponse(new Response("<html>gateway error</html>", { status: 502 }));
  expect(await screen.findByRole("alert")).toBeInTheDocument();
});
