// @vitest-environment node
import { expect, test } from "vitest";

// SDK-RE-6 / SDK-JS: importing and constructing must not touch browser
// globals, so the SDK can be imported during server-side rendering.
test("can be imported, constructed and started without a browser", async () => {
  expect(typeof window).toBe("undefined");
  const { createOgAuth } = await import("./index");
  const auth = createOgAuth({ issuer: "https://auth.example.com", appId: "app" });
  expect(auth.getState().status).toBe("loading");
  expect(await auth.start()).toBeNull();
  expect(await auth.getToken()).toBeNull();
  auth.stop();
});
