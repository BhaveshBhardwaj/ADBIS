import test from "node:test";
import assert from "node:assert/strict";
import { createDashboardDocument } from "./index.js";

test("createDashboardDocument embeds runtime URLs", () => {
  const html = createDashboardDocument({
    title: "ADBIS Test",
    snapshotUrl: "/snapshot",
    streamUrl: "/stream",
  });

  assert.match(html, /ADBIS Test/);
  assert.match(html, /\/snapshot/);
  assert.match(html, /\/stream/);
});
