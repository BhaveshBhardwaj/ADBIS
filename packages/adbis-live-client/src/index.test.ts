import test from "node:test";
import assert from "node:assert/strict";
import { createClient } from "./index.js";

test("createClient maps legacy baseUrl to apiBaseUrl", () => {
  const client = createClient({
    siteKey: "site-1",
    baseUrl: "http://localhost:9000/",
  });

  assert.equal(client.options.apiBaseUrl, "http://localhost:9000");
  assert.deepEqual(client.getAlerts(), []);
});

