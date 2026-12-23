import { createServer } from "./server.js";
import { SQLiteStorageAdapter } from "./storage/sqlite.js";

export * from "./runtime.js";
export * from "./server.js";
export { SQLiteStorageAdapter } from "./storage/sqlite.js";

async function main() {
  const apiSecret = process.env.ADBIS_API_SECRET;
  const port = Number(process.env.PORT || 8000);
  // Without a secret everyone who can reach the server controls it, so it stays on this computer.
  const host = process.env.HOST || (apiSecret ? "0.0.0.0" : "127.0.0.1");
  const app = await createServer({
    apiSecret,
    trustProxy: process.env.ADBIS_TRUST_PROXY === "true",
    storage: process.env.ADBIS_DB ? new SQLiteStorageAdapter(process.env.ADBIS_DB) : undefined,
  });
  if (!apiSecret) {
    app.log.warn("ADBIS_API_SECRET is not set, so requests are not authenticated");
  }
  await app.listen({ port, host });
  // eslint-disable-next-line no-console
  console.log(`ADBIS control-plane listening on http://${host}:${port}`);
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"))) {
  main().catch((error) => {
    // eslint-disable-next-line no-console
    console.error(error);
    process.exitCode = 1;
  });
}
