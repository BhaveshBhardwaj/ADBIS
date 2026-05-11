import { createServer } from "./server.js";
export * from "./runtime.js";
export * from "./server.js";
async function main() {
    const app = await createServer();
    const port = Number(process.env.PORT || 8000);
    const host = process.env.HOST || "0.0.0.0";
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
//# sourceMappingURL=index.js.map