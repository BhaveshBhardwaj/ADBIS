import { createServer } from "node:http";
import { createDashboardDocument } from "./index.js";
const server = createServer((_request, response) => {
    response.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
    });
    response.end(createDashboardDocument({
        title: "ADBIS Preview Dashboard",
        snapshotUrl: "/dashboard/snapshot",
        streamUrl: "/dashboard/stream",
        actionsUrl: "/actions",
    }));
});
const port = Number(process.env.PORT || 4173);
server.listen(port, () => {
    // eslint-disable-next-line no-console
    console.log(`ADBIS dashboard preview listening on http://localhost:${port}`);
});
//# sourceMappingURL=preview.js.map