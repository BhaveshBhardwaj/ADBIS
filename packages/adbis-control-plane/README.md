<div align="center">
  <h1>⚙️ ADBIS Control Plane</h1>
  <p><b>The High-Performance, Asynchronous Incident Response Backend</b></p>
  
  [![npm version](https://img.shields.io/npm/v/@bhaveshbhardwaj7/adbis-control-plane?style=for-the-badge&color=blue)](https://www.npmjs.com/package/@bhaveshbhardwaj7/adbis-control-plane)
  [![License](https://img.shields.io/npm/l/@bhaveshbhardwaj7/adbis-control-plane?style=for-the-badge)](https://github.com/BhaveshBhardwaj/ADBIS)
</div>

<br/>

> **ADBIS (Advanced Data Breach Detection & Incident Response System)** is a next-generation, real-time security framework. `@bhaveshbhardwaj7/adbis-control-plane` is the state machine and central nervous system. It ingests thousands of telemetry events per second, enforces containment actions, and persists state flawlessly.

## 🔥 Why ADBIS Control Plane?

Transform your backend into a fortress. The control plane doesn't just monitor traffic; it acts as an **Active Security State Machine** capable of blacklisting IPs, freezing sessions, and locking down data exports in real-time.

- 💾 **Persistence**: Ships with an asynchronous `SQLiteStorageAdapter` that keeps telemetry and evidence across restarts. The default storage is in memory.
- 🛡️ **DoS & Abuse Protection**: Native integration with `@fastify/rate-limit` blocks ingestion floods instantly.
- 🔐 **API Key Multi-Tenancy**: Built-in tenant isolation allows you to secure multiple enterprise clients through unified `x-api-key` routing.
- 📡 **Server-Sent Events (SSE)**: Streams live breach alerts instantly to any connected security operations center (SOC).

## 📦 Installation

```bash
npm install @bhaveshbhardwaj7/adbis-control-plane
```

## 🛠️ Lightning Fast Setup

```typescript
import { createServer, SQLiteStorageAdapter } from "@bhaveshbhardwaj7/adbis-control-plane";

// Spin up a production-grade detection backend in 3 lines
const app = await createServer({
  apiSecret: process.env.ADBIS_API_SECRET, // Without it, nothing is authenticated
  storage: new SQLiteStorageAdapter("adbis.sqlite"), // Without it, data is kept in memory
  trustProxy: false, // true only behind a proxy that sets the client's address
});

await app.listen({ port: 8000 });
console.log("🛡️ ADBIS Control Plane Active on port 8000");
```

### Authentication

With `apiSecret` set, every route except `/health` needs the secret:

- **Services** send it as `X-API-Key` or as a bearer token.
- **Browsers** ask for it when you open `/dashboard`. Use any user name and the secret as the password.
- **Telemetry** from the live client can be signed instead, because a website can't keep a secret. Let your own
  backend compute `HMAC-SHA256(secret, siteKey + ":" + sentAt)` in hex, and return it from the client's
  `integrations.signatureProvider`. The signature is valid for five minutes and doesn't cover the events.

### Run it directly

`node dist/index.js` reads `ADBIS_API_SECRET`, `ADBIS_DB` (a SQLite file), `ADBIS_TRUST_PROXY`, `HOST` and `PORT`.
Without a secret it only listens on `127.0.0.1`.

### Unstoppable Automated Response
Automatically ingest `containment` webhooks and deploy pre-configured counter-measures against active attackers before they can exfiltrate your databases.

---
<div align="center">
  <b>The ultimate defense matrix for modern web applications.</b><br/>
  <i>#backend #cybersecurity #fastify #threatintel #sqlite #adbis #incidentresponse #zerotrust</i>
</div>

## 🌐 Universal Web Architecture

ADBIS is a completely **framework-agnostic** universal security product. It does not depend on any specific application structure, backend framework, or frontend library. It is completely decoupled from any hardcoded application logic and works with any website.