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

- 💾 **ZERO Data Loss Persistence**: Ships with an asynchronous `SQLiteStorageAdapter` ensuring all telemetry and breach evidence survives server restarts flawlessly.
- 🛡️ **DoS & Abuse Protection**: Native integration with `@fastify/rate-limit` blocks ingestion floods instantly.
- 🔐 **API Key Multi-Tenancy**: Built-in tenant isolation allows you to secure multiple enterprise clients through unified `x-api-key` routing.
- 📡 **Server-Sent Events (SSE)**: Streams live breach alerts instantly to any connected security operations center (SOC).

## 📦 Installation

```bash
npm install @bhaveshbhardwaj7/adbis-control-plane
```

## 🛠️ Lightning Fast Setup

```typescript
import { createServer } from "@bhaveshbhardwaj7/adbis-control-plane";

// Spin up a production-grade detection backend in 3 lines
const app = await createServer({
  apiSecret: process.env.ADBIS_API_SECRET // Enables zero-trust API Key validation
});

await app.listen({ port: 8000 });
console.log("🛡️ ADBIS Control Plane Active on port 8000");
```

### Unstoppable Automated Response
Automatically ingest `containment` webhooks and deploy pre-configured counter-measures against active attackers before they can exfiltrate your databases.

---
<div align="center">
  <b>The ultimate defense matrix for modern web applications.</b><br/>
  <i>#backend #cybersecurity #fastify #threatintel #sqlite #adbis #incidentresponse #zerotrust</i>
</div>

## 🌐 Universal Web Architecture

ADBIS is a completely **framework-agnostic** universal security product. It does not depend on any specific application structure, backend framework, or frontend library. It is completely decoupled from any hardcoded application logic and works with any website.