<div align="center">
  <h1>🌌 ADBIS Dashboard</h1>
  <p><b>The Real-Time Acoustic & Visual Cyber-Defense Console</b></p>
  
  [![npm version](https://img.shields.io/npm/v/@bhaveshbhardwaj7/adbis-dashboard?style=for-the-badge&color=purple)](https://www.npmjs.com/package/@bhaveshbhardwaj7/adbis-dashboard)
  [![License](https://img.shields.io/npm/l/@bhaveshbhardwaj7/adbis-dashboard?style=for-the-badge)](https://github.com/BhaveshBhardwaj/ADBIS)
</div>

<br/>

> **ADBIS (Advanced Data Breach Detection & Incident Response System)** is a next-generation, real-time security framework. `@bhaveshbhardwaj7/adbis-dashboard` is the zero-dependency, lightning-fast UI interface that streams live threats directly to your security team.

## 🔥 Why ADBIS Dashboard?

Stop building complex React admin panels just to view security logs. The ADBIS Dashboard renders a stunning, glassmorphism-styled HTML UI using pure vanilla JavaScript. It embeds directly into the ADBIS Control Plane with zero build steps!

- 🚨 **Acoustic Breach Alarms**: Integrates the Web Audio API to synthesize an immediate audible siren the second a `CRITICAL` or `HIGH` breach streams in via SSE. Your SOC team will never miss an attack.
- ⚡ **Zero-Dependency Streaming**: Utlizes Server-Sent Events (SSE) with robust exponential backoff algorithms to survive spotty networks.
- 🔍 **Live Regex Filtering**: Real-time frontend text searching across thousands of ingested anomalies. 
- 🛡️ **XSS Bulletproof**: Complete frontend payload sanitization via strict `.replaceAll()` escaping protocols, neutralizing malicious payload injections automatically.

## 📦 Installation

```bash
npm install @bhaveshbhardwaj7/adbis-dashboard
```

## 🛠️ Effortless Serving

It literally takes 5 lines of code to serve the dashboard from any Node.js framework:

```typescript
import { createDashboardDocument } from "@bhaveshbhardwaj7/adbis-dashboard";

// Inside any Fastify or Express GET handler:
app.get("/security-console", async (request, reply) => {
  reply.type("text/html; charset=utf-8");
  return createDashboardDocument({
    title: "Enterprise Defense Console",
    snapshotUrl: "/api/dashboard/snapshot", // Initial state
    streamUrl: "/api/dashboard/stream",     // Live SSE stream
  });
});
```

### Beautiful Visuals
It implements a fully responsive CSS grid layout, premium dark-mode gradients, and styled severity tags (`CRITICAL`, `HIGH`, `LOW`) automatically mapped to the ADBIS rule engine. It's ready to present to your CEO out of the box.

---
<div align="center">
  <b>Visualize attacks in real time without the bloat.</b><br/>
  <i>#frontend #dashboard #adbis #soc #threatintel #vanillajs #websecurity #cybersecurity</i>
</div>

## 🌐 Universal Web Architecture

ADBIS is a completely **framework-agnostic** universal security product. It does not depend on any specific application structure, backend framework, or frontend library. It is completely decoupled from any hardcoded application logic and works with any website.