<div align="center">
  <h1>👁️ ADBIS Live Client</h1>
  <p><b>The Undetectable Zero-Trust Security SDK for Browsers</b></p>
  
  [![npm version](https://img.shields.io/npm/v/@bhaveshbhardwaj7/adbis-live-client?style=for-the-badge&color=orange)](https://www.npmjs.com/package/@bhaveshbhardwaj7/adbis-live-client)
  [![License](https://img.shields.io/npm/l/@bhaveshbhardwaj7/adbis-live-client?style=for-the-badge)](https://github.com/BhaveshBhardwaj/ADBIS)
</div>

<br/>

> **ADBIS (Advanced Data Breach Detection & Incident Response System)** is a next-generation, real-time security framework. `@bhaveshbhardwaj7/adbis-live-client` is the stealthy, embedding browser SDK that continuously streams telemetry, tracks bot behavior, and injects lethal DOM honeytokens into the client UI.

## 🔥 Why ADBIS Live Client?

Don't wait for the logs to figure out you were hacked. Catch them in the act right inside their own browser. This SDK turns your frontend into an active trap.

- 👻 **Stealth Proxy Network Tracking**: Intercepts `fetch` API calls using undetectable ES6 Proxies—preventing attackers from bypassing or monkey-patching your security trackers.
- 🤖 **Heuristic Bot Detection**: Silently monitors pointer physics (`mousemove`) and keystroke behaviors. Headless scrapers are flagged in milliseconds.
- 🍯 **Active DOM Honeytokens**: Automatically injects visually hidden AWS/Database credentials into the DOM. The moment a scraper or bot touches them, it's game over.
- 📡 **Resilient Queue & Beacon APIs**: If the network drops, telemetry queues via exponential backoff. If the user closes the tab, events are aggressively pushed via `navigator.sendBeacon`.

## 🌐 Universal Web Architecture

ADBIS is a completely **framework-agnostic** universal security product. It does not depend on any specific application structure, backend framework, or frontend library. You can drop it into any Vanilla JS, React, Vue, Svelte, or Angular application, and it will immediately map the environment and detect threats. It is completely decoupled from any hardcoded application logic.

## 📦 Installation

```bash
npm install @bhaveshbhardwaj7/adbis-live-client
```

## 🛠️ Instant Integration

Drop the SDK into your React, Vue, Svelte, or Vanilla frontend:

```typescript
import { installADBISProtection } from "@bhaveshbhardwaj7/adbis-live-client";

installADBISProtection({
  siteKey: "tenant-production-1",
  apiBaseUrl: "https://security.yourdomain.com",
  autoCapture: true, // Automatically monitors clicks, copy events, and script injections
  privacy: {
    metadataOnly: true, // Respects user privacy, redacting sensitive payloads
    redactQueryParams: true 
  }
});
```

### The Invisible Shield
The Live Client also includes an embeddable `ADBISShieldWidget` UI overlay, allowing site administrators to monitor live threat logs directly over the application page without checking a separate dashboard!

---
<div align="center">
  <b>The ultimate edge-layer defense for your users.</b><br/>
  <i>#frontendsecurity #reactjs #adbis #honeypot #javascript #botdetection #websecurity #zerotrust</i>
</div>