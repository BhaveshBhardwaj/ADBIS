#!/usr/bin/env node

import { ADBISSentinel } from "./scanner.js";
import { ADBISAnalyzer } from "./sast.js";
import { formatReportConsole, formatReportJson } from "./report.js";

const args = process.argv.slice(2);
const command = args[0] || "help";

function getFlag(name: string): string | undefined {
  const token = args.find((item) => item.startsWith(`--${name}=`));
  if (token) {
    return token.slice(name.length + 3);
  }
  const index = args.indexOf(`--${name}`);
  if (index >= 0 && args[index + 1]) {
    return args[index + 1];
  }
  return undefined;
}

function hasFlag(name: string): boolean {
  return args.includes(`--${name}`);
}

async function main() {
  if (command === "help") {
    console.log(`
╔══════════════════════════════════════════════════╗
║  ADBIS Sentinel — Security Scanner CLI           ║
╚══════════════════════════════════════════════════╝

Commands:
  scan          Run a full security scan against a live target
  analyze       Run a static code analysis (SAST) on a local directory
  modules       List all available attack modules

Options:
  --target <url>     Target base URL (default: http://localhost:8000)
  --api-key <key>    API key for authenticated endpoints
  --modules <list>   Comma-separated list of modules to run
  --dir <path>       Directory to analyze (for 'analyze' command)
  --json             Output results as JSON instead of formatted console
  --help             Show this help message

Environment Variables:
  ADBIS_BASE_URL     Default target URL
  ADBIS_API_KEY      Default API key

Examples:
  adbis-sentinel scan --target http://localhost:8000
  adbis-sentinel analyze --dir ./src
  adbis-sentinel scan --modules auth-bypass,sql-injection
  adbis-sentinel scan --json > report.json
  adbis-sentinel modules
`);
    return;
  }

  if (command === "modules") {
    console.log("\nAvailable Attack Modules:");
    console.log("─".repeat(50));
    for (const name of ADBISSentinel.listModules()) {
      console.log(`  • ${name}`);
    }
    console.log("");
    return;
  }

  if (command === "scan") {
    const target = getFlag("target") || process.env.ADBIS_BASE_URL || "http://localhost:8000";
    const apiKey = getFlag("api-key") || process.env.ADBIS_API_KEY;
    const modulesFlag = getFlag("modules");
    const jsonOutput = hasFlag("json");

    const modules = modulesFlag ? modulesFlag.split(",").map(m => m.trim()) : undefined;

    const sentinel = new ADBISSentinel({
      target,
      apiKey,
      modules,
      logger: jsonOutput ? { log: () => {}, error: console.error, warn: () => {}, info: () => {} } as any : console,
    });

    const report = await sentinel.scan();

    if (jsonOutput) {
      console.log(formatReportJson(report));
    } else {
      console.log(formatReportConsole(report));
    }

    // Exit with non-zero if critical or high findings
    if (report.summary.critical > 0 || report.summary.high > 0) {
      process.exitCode = 1;
    }

    return;
  }

  if (command === "analyze") {
    const dir = getFlag("dir") || process.cwd();
    const jsonOutput = hasFlag("json");

    const analyzer = new ADBISAnalyzer({
      dir,
      logger: jsonOutput ? { log: () => {}, error: console.error, warn: () => {}, info: () => {} } as any : console,
    });

    const report = await analyzer.scan();

    if (jsonOutput) {
      console.log(formatReportJson(report));
    } else {
      console.log(formatReportConsole(report));
    }

    if (report.summary.critical > 0 || report.summary.high > 0) {
      process.exitCode = 1;
    }

    return;
  }

  console.error(`Unknown command: ${command}. Run "adbis-sentinel help" for usage.`);
  process.exitCode = 1;
}

main().catch((error) => {
  console.error(`\n❌ Scan failed: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});
