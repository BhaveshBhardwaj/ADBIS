import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { randomId, nowIso } from '@bhaveshbhardwaj7/adbis-shared';
import type { ScanFinding, ScanReport, ScanOptions, OWASPCategory } from './report.js';
import { createReport, addFinding, finalizeReport } from './report.js';

export interface SASTOptions extends Omit<ScanOptions, 'target'> {
  dir: string;
}

const VULN_PATTERNS: Array<{
  id: string;
  regex: RegExp;
  severity: ScanFinding["severity"];
  title: string;
  owasp: OWASPCategory;
  description: string;
  remediation: string;
  excludeExtensions: string[];
}> = [
  {
    id: "hardcoded-api-key",
    regex: /(ADBIS_API_KEY|api-key|x-api-key)["'\s:=]+([^"'\s}]+)/i,
    severity: "CRITICAL" as const,
    title: "Hardcoded API Key",
    owasp: "A07:2021-Identification-and-Authentication-Failures" as const,
    description: "Found a potentially hardcoded ADBIS API key in source files.",
    remediation: "Move API keys to environment variables (.env) and never commit them to version control.",
    excludeExtensions: [".env", ".env.local", ".env.development", ".env.production", ".env.test"]
  },
  {
    id: "insecure-privacy",
    regex: /allowPayloadCapture\s*:\s*true/i,
    severity: "HIGH" as const,
    title: "Insecure Privacy Configuration",
    owasp: "A04:2021-Insecure-Design" as const,
    description: "allowPayloadCapture is set to true. This may capture sensitive user PII in request payloads.",
    remediation: "Set allowPayloadCapture to false in production environments.",
    excludeExtensions: []
  },
  {
    id: "insecure-http",
    regex: /apiBaseUrl\s*:\s*["']http:\/\/(?!localhost|127\.0\.0\.1)[^"']+["']/i,
    severity: "HIGH" as const,
    title: "Insecure HTTP Backend",
    owasp: "A02:2021-Cryptographic-Failures" as const,
    description: "apiBaseUrl uses http:// instead of https:// for a non-localhost domain.",
    remediation: "Always use https:// for ADBIS backend connections to prevent MitM attacks.",
    excludeExtensions: []
  },
  {
    id: "metadata-only-disabled",
    regex: /metadataOnly\s*:\s*false/i,
    severity: "MEDIUM" as const,
    title: "Full Payload Tracking Enabled",
    owasp: "A01:2021-Broken-Access-Control" as const,
    description: "metadataOnly is set to false. This increases the risk of data leakage.",
    remediation: "Consider enabling metadataOnly to avoid collecting unnecessary user data.",
    excludeExtensions: []
  }
];

export class ADBISAnalyzer {
  private readonly dir: string;
  private readonly logger: typeof console;

  constructor(options: SASTOptions) {
    this.dir = path.resolve(options.dir);
    this.logger = options.logger || console;
  }

  async scan(): Promise<ScanReport> {
    const report = createReport(this.dir);
    this.logger.log(`\n🔍 Static Code Analysis (SAST)`);
    this.logger.log(`   Scanning directory: ${this.dir}`);

    const files = await this.walk(this.dir);
    this.logger.log(`   Found ${files.length} source files to analyze.\n`);

    for (const file of files) {
      try {
        const content = await fs.readFile(file, 'utf-8');
        const lines = content.split('\n');
        const ext = path.extname(file);

        for (const pattern of VULN_PATTERNS) {
          if (pattern.excludeExtensions?.includes(ext)) {
            continue;
          }

          for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            const match = pattern.regex.exec(line);
            
            if (match) {
              // Exclude if it looks like an environment variable declaration in a .env file
              if (ext.startsWith('.env') && pattern.id === 'hardcoded-api-key') {
                continue;
              }

              const relativePath = path.relative(this.dir, file);
              const snippet = line.trim().slice(0, 100);

              addFinding(report, {
                id: randomId("sast"),
                module: "sast-analyzer",
                severity: pattern.severity,
                owasp: pattern.owasp as OWASPCategory,
                title: pattern.title,
                description: pattern.description,
                endpoint: `${relativePath}:${i + 1}`,
                payload: snippet,
                remediation: pattern.remediation,
                timestamp: nowIso(),
              });
              
              const icon = pattern.severity === "CRITICAL" ? "🔴" : pattern.severity === "HIGH" ? "🟠" : pattern.severity === "MEDIUM" ? "🟡" : "🔵";
              this.logger.log(`      ${icon} [${pattern.severity}] ${pattern.title} in ${relativePath}:${i + 1}`);
            }
          }
        }
      } catch (err) {
        // Skip unreadable files
      }
    }

    if (report.findings.length === 0) {
      this.logger.log(`      ✅ PASS — no vulnerabilities found in source code`);
    }

    return finalizeReport(report);
  }

  private async walk(dir: string): Promise<string[]> {
    const results: string[] = [];
    try {
      const list = await fs.readdir(dir, { withFileTypes: true });
      for (const dirent of list) {
        if (dirent.name === 'node_modules' || dirent.name === '.git' || dirent.name === 'dist' || dirent.name === 'build') {
          continue;
        }
        const fullPath = path.join(dir, dirent.name);
        if (dirent.isDirectory()) {
          const sub = await this.walk(fullPath);
          results.push(...sub);
        } else {
          const ext = path.extname(fullPath);
          if (['.ts', '.tsx', '.js', '.jsx', '.env', '.json', '.html', '.mjs', '.cjs'].includes(ext)) {
            results.push(fullPath);
          }
        }
      }
    } catch {
      // Ignore read errors
    }
    return results;
  }
}
