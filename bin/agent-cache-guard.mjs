#!/usr/bin/env node
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
  runPccCli,
  runAllowlistCli,
  runHealthProbeCli,
  runLockdownCli,
  runMemorySyncCli,
  runFullRepoAudit,
} from "../src/index.mjs";

const VERSION = "1.0.0";

const HELP_TEXT = `agent-cache-guard v${VERSION} — Zero-Proxy LLM FinOps, Least-Privilege & Context Security CLI

Usage:
  agent-cache-guard audit-all [dir] [--json]
  agent-cache-guard cache <request|usage|diff|rules> [args...]
  agent-cache-guard allowlist <audit|generate> <file> [--out settings.json]
  agent-cache-guard sandbox <probe|heal> [dir] [--json]
  agent-cache-guard lockdown <check-cmd|append|verify-ledger> [args...]
  agent-cache-guard memory <scan|manifest-check|index-grok|index-gemini|resolve-conflicts> <path> [--out file]
  agent-cache-guard mcp

Install as Agent Skills (Claude Code, Cursor, Antigravity, Codex, Windsurf):
  npx skills add paul1064/agent-cache-guard

Exit codes: 0 = pass, 1 = policy/cache/security finding, 2 = invalid CLI usage.
`;

export async function runMainCli(argv) {
  const [sub, ...rest] = argv;
  if (!sub || sub === "--help" || sub === "-h" || sub === "help") {
    console.log(HELP_TEXT);
    return 0;
  }
  if (sub === "--version" || sub === "-v") {
    console.log(VERSION);
    return 0;
  }
  if (sub === "cache") return runPccCli(rest);
  if (sub === "allowlist") return runAllowlistCli(rest);
  if (sub === "sandbox") return runHealthProbeCli(rest);
  if (sub === "lockdown") return runLockdownCli(rest);
  if (sub === "memory") return runMemorySyncCli(rest);
  if (sub === "mcp") {
    const { startStdioMcpServer } = await import("../src/mcp-server.mjs");
    startStdioMcpServer();
    return 0;
  }
  if (sub === "audit-all") {
    const args = [...rest];
    const asJson = args.includes("--json") && (args.splice(args.indexOf("--json"), 1), true);
    const dir = args[0] || ".";
    const report = runFullRepoAudit(dir);
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`Agent Cache & Security Scorecard: ${report.score}/100 (${report.ok ? "PASS" : "FAIL"})`);
      console.log(`  Rule/Skill files checked : ${report.rules.filesChecked} (volatile warnings: ${report.rules.findings.length})`);
      console.log(`  Sandbox health           : ${report.sandbox.healthy ? "healthy" : "issues detected"} (free RAM: ${report.sandbox.memory.free_mb} MB)`);
      console.log(`  Context/Archive leaks    : ${report.leaks.length}`);
      console.log(`  Unsafe allowlist rules   : ${report.allowlistIssues.length}`);
    }
    return report.ok ? 0 : 1;
  }

  console.error(`Unknown subcommand: '${sub}'. Run 'agent-cache-guard --help'.`);
  return 2;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  runMainCli(process.argv.slice(2)).then((code) => {
    if (subShouldExit(process.argv[2])) process.exit(code);
  });
}

function subShouldExit(sub) {
  return sub !== "mcp";
}
