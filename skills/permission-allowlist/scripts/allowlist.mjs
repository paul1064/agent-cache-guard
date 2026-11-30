#!/usr/bin/env node
// Audits or distills a strictly read-only .claude/settings.json permission allowlist from session JSONL logs.
//   node allowlist.mjs audit <settings.json>
//   node allowlist.mjs generate <transcript.jsonl> [--out settings.json]
// Exit 0 = safe, 1 = unsafe rule found, 2 = usage error.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SAFE_POWERSHELL = /^PowerShell\((Get-ChildItem|Get-Content|Select-String|Select-Object|Where-Object|ConvertFrom-Json|Format-Table|Measure-Object|Get-CimInstance|Test-Path|Sort-Object|Get-Process|Format-List|Get-WinEvent)(\s+\*)?\)$/;
const SAFE_BASH = /^Bash\((git\s+(status|log|diff|branch|show)|ls|cat|head|tail|rg|find|node\s+--test)(\s+[^;&|`$<>]*)?\)$/;
const SAFE_MCP = /^mcp__[A-Za-z0-9_-]+__(ppal-read-[a-z-]+|read_[a-z0-9_]+|get_[a-z0-9_]+|list_[a-z0-9_]+)$/;
const SAFE_SCOPED_EDIT = /^(Edit|Write)\(\/\.(claude|agents)\/skills\/[a-z0-9_-]+\/\*\*\)$/;

const DANGEROUS = [
  [/\b(rm|Remove-Item|del|rmdir|Format-Volume|Stop-Process|kill)\b/i, "Delete or process-termination command"],
  [/\b(mutate|write|delete|update|create|push|commit|merge|rebase|reset|checkout)\b/i, "Write or mutation operation"],
  [/\b(sudo|su|chmod|chown|icacls|takeown)\b/i, "Privilege or ACL escalation"],
  [/^(Edit|Write|Bash|PowerShell)\(\s*\*?\s*\)$/, "Unbounded wildcard tool access"],
  [/[;&|`$]/, "Shell chaining or subshell substitution"],
];

export function classifyRule(rule) {
  const r = String(rule).trim();
  for (const [re, why] of DANGEROUS) {
    if (re.test(r) && !SAFE_SCOPED_EDIT.test(r)) return { safe: false, rule: r, reason: why };
  }
  if (SAFE_POWERSHELL.test(r) || SAFE_BASH.test(r) || SAFE_MCP.test(r) || SAFE_SCOPED_EDIT.test(r) || r === "Read" || /^Read\([^)]+\)$/.test(r)) {
    return { safe: true, rule: r, reason: "verified read-only or narrowly scoped rule" };
  }
  return { safe: false, rule: r, reason: "not on read-only positive allowlist" };
}

export function auditSettings(settingsObj) {
  const allow = settingsObj?.permissions?.allow;
  if (!Array.isArray(allow)) return [{ safe: false, rule: "<root>", reason: "permissions.allow missing or not an array" }];
  return allow.map(classifyRule).filter((x) => !x.safe);
}

export function generateFromLines(lines) {
  const found = new Set();
  for (const line of lines) {
    for (const m of line.matchAll(/\b(Get-ChildItem|Get-Content|Select-String|Select-Object|Where-Object|ConvertFrom-Json|Format-Table|Measure-Object|Get-CimInstance|Test-Path|Sort-Object|Get-Process|Format-List|Get-WinEvent)\b/g)) {
      found.add(`PowerShell(${m[1]} *)`);
    }
    for (const m of line.matchAll(/\bgit\s+(status|log|diff|branch|show)\b/g)) {
      found.add(`Bash(git ${m[1]} *)`);
    }
    for (const m of line.matchAll(/\b(mcp__[A-Za-z0-9_-]+__(?:ppal-read-[a-z-]+|read_[a-z0-9_]+|get_[a-z0-9_]+|list_[a-z0-9_]+))\b/g)) {
      found.add(m[1]);
    }
  }
  const allow = [...found].filter((r) => classifyRule(r).safe).sort();
  return { permissions: { allow } };
}

export function runAllowlistCli(argv) {
  const [cmd, target, ...rest] = argv;
  if (cmd === "--help" || cmd === "-h") {
    console.log("usage: allowlist.mjs <audit|generate> <file> [--out settings.json]");
    return 0;
  }
  if (!cmd || !target || !["audit", "generate"].includes(cmd)) {
    console.error("usage: allowlist.mjs <audit|generate> <file> [--out settings.json]");
    return 2;
  }
  if (!fs.existsSync(target)) { console.error(`File not found: ${target}`); return 2; }

  if (cmd === "audit") {
    let obj;
    try { obj = JSON.parse(fs.readFileSync(target, "utf8")); }
    catch (e) { console.error("Invalid JSON: " + e.message); return 2; }
    const bad = auditSettings(obj);
    for (const b of bad) console.error(`UNSAFE  ${b.rule}  –  ${b.reason}`);
    console.log(`checked=${obj?.permissions?.allow?.length ?? 0}  unsafe=${bad.length}`);
    return bad.length ? 1 : 0;
  }

  const lines = fs.readFileSync(target, "utf8").split(/\r?\n/);
  const settings = generateFromLines(lines);
  const outIdx = rest.indexOf("--out");
  const outFile = outIdx >= 0 ? rest[outIdx + 1] : null;
  const json = JSON.stringify(settings, null, 2) + "\n";
  if (outFile) {
    fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
    fs.writeFileSync(outFile, json);
    console.log(`Wrote allowlist with ${settings.permissions.allow.length} safe rules to ${outFile}.`);
  } else {
    process.stdout.write(json);
  }
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  process.exit(runAllowlistCli(process.argv.slice(2)));
}
