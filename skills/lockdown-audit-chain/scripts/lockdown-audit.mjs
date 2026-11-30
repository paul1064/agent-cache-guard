#!/usr/bin/env node
// O(1) SHA-256 hash-chain audit ledger + READ_ONLY_LOCKDOWN emergency kill-switch & shell-segment command guard.
//   node lockdown-audit.mjs check-cmd "<command>" [--lockdown] [--policy strict|sandbox|always-proceed] [--json]
//   node lockdown-audit.mjs append <ledger.json> --actor <id> --action <name> [--target <t>]
//   node lockdown-audit.mjs verify-ledger <ledger.json>
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(String(input), "utf8").digest("hex");
}

export function verifyTokenConstantTime(providedToken, expectedToken) {
  if (!expectedToken || typeof expectedToken !== "string") return false;
  if (!providedToken || typeof providedToken !== "string") return false;
  const a = crypto.createHash("sha256").update(providedToken, "utf8").digest();
  const b = crypto.createHash("sha256").update(expectedToken, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

export function createLockdownState({ active = false, reason = "", updatedAt = null } = {}) {
  return {
    active: Boolean(active),
    reason: active ? String(reason || "Emergency READ_ONLY_LOCKDOWN engaged") : "",
    updatedAt: updatedAt || (active ? new Date().toISOString() : null),
  };
}

export function setLockdownState(ledger, { active, reason = "", actor = "security-admin" }) {
  const next = createLockdownState({
    active,
    reason,
    updatedAt: new Date().toISOString(),
  });
  appendAuditEntryMut(ledger, {
    actor,
    action: next.active ? "READ_ONLY_LOCKDOWN_ENGAGED" : "READ_ONLY_LOCKDOWN_RELEASED",
    target: "runtime",
    detail: { reason: next.reason },
  });
  return next;
}

export function enforceLockdown(lockdown, operationType = "WRITE") {
  const isMutating = String(operationType).toUpperCase() !== "READ";
  if (lockdown?.active && isMutating) {
    return {
      allowed: false,
      status: 423,
      code: "READ_ONLY_LOCKDOWN",
      error: `READ_ONLY_LOCKDOWN active (${lockdown.reason || "mutations locked"}).`,
    };
  }
  return { allowed: true, status: 200, code: "OK" };
}

function buildAuditEntry(ledger, { actor = "agent-guard", action, target = "", detail = {}, timestamp }) {
  const len = ledger.length;
  const prevHash = len > 0 ? ledger[len - 1].hash : "0".repeat(64);
  const seq = len + 1;
  const ts = timestamp || new Date().toISOString();
  const hash = sha256Hex(JSON.stringify({ seq, timestamp: ts, actor, action, target, detail, prevHash }));
  return { seq, timestamp: ts, actor, action, target, detail, prevHash, hash };
}

export function appendAuditEntryMut(ledger, params) {
  const entry = buildAuditEntry(ledger, params);
  ledger.push(entry);
  return entry;
}

export function verifyAuditChain(ledger, startIndex = 0) {
  if (!Array.isArray(ledger)) return { valid: false, brokenAt: 0 };
  const start = Math.max(0, Math.min(startIndex, ledger.length));
  let expectedPrev = start === 0 ? "0".repeat(64) : ledger[start - 1].hash;

  for (let i = start; i < ledger.length; i++) {
    const e = ledger[i];
    if (!e || e.prevHash !== expectedPrev || e.seq !== i + 1) {
      return { valid: false, brokenAt: i + 1 };
    }
    const recomputed = sha256Hex(
      JSON.stringify({
        seq: e.seq,
        timestamp: e.timestamp,
        actor: e.actor,
        action: e.action,
        target: e.target,
        detail: e.detail,
        prevHash: e.prevHash,
      })
    );
    if (recomputed !== e.hash) {
      return { valid: false, brokenAt: i + 1 };
    }
    expectedPrev = e.hash;
  }
  return { valid: true, entries: ledger.length, headHash: expectedPrev };
}

const DESTRUCTIVE_PATTERNS = [
  { re: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive)\s+(\/|~|\*|[a-zA-Z]:\\)/i, reason: "Destructive recursive delete on root/home/wildcard" },
  { re: /\b(Format-Volume|Clear-Disk|cipher\s+\/w|dd\s+if=)/i, reason: "Disk or volume wipe command" },
  { re: /\b(curl|wget|iwr|Invoke-WebRequest)\b[^|;\n]*\|\s*(sh|bash|pwsh|powershell|iex|Invoke-Expression)\b/i, reason: "Remote script pipe-to-shell execution" },
  { re: /\bgit\s+(push\s+--force|reset\s+--hard\s+HEAD~)/i, reason: "Destructive git history rewrite" },
  { re: /\bRemove-Item\b[^\n]*-Recurse[^\n]*-Force[^\n]*(\\\*|\s\*|~)/i, reason: "Wildcard forced recursive Remove-Item" },
];

const READ_ONLY_PREFIXES = [
  "git status",
  "git diff",
  "git log",
  "git branch",
  "git show",
  "get-childitem",
  "get-content",
  "select-string",
  "test-path",
  "node --test",
  "npm test",
];

function splitShellSegments(cmd) {
  const segments = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
      cur += ch;
      if (ch === quote && cmd[i - 1] !== "\\") quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === ";" || ch === "\n" || ch === "\r") {
      if (cur.trim()) segments.push(cur.trim());
      cur = "";
      continue;
    }
    if ((ch === "&" && cmd[i + 1] === "&") || (ch === "|" && cmd[i + 1] === "|")) {
      if (cur.trim()) segments.push(cur.trim());
      cur = "";
      i++;
      continue;
    }
    if (ch === "|" || ch === "&") {
      if (cur.trim()) segments.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function evaluateSingleSegment(seg, policy, allowlist) {
  if (/[<>]/.test(seg)) {
    return {
      tier: "WORKSPACE_WRITE",
      allowed: !policy.lockdownActive && policy.toolExecutionPolicy !== "strict",
      reason: "Shell redirection (> / <) requires write permission",
    };
  }
  const lower = seg.toLowerCase();
  for (const allowedPrefix of allowlist) {
    if (allowedPrefix && lower.startsWith(String(allowedPrefix).toLowerCase())) {
      return { tier: "SAFE_READ", allowed: true, reason: `Matched allowlist prefix: "${allowedPrefix}"` };
    }
  }
  if (READ_ONLY_PREFIXES.some((p) => lower.startsWith(p))) {
    return { tier: "SAFE_READ", allowed: true, reason: "Verified read-only inspection or test command" };
  }
  if (policy.lockdownActive) {
    return {
      tier: "LOCKED_MUTATION",
      allowed: false,
      reason: "Blocked by active READ_ONLY_LOCKDOWN",
    };
  }
  if (/\b(curl|wget|Invoke-RestMethod|Invoke-WebRequest|ssh|scp|wrangler\s+deploy|cf\s+deploy)\b/i.test(seg)) {
    const netPolicy = policy.internetAccessPolicy || "ask";
    return {
      tier: "ELEVATED_REVIEW",
      allowed: netPolicy === "allow" && policy.toolExecutionPolicy === "always-proceed",
      reason: `Network/deployment command governed by internetAccessPolicy="${netPolicy}"`,
    };
  }
  return {
    tier: "WORKSPACE_WRITE",
    allowed: policy.toolExecutionPolicy !== "strict",
    reason: `Workspace mutation governed by policy "${policy.toolExecutionPolicy || "sandbox"}"`,
  };
}

export function evaluateCommandSafety(commandLine, policy = {}) {
  const cmd = String(commandLine || "").trim();
  if (!cmd) return { tier: "SAFE_READ", allowed: true, reasons: ["Empty command"] };

  const denylist = Array.isArray(policy.commandDenylist) ? policy.commandDenylist : [];
  const allowlist = Array.isArray(policy.commandAllowlist) ? policy.commandAllowlist : [];

  for (const denied of denylist) {
    if (denied && cmd.toLowerCase().includes(String(denied).toLowerCase())) {
      return { tier: "BLOCKED", allowed: false, reasons: [`Matched denylist pattern: "${denied}"`] };
    }
  }

  for (const rule of DESTRUCTIVE_PATTERNS) {
    if (rule.re.test(cmd)) {
      return { tier: "BLOCKED", allowed: false, reasons: [rule.reason] };
    }
  }

  if (/\$\([^)]+\)|`[^`]+`/.test(cmd)) {
    return {
      tier: policy.lockdownActive ? "LOCKED_MUTATION" : "ELEVATED_REVIEW",
      allowed: !policy.lockdownActive && policy.toolExecutionPolicy === "always-proceed",
      reasons: ["Contains subshell substitution $(...) or backticks (disables prefix auto-approval)"],
    };
  }

  const segments = splitShellSegments(cmd);
  const rank = { SAFE_READ: 0, WORKSPACE_WRITE: 1, ELEVATED_REVIEW: 2, LOCKED_MUTATION: 3, BLOCKED: 4 };
  let worstTier = "SAFE_READ";
  let allAllowed = true;
  const reasons = [];

  for (const seg of segments) {
    const res = evaluateSingleSegment(seg, policy, allowlist);
    if (rank[res.tier] > rank[worstTier]) worstTier = res.tier;
    if (!res.allowed) allAllowed = false;
    reasons.push(res.reason);
  }

  return {
    tier: worstTier,
    allowed: allAllowed && worstTier !== "BLOCKED" && worstTier !== "LOCKED_MUTATION",
    reasons: [...new Set(reasons)],
  };
}

export function runLockdownCli(argv) {
  const [cmd, ...rest] = argv;
  const flag = (k) => rest.includes(k);
  const opt = (k, def = "") => {
    const i = rest.indexOf(k);
    return i >= 0 && rest[i + 1] !== undefined ? rest[i + 1] : def;
  };

  if (cmd === "--help" || cmd === "-h" || !cmd) {
    const out = cmd ? console.log : console.error;
    out(
      "usage: lockdown-audit.mjs check-cmd \"<command>\" [--lockdown] [--policy strict|sandbox|always-proceed] [--json]\n" +
      "       lockdown-audit.mjs append <ledger.json> --actor <id> --action <name> [--target <t>]\n" +
      "       lockdown-audit.mjs verify-ledger <ledger.json>"
    );
    return cmd ? 0 : 2;
  }

  if (cmd === "check-cmd") {
    const targetCmd = rest.find((a) => !a.startsWith("--"));
    if (!targetCmd) { console.error("Missing command string"); return 2; }
    const res = evaluateCommandSafety(targetCmd, {
      lockdownActive: flag("--lockdown"),
      toolExecutionPolicy: opt("--policy", "sandbox"),
    });
    if (flag("--json")) console.log(JSON.stringify(res, null, 2));
    else console.log(`tier=${res.tier}  allowed=${res.allowed}  reasons=${res.reasons.join("; ")}`);
    return res.allowed ? 0 : 1;
  }

  if (cmd === "append") {
    const ledgerPath = rest[0];
    const action = opt("--action");
    if (!ledgerPath || !action) { console.error("usage: lockdown-audit.mjs append <ledger.json> --action <name> [--actor <id>]"); return 2; }
    const ledger = fs.existsSync(ledgerPath) ? JSON.parse(fs.readFileSync(ledgerPath, "utf8")) : [];
    const entry = appendAuditEntryMut(ledger, { actor: opt("--actor", "cli"), action, target: opt("--target", "") });
    fs.mkdirSync(path.dirname(path.resolve(ledgerPath)), { recursive: true });
    fs.writeFileSync(ledgerPath, JSON.stringify(ledger, null, 2) + "\n");
    console.log(`seq=${entry.seq}  hash=${entry.hash}`);
    return 0;
  }

  if (cmd === "verify-ledger") {
    const ledgerPath = rest[0];
    if (!ledgerPath || !fs.existsSync(ledgerPath)) { console.error("Ledger file missing"); return 2; }
    const ledger = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
    const res = verifyAuditChain(ledger);
    if (flag("--json")) console.log(JSON.stringify(res, null, 2));
    else console.log(res.valid ? `valid=true  entries=${res.entries}  head=${res.headHash}` : `valid=false  brokenAt=${res.brokenAt}`);
    return res.valid ? 0 : 1;
  }

  return 2;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  process.exit(runLockdownCli(process.argv.slice(2)));
}
