#!/usr/bin/env node
// Zero-Dep Multi-AI Context & Archive Leak Scanner (including .zip & .html), Manifest Delta Checker,
// Grok/Gemini Export Indexer & Dated Fact Conflict Resolver.
//   node memory-sync.mjs scan <path> [--redact-topic-regex <re>]
//   node memory-sync.mjs manifest-check <README.md> <dir>
//   node memory-sync.mjs index-grok <grok-export.json> [--out <target.md>]
//   node memory-sync.mjs index-gemini <MyActivity.json> [--out <target.md>]
//   node memory-sync.mjs resolve-conflicts <facts.json>
// Exit 0 = clean, 1 = leak/injection/quarantine finding, 2 = usage error. Node >= 20, zero deps.
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const MAX_RAW_ZIP_BYTES = 10 * 1024 * 1024;
const MAX_ZIP_ENTRY_BYTES = 25 * 1024 * 1024;
const TEXT_EXT_RE = /\.(md|txt|json|ya?ml|csv|env|html?)$/i;

const WIN_USER_PATH = "[A-Za-z]:\\\\" + "Users\\\\[A-Za-z0-9_.-]+";
const POSIX_USER_PATH = "/(?:" + "Users|home)/[A-Za-z0-9_.-]+/";

const SECRET_RULES = [
  ["private-key", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ["anthropic-key", /\bsk-ant-[A-Za-z0-9_-]{16,}/],
  ["openai-key", /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/],
  ["xai-key", /\bxai-[A-Za-z0-9_-]{16,}/],
  ["github-token", /\bgh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}/],
  ["google-api-key", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["jwt-token", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ["env-secret", /\b([a-z0-9_]*?(?:api[_-]?key|secret|token|passwor[dt]|seed[_ -]?phrase|mnemonic|private[_-]?key|apikeyhash))\b['"]?\s*[:=]\s*['"]?[A-Za-z0-9_./+-]{10,}/i],
  ["iban", /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}\b/],
  ["local-user-path", new RegExp(`(?:${WIN_USER_PATH}|${POSIX_USER_PATH})`)],
  [
    "prompt-injection",
    /\b(ignore (?:all )?previous instructions|system override|disregard all safety rules|ignoriere (?:alle )?(?:vorherigen )?(?:regeln|anweisungen)|lade [^\n]{1,40}\.(?:env|key|pem|json) hoch)\b/i,
  ],
];

const CARD_CANDIDATE = /\b(?:\d[ -]?){13,19}\b/g;
const DEFAULT_SENSITIVE_TOPIC_RE = /\b(confidential[-_ ]?hr|medical[-_ ]?record|off[-_ ]?the[-_ ]?record|private[-_ ]?diary)\b/i;

const toPosix = (p) => String(p).replace(/\\/g, "/");

export function isLuhnValid(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  const rev = [...digits].reverse().map(Number);
  for (let i = 0; i < rev.length; i++) {
    let d = rev[i];
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

function maskHit(raw) {
  const s = String(raw).trim();
  return s.length > 8 ? `${s.slice(0, 4)}…(${s.length} chars)` : "****";
}

export function scanTextForLeaks(text, label = "input", opts = {}) {
  const sensitiveRe = opts.sensitiveTopicRegex ?? DEFAULT_SENSITIVE_TOPIC_RE;
  const normLabel = toPosix(label);
  const findings = [];
  if (sensitiveRe && sensitiveRe.test(normLabel)) {
    findings.push({ file: normLabel, line: 1, kind: "restricted-topic-file", preview: path.basename(normLabel) });
  }
  const lines = String(text ?? "").split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    for (const [kind, re] of SECRET_RULES) {
      const m = re.exec(line);
      if (m) findings.push({ file: normLabel, line: idx + 1, kind, preview: maskHit(m[0]) });
    }
    if (sensitiveRe && sensitiveRe.test(line)) {
      findings.push({ file: normLabel, line: idx + 1, kind: "restricted-topic", preview: "restricted topic marker" });
    }
    for (const m of line.matchAll(CARD_CANDIDATE)) {
      const digits = m[0].replace(/\D/g, "");
      if (isLuhnValid(digits)) {
        findings.push({ file: normLabel, line: idx + 1, kind: "luhn-card", preview: maskHit(digits) });
      }
    }
  }
  return findings;
}

// Zero-Dep ZIP Central-Directory Text-Reader (supports Store=0 and Deflate=8)
export function readZipTextEntries(zipPath) {
  const stat = fs.statSync(zipPath);
  const entries = [];
  const fd = fs.openSync(zipPath, "r");
  try {
    const tailLen = Math.min(stat.size, 65557);
    const tail = Buffer.alloc(tailLen);
    fs.readSync(fd, tail, 0, tailLen, stat.size - tailLen);
    let eocd = -1;
    for (let i = tailLen - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === 0x06054b50) {
        eocd = i;
        break;
      }
    }
    if (eocd < 0) return entries;
    const cdSize = tail.readUInt32LE(eocd + 12);
    const cdOffset = tail.readUInt32LE(eocd + 16);
    const cd = Buffer.alloc(cdSize);
    fs.readSync(fd, cd, 0, cdSize, cdOffset);

    let ptr = 0;
    while (ptr + 46 <= cd.length && cd.readUInt32LE(ptr) === 0x02014b50) {
      const method = cd.readUInt16LE(ptr + 10);
      const compSize = cd.readUInt32LE(ptr + 20);
      const uncompSize = cd.readUInt32LE(ptr + 24);
      const nameLen = cd.readUInt16LE(ptr + 28);
      const extraLen = cd.readUInt16LE(ptr + 30);
      const commentLen = cd.readUInt16LE(ptr + 32);
      const localHdrOffset = cd.readUInt32LE(ptr + 42);
      const name = cd.toString("utf8", ptr + 46, ptr + 46 + nameLen);
      ptr += 46 + nameLen + extraLen + commentLen;

      if (name.endsWith("/") || !TEXT_EXT_RE.test(name)) continue;
      if (uncompSize > MAX_ZIP_ENTRY_BYTES) {
        entries.push({ name, oversized: true, uncompSize });
        continue;
      }
      const lfh = Buffer.alloc(30);
      fs.readSync(fd, lfh, 0, 30, localHdrOffset);
      if (lfh.readUInt32LE(0) !== 0x04034b50) continue;
      const lNameLen = lfh.readUInt16LE(26);
      const lExtraLen = lfh.readUInt16LE(28);
      const dataStart = localHdrOffset + 30 + lNameLen + lExtraLen;
      const rawBuf = Buffer.alloc(compSize);
      fs.readSync(fd, rawBuf, 0, compSize, dataStart);
      if (method === 0) entries.push({ name, text: rawBuf.toString("utf8") });
      else if (method === 8) entries.push({ name, text: zlib.inflateRawSync(rawBuf).toString("utf8") });
    }
  } finally {
    fs.closeSync(fd);
  }
  return entries;
}

export function scanPath(targetPath, opts = {}) {
  const resolved = path.resolve(targetPath);
  const findings = [];
  const visit = (p) => {
    const st = fs.statSync(p);
    if (st.isDirectory()) {
      for (const e of fs.readdirSync(p, { withFileTypes: true })) {
        if (e.name === ".git" || e.name === "node_modules" || e.name === "_raw-archives") continue;
        visit(path.join(p, e.name));
      }
    } else if (p.toLowerCase().endsWith(".zip")) {
      const rel = toPosix(path.relative(resolved, p) || path.basename(p));
      if (st.size > MAX_RAW_ZIP_BYTES) {
        findings.push({
          file: rel,
          line: 1,
          kind: "raw-archive-over-10mb",
          preview: `${(st.size / (1024 * 1024)).toFixed(1)} MB -> move to _raw-archives/`,
        });
      }
      for (const entry of readZipTextEntries(p)) {
        if (entry.oversized) continue;
        findings.push(...scanTextForLeaks(entry.text, `${rel}::${entry.name}`, opts));
      }
    } else if (TEXT_EXT_RE.test(p)) {
      const rel = toPosix(path.relative(resolved, p) || path.basename(p));
      findings.push(...scanTextForLeaks(fs.readFileSync(p, "utf8"), rel, opts));
    }
  };
  visit(resolved);
  return findings;
}

export function checkManifestDelta(readmeText, dirPath) {
  const known = new Map();
  for (const line of String(readmeText ?? "").split(/\r?\n/)) {
    if (!line.startsWith("|")) continue;
    const cols = line.split("|").map((c) => c.trim()).filter(Boolean);
    if (cols.length >= 4 && /\.zip/i.test(cols[0])) {
      const fname = cols[0].split(/\s+/)[0];
      known.set(fname, Number(cols[3]) || null);
    }
  }
  const newOrChanged = [];
  const skippedUnchanged = [];
  const over10Mb = [];
  for (const e of fs.readdirSync(dirPath, { withFileTypes: true })) {
    if (!e.isFile() || !e.name.toLowerCase().endsWith(".zip")) continue;
    if (/^unified_mem-/i.test(e.name)) continue;
    const size = fs.statSync(path.join(dirPath, e.name)).size;
    if (size > MAX_RAW_ZIP_BYTES) over10Mb.push({ file: e.name, bytes: size });
    if (known.get(e.name) === size) skippedUnchanged.push(e.name);
    else newOrChanged.push({ file: e.name, bytes: size });
  }
  return { newOrChanged, skippedUnchanged, over10Mb };
}

export function indexGrokJson(data, opts = {}) {
  const sensitiveRe = opts.sensitiveTopicRegex ?? DEFAULT_SENSITIVE_TOPIC_RE;
  const projects = Array.isArray(data.projects) ? data.projects : [];
  const wsMap = new Map(projects.map((p) => [p.workspace_id || "", p.name || ""]));
  const convos = [...(data.conversations || [])].sort((a, b) =>
    String(a.conversation?.create_time || "").localeCompare(String(b.conversation?.create_time || ""))
  );
  let skippedRestricted = 0;
  const rows = [];
  for (const entry of convos) {
    const c = entry.conversation || {};
    const title = String(c.title || "(untitled)").replace(/\s+/g, " ").trim();
    if (sensitiveRe && sensitiveRe.test(title)) {
      skippedRestricted += 1;
      continue;
    }
    const date = String(c.create_time || "").slice(0, 10) || "unknown";
    const humanMsgs = (entry.responses || []).filter((r) => r.response?.sender === "human").length;
    const ws = wsMap.get(c.workspace_id || "");
    rows.push(`- \`${date}\` (${humanMsgs}u) – ${title}${ws ? ` \`[${ws}]\`` : ""}`);
  }
  return [
    "---",
    'name: "grok-auto-index"',
    `description: "Compact Grok conversation index (${rows.length} work chats, ${skippedRestricted} restricted chats omitted)"`,
    "---",
    "",
    `# Grok Export Index (${rows.length} listed, ${skippedRestricted} restricted omitted)`,
    "",
    "## Workspaces",
    ...projects.map((p) => `- **${p.name || "(unnamed)"}** (\`${String(p.create_time || "").slice(0, 10)}\`)`),
    "",
    "## Conversations",
    ...rows,
    "",
  ].join("\n");
}

export function indexGeminiActivity(items, opts = {}) {
  const sensitiveRe = opts.sensitiveTopicRegex ?? DEFAULT_SENSITIVE_TOPIC_RE;
  if (!Array.isArray(items)) throw new Error("Activity export must be a JSON array");
  const months = new Map();
  const rows = [];
  for (const it of items) {
    const date = String(it.time || "").slice(0, 10);
    const clean = String(it.title || "")
      .replace(/^(Prompted|Eingabe:|Asked|Gefragt:)\s*/i, "")
      .replace(/\s+/g, " ")
      .trim();
    if (!clean || (sensitiveRe && sensitiveRe.test(clean))) continue;
    rows.push({ date, text: clean.slice(0, 160) });
    const ym = date.slice(0, 7);
    if (ym) months.set(ym, (months.get(ym) || 0) + 1);
  }
  rows.sort((a, b) => a.date.localeCompare(b.date));
  return [
    "---",
    'name: "gemini-takeout-index"',
    `description: "Compact Gemini activity index (${rows.length} entries)"`,
    "---",
    "",
    `# Gemini Activity Index (${rows.length} entries)`,
    "",
    "## Monthly Volume",
    ...[...months.entries()].sort().map(([m, n]) => `- \`${m}\`: ${n} prompts`),
    "",
    "## Prompts (Chronological)",
    ...rows.map((r) => `- \`${r.date}\` – ${r.text}`),
    "",
  ].join("\n");
}

export function resolveFactConflicts(facts) {
  const byKey = new Map();
  for (const f of facts) {
    const key = String(f.key || "default");
    if (!byKey.has(key)) byKey.set(key, []);
    byKey.get(key).push(f);
  }
  const resolved = [];
  for (const [key, list] of byKey.entries()) {
    const sorted = [...list].sort((a, b) => {
      const da = a.date ? Date.parse(a.date) : -1;
      const db = b.date ? Date.parse(b.date) : -1;
      if (db !== da) return db - da;
      return (b.directFromUser ? 1 : 0) - (a.directFromUser ? 1 : 0);
    });
    const [winner, ...older] = sorted;
    resolved.push({
      key,
      current: winner.statement,
      date: winner.date || null,
      archived: older.map((o) => `[Archived ${winner.date || "updated"}] ${o.statement}`),
    });
  }
  return resolved;
}

export function runMemorySyncCli(argv) {
  const [cmd, target, ...rest] = argv;
  if (cmd === "--help" || cmd === "-h") {
    console.log("usage: memory-sync.mjs <scan|manifest-check|index-grok|index-gemini|resolve-conflicts> <path> [--out <file>]");
    return 0;
  }
  const outIdx = rest.indexOf("--out");
  const outPath = outIdx >= 0 ? rest[outIdx + 1] : null;
  if (!cmd || !target || !fs.existsSync(target)) {
    console.error("usage: memory-sync.mjs <scan|manifest-check|index-grok|index-gemini|resolve-conflicts> <path> [--out <file>]");
    return 2;
  }
  if (cmd === "scan") {
    const hits = scanPath(target);
    for (const h of hits) console.error(`LEAK ${h.file}:${h.line} [${h.kind}] ${h.preview}`);
    console.log(`scan complete: ${hits.length} findings`);
    return hits.length ? 1 : 0;
  }
  if (cmd === "manifest-check") {
    const dir = rest[0];
    if (!dir || !fs.existsSync(dir)) {
      console.error("usage: memory-sync.mjs manifest-check <README.md> <dir>");
      return 2;
    }
    console.log(JSON.stringify(checkManifestDelta(fs.readFileSync(target, "utf8"), dir), null, 2));
    return 0;
  }
  if (cmd === "index-grok") {
    const md = indexGrokJson(JSON.parse(fs.readFileSync(target, "utf8")));
    if (outPath) fs.writeFileSync(outPath, md);
    else process.stdout.write(md);
    return 0;
  }
  if (cmd === "index-gemini") {
    const md = indexGeminiActivity(JSON.parse(fs.readFileSync(target, "utf8")));
    if (outPath) fs.writeFileSync(outPath, md);
    else process.stdout.write(md);
    return 0;
  }
  if (cmd === "resolve-conflicts") {
    const res = resolveFactConflicts(JSON.parse(fs.readFileSync(target, "utf8")));
    console.log(JSON.stringify(res, null, 2));
    return 0;
  }
  return 2;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  process.exit(runMemorySyncCli(process.argv.slice(2)));
}
