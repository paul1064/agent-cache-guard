#!/usr/bin/env node
// prompt-cache-check: lint Claude/Bedrock/Gemini Messages requests, diff consecutive requests for
// prefix-cache invalidation, audit global/workspace rule files (GEMINI.md/AGENTS.md/CLAUDE.md),
// or report cache hit rate + cost from logged usage objects. Node >= 20, zero deps.
// Exit: 0 = ok, 1 = ERROR/invalidation/below --min-hit/volatile rule, 2 = usage error.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MAX_BREAKPOINTS = 4;
const LOOKBACK_WINDOW = 20;
const CHARS_PER_TOKEN = 4;

// Source: platform.claude.com/docs/en/build-with-claude/prompt-caching (2026-11)
const MIN_TOKENS = [
  [/^(opus-5-5|opus-5|sonnet-5-5|haiku-5-5|fable-5(-[12])?|mythos-5(-[12])?)$/, 512],
  [/^(sonnet-5|opus-4-8|sonnet-4(-[56])?|opus-4(-1)?)$/, 1024],
  [/^(opus-4-7|mythos-preview)$/, 2048],
  [/^(opus-4-[56]|haiku-4-5|gemini-.*)$/, 4096],
];
const READ_FACTOR = [
  [/^(fable|mythos)-5-[12]$/, 0.025],
  [/^(opus|sonnet)-5-5$/, 0.05],
];
const WRITE_FACTOR = { "5m": 1.25, "1h": 2 };
const RULE_FILENAMES = new Set(["GEMINI.MD", "AGENTS.MD", "CLAUDE.MD", "GROK.MD", "SKILL.MD"]);

export const toPosixPath = (p) => String(p).replace(/\\/g, "/");

export function normModel(id = "") {
  return String(id).toLowerCase().replace(/^.*claude-/, "").replace(/-\d{8}$/, "").replace(/\[.*\]$/, "");
}
export const minTokens = (m) => MIN_TOKENS.find(([re]) => re.test(normModel(m)))?.[1] ?? null;
export const readFactor = (m) => READ_FACTOR.find(([re]) => re.test(normModel(m)))?.[1] ?? 0.1;

const VOLATILE = [
  [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/, "Zeitstempel"],
  [/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i, "UUID"],
  [/\b(heute ist\s+[a-zäöüß0-9]|today is\s+[a-z0-9]|current (?:date|time)\s*(?:[:=]|is\b)|aktuelle uhrzeit\s*[:=])/i, "Datumsangabe"],
  [/\b(aktueller modus|current mode|active_mode|session_status)\s*[:=]/i, "Dynamischer Modus/Status"],
  [/(?:^|\n)\s*MODUS:\s*(LIVE|AUTONOM)\b/, "Modus-Schalter im Vorspann (gehört in messages)"],
  [/\bMath\.random\(|Date\.now\(/, "Nicht-deterministischer Seed"],
];

const textOf = (b) => (typeof b === "string" ? b : JSON.stringify(b));

function stripCacheControl(val) {
  if (Array.isArray(val)) return val.map(stripCacheControl);
  if (val && typeof val === "object") {
    const out = {};
    for (const k of Object.keys(val)) if (k !== "cache_control") out[k] = stripCacheControl(val[k]);
    return out;
  }
  return val;
}

function sortKeysDeep(val) {
  if (Array.isArray(val)) return val.map(sortKeysDeep);
  if (val && typeof val === "object") {
    const out = {};
    for (const k of Object.keys(val).sort()) out[k] = sortKeysDeep(val[k]);
    return out;
  }
  return val;
}

// Walk the prompt in cache order: tools -> system -> messages. Yields {where, block, text, kind}.
function* walk(body) {
  for (const [i, t] of (body.tools ?? []).entries()) yield { where: `tools[${i}]`, block: t, text: textOf(t), kind: t?.type ?? "tool" };
  if (typeof body.system === "string") yield { where: "system", block: { type: "text", text: body.system }, text: body.system, kind: "text" };
  else for (const [i, b] of (body.system ?? []).entries()) yield { where: `system[${i}]`, block: b, text: textOf(b), kind: b?.type ?? "text" };
  for (const [i, m] of (body.messages ?? []).entries()) {
    if (typeof m.content === "string") {
      yield { where: `messages[${i}]`, block: m, text: m.content, kind: "text", role: m.role };
      continue;
    }
    for (const [j, b] of (m.content ?? []).entries()) {
      yield { where: `messages[${i}].content[${j}]`, block: b, text: textOf(b), kind: b?.type ?? "block", role: m.role };
    }
  }
}

// Consecutive tool_use blocks count as 1 lookback position, same for consecutive tool_result blocks.
function lookbackPositions(blocks) {
  let pos = 0;
  let prevGroup = null;
  return blocks.map((b) => {
    const grp = b.kind === "tool_use" ? "tool_use" : b.kind === "tool_result" ? "tool_result" : null;
    if (!grp || grp !== prevGroup) pos++;
    prevGroup = grp;
    return pos;
  });
}

export function lintRequest(body, modelOverride, opts = {}) {
  const out = [];
  const add = (level, msg) => out.push({ level, msg });
  const model = modelOverride ?? body.model;
  const norm = normModel(model);
  const isBedrock = opts.platform === "bedrock" || /^(?:[a-z]{2}\.)?anthropic\.claude-/i.test(String(model ?? ""));
  const auto = !!body.cache_control;
  const blocks = [...walk(body)];
  const bps = blocks.filter((b) => b.block && typeof b.block === "object" && b.block.cache_control);

  if (Array.isArray(body.tools) && body.tools.length > 1) {
    const names = body.tools.map((t) => String(t?.name ?? ""));
    const sorted = [...names].sort();
    if (names.some((n, idx) => n !== sorted[idx])) {
      add("INFO", "Tool-Liste ist nicht alphabetisch sortiert – deterministische Sortierung schützt vor ungewollter Cache-Invalidierung.");
    }
  }

  if (!auto && bps.length === 0) add("WARN", "Kein cache_control – Caching ist aus. Für den Start: cache_control={type:'ephemeral'} auf oberster Ebene.");
  if (auto && isBedrock) add("ERROR", "Top-Level cache_control wird auf Amazon Bedrock (bedrock-runtime) mit 400 abgelehnt – explizite Breakpoints nutzen.");

  const slots = bps.length + (auto ? 1 : 0);
  if (slots > MAX_BREAKPOINTS) add("ERROR", `${slots} Breakpoints (${bps.length} explizit${auto ? " + 1 automatisch" : ""}) > ${MAX_BREAKPOINTS} → API antwortet 400.`);

  const lastBlock = blocks.at(-1);
  if (auto && lastBlock?.block?.cache_control) {
    const autoTtl = body.cache_control.ttl ?? "5m";
    const lastTtl = lastBlock.block.cache_control.ttl ?? "5m";
    if (autoTtl !== lastTtl) add("ERROR", `Letzter Block (${lastBlock.where}) hat explizite TTL '${lastTtl}', Top-Level cache_control aber '${autoTtl}' → API antwortet 400.`);
    else add("INFO", `Letzter Block (${lastBlock.where}) hat bereits explizites cache_control (${lastTtl}) – Top-Level cache_control bewirkt dort nichts.`);
  }

  // Non-cacheable blocks & sub-blocks
  for (const b of blocks) {
    if (b.block?.cache_control) {
      if (b.kind === "thinking" || b.kind === "redacted_thinking") add("ERROR", `${b.where} ist ein thinking-Block – kann nicht direkt mit cache_control markiert werden.`);
      if (b.kind === "text" && typeof b.block.text === "string" && b.block.text.trim() === "") add("WARN", `${b.where} ist ein leerer Textblock – wird nicht gecacht.`);
    }
    if (Array.isArray(b.block?.citations) && b.block.citations.some((c) => c?.cache_control)) {
      add("ERROR", `citations in ${b.where} können nicht direkt gecacht werden – Top-Level document-Block markieren.`);
    }
  }

  // Mid-conversation system messages check (unsupported on claude-sonnet-5)
  for (const [i, m] of (body.messages ?? []).entries()) {
    if (m?.role === "system" && norm === "sonnet-5") {
      add("ERROR", `messages[${i}] nutzt role:'system' mitten im Gespräch – auf claude-sonnet-5 nicht unterstützt (Top-Level system nutzen).`);
    }
  }

  // Pre-warming (max_tokens: 0) constraints & traps
  if (body.max_tokens === 0) {
    if (body.stream === true) add("ERROR", "max_tokens: 0 mit stream:true → API lehnt Vorwärmen mit invalid_request_error (400) ab.");
    if (body.thinking?.type === "enabled") add("ERROR", "max_tokens: 0 mit thinking.type:'enabled' → API lehnt Vorwärmen mit 400 ab.");
    if (body.output_config?.format) add("ERROR", "max_tokens: 0 mit output_config.format (Structured Outputs) → API lehnt Vorwärmen mit 400 ab.");
    if (["tool", "any"].includes(body.tool_choice?.type)) add("ERROR", `max_tokens: 0 mit tool_choice '${body.tool_choice.type}' → API lehnt Vorwärmen mit 400 ab.`);
    if (auto && bps.length === 0) add("WARN", "max_tokens: 0 (Vorwärmen) mit automatischem Top-Level cache_control bindet den Cache an den Platzhalter – expliziten Breakpoint auf system/tools setzen.");
    else if (bps.some((b) => b.where.startsWith("messages"))) add("WARN", "max_tokens: 0 (Vorwärmen) hat cache_control in messages – Breakpoint gehört auf den geteilten system-/tools-Block.");
  } else if (body.max_tokens === 1 && (body.messages ?? []).length === 1 && /^\s*(warmup|ping|test)\s*$/i.test(textOf(body.messages[0]?.content ?? ""))) {
    add("INFO", "Vorwärm-Workaround max_tokens: 1 erkannt – max_tokens: 0 spart das Ausgabe-Token.");
  }

  // TTL order: entries with longer TTL must come before shorter ones.
  let seen5m = null;
  for (const b of bps) {
    const ttl = b.block.cache_control.ttl ?? "5m";
    if (ttl === "5m" && !seen5m) seen5m = b.where;
    if (ttl === "1h" && seen5m) add("ERROR", `${b.where} hat ttl 1h nach 5m-Breakpoint ${seen5m} – längere TTL muss vorne stehen.`);
  }

  // Volatile content at/before the last explicit breakpoint invalidates the cache each call.
  const lastIdx = bps.length ? blocks.indexOf(bps[bps.length - 1]) : -1;
  for (const b of blocks.slice(0, lastIdx + 1)) {
    for (const [re, what] of VOLATILE) {
      if (what.startsWith("Modus-Schalter") && b.where.startsWith("messages")) continue;
      if (re.test(b.text)) add("WARN", `${what} in ${b.where} vor/auf einem Breakpoint – ändert den Präfix bei jeder Anfrage.`);
    }
  }
  if (auto && !bps.length) {
    for (const b of blocks.filter((x) => !x.where.startsWith("messages"))) {
      for (const [re, what] of VOLATILE) if (re.test(b.text)) add("WARN", `${what} in ${b.where} – bricht den automatischen Cache bei jeder Anfrage. Nach hinten verschieben.`);
    }
  }

  // 20-block lookback window warning when conversation grows past explicit breakpoints without auto caching
  if (!auto && bps.length > 0 && blocks.length > 0) {
    const pos = lookbackPositions(blocks);
    const bpIndices = bps.map((b) => blocks.indexOf(b));
    for (let k = 1; k < bpIndices.length; k++) {
      const span = pos[bpIndices[k]] - pos[bpIndices[k - 1]];
      if (span > LOOKBACK_WINDOW) add("WARN", `Abstand zwischen ${bps[k - 1].where} und ${bps[k].where} beträgt ${span} Positionen (> ${LOOKBACK_WINDOW} Lookback-Fenster) – Zwischen-Breakpoint setzen.`);
    }
  }

  // Minimum cacheable length (estimate).
  const min = minTokens(model);
  if (min === null && model) add("INFO", `Modell '${model}' unbekannt – Mindestlänge nicht geprüft.`);
  if (min !== null && (auto || bps.length)) {
    const upto = auto && !bps.length ? blocks.length - 1 : lastIdx;
    const est = Math.round(blocks.slice(0, upto + 1).reduce((n, b) => n + b.text.length, 0) / CHARS_PER_TOKEN);
    if (est < min) add("WARN", `Präfix ≈ ${est} Token < Minimum ${min} für ${norm} – wird ohne Fehler NICHT gecacht.`);
    else add("INFO", `Präfix ≈ ${est} Token ≥ Minimum ${min}.`);
  }
  return out;
}

const hasImages = (body) => [...walk(body)].some((b) => b.kind === "image");

export function diffRequests(prev, next) {
  const tiers = { tools: "HIT", system: "HIT", messages: "HIT" };
  const findings = [];
  const kill = (fromTier, msg) => {
    findings.push(msg);
    if (fromTier === "tools") tiers.tools = tiers.system = tiers.messages = "INVALIDATED";
    else if (fromTier === "system") tiers.system = tiers.messages = "INVALIDATED";
    else tiers.messages = "INVALIDATED";
  };

  if ((prev.model ?? "") !== (next.model ?? "")) {
    kill("tools", `Modellwechsel ('${prev.model}' → '${next.model}') – jedes Modell besitzt einen isolierten Cache.`);
  }

  const prevToolsRaw = JSON.stringify(stripCacheControl(prev.tools ?? []));
  const nextToolsRaw = JSON.stringify(stripCacheControl(next.tools ?? []));
  if (prevToolsRaw !== nextToolsRaw) {
    const keyOrderOnly = JSON.stringify(sortKeysDeep(stripCacheControl(prev.tools ?? []))) === JSON.stringify(sortKeysDeep(stripCacheControl(next.tools ?? [])));
    kill("tools", keyOrderOnly
      ? "tools: identischer Inhalt, aber geänderte JSON-Schlüsselreihenfolge – invalidiert den gesamten Cache."
      : "tools: Tool-Definitionen hinzugefügt, entfernt oder umsortiert – invalidiert tools, system und messages.");
  }

  if ((prev.speed ?? "standard") !== (next.speed ?? "standard")) {
    kill("system", `speed geändert ('${prev.speed ?? "standard"}' → '${next.speed ?? "standard"}') – invalidiert system- und messages-Cache.`);
  }

  const prevSys = JSON.stringify(stripCacheControl(prev.system ?? ""));
  const nextSys = JSON.stringify(stripCacheControl(next.system ?? ""));
  if (prevSys !== nextSys) {
    kill("system", "system: System-Prompt geändert – invalidiert system- und messages-Cache (Modus/Zeit in messages verschieben).");
  }

  if (JSON.stringify(prev.thinking ?? null) !== JSON.stringify(next.thinking ?? null)) {
    kill("messages", "thinking-Parameter geändert – invalidiert messages-Cache (und modellabhängig tools/system).");
  }
  if ((prev.output_config?.effort ?? null) !== (next.output_config?.effort ?? null)) {
    kill("messages", `output_config.effort geändert ('${prev.output_config?.effort ?? "default"}' → '${next.output_config?.effort ?? "default"}') – für Präfixschutz per role:'system' in messages senden.`);
  }
  if (JSON.stringify(prev.tool_choice ?? null) !== JSON.stringify(next.tool_choice ?? null)) {
    kill("messages", "tool_choice geändert – tools/system bleiben gültig, messages-Cache wird invalidiert.");
  }
  if (hasImages(prev) !== hasImages(next)) {
    kill("messages", "Bild-Präsenz geändert – tools/system bleiben gültig, messages-Cache wird invalidiert.");
  }

  const pm = prev.messages ?? [];
  const nm = next.messages ?? [];
  if (nm.length < pm.length) {
    kill("messages", `messages gekürzt (${pm.length} → ${nm.length}) – Verlaufsbearbeitung bricht den messages-Cache.`);
  } else {
    for (let i = 0; i < pm.length; i++) {
      const a = JSON.stringify(stripCacheControl(pm[i]));
      const b = JSON.stringify(stripCacheControl(nm[i]));
      if (a !== b) {
        const keyOrderOnly = JSON.stringify(sortKeysDeep(stripCacheControl(pm[i]))) === JSON.stringify(sortKeysDeep(stripCacheControl(nm[i])));
        kill("messages", keyOrderOnly
          ? `messages[${i}]: JSON-Schlüsselreihenfolge geändert (z. B. tool_use.input) – bricht Cache ab Runde ${i}.`
          : `messages[${i}]: historische Nachricht nachträglich geändert – bricht Cache ab Runde ${i}.`);
        break;
      }
    }
  }

  return { ok: findings.length === 0, tiers, findings, appendedMessages: Math.max(0, nm.length - pm.length) };
}

function stripCodeForProseAudit(md) {
  return md.replace(/```[\s\S]*?```/g, "").replace(/`[^`\n]+`/g, "");
}

function collectRuleTargets(inputs) {
  const files = [];
  const skip = new Set([".git", "node_modules", ".self-improve", "examples", "fixtures"]);
  for (const p of inputs) {
    const base = path.resolve(p);
    if (!fs.existsSync(base)) continue;
    const baseStat = fs.statSync(base);
    if (baseStat.isFile()) {
      files.push({ full: base, label: toPosixPath(path.basename(base)) });
      continue;
    }
    const walkDir = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        if (skip.has(e.name)) continue;
        const full = path.join(d, e.name);
        if (e.isDirectory()) walkDir(full);
        else if (e.isFile() && RULE_FILENAMES.has(e.name.toUpperCase())) {
          files.push({ full, label: toPosixPath(path.relative(base, full)) });
        }
      }
    };
    walkDir(base);
  }
  const byFull = new Map(files.map((x) => [toPosixPath(x.full), x]));
  return [...byFull.values()].sort((a, b) => a.label.localeCompare(b.label));
}

export function lintRulesFiles(inputs = ["."]) {
  const targets = collectRuleTargets(inputs);
  const findings = [];
  const RULES_VOLATILE = [
    ...VOLATILE,
    [/\$\(date\b/, "Dynamische Shell-Datums-Substitution $(date)"],
  ];
  for (const t of targets) {
    const raw = fs.readFileSync(t.full, "utf8");
    const prose = stripCodeForProseAudit(raw);
    for (const [re, what] of RULES_VOLATILE) {
      if (re.test(prose)) findings.push({ file: t.label, level: "WARN", msg: `${what} in Rule-/Skill-Datei – zerstört den globalen Prompt-Cache bei Änderung.` });
    }
  }
  return { ok: findings.length === 0, filesChecked: targets.length, files: targets.map((t) => t.label), findings };
}

export function usageReport(records, model) {
  const rf = readFactor(model);
  const s = { n: 0, input: 0, read: 0, w5: 0, w1: 0, misses: 0, rewrites: 0, longContextCalls: 0 };
  let prevWrote = false;
  for (const rec of records) {
    const u = rec.usage ?? rec;
    if (typeof u.input_tokens !== "number") continue;
    s.n++;
    const read = u.cache_read_input_tokens ?? 0;
    const created = u.cache_creation_input_tokens ?? 0;
    const w1 = u.cache_creation?.ephemeral_1h_input_tokens ?? 0;
    const reqTotal = u.input_tokens + read + created;
    if (normModel(model) === "haiku-5-5" && reqTotal > 100_000) s.longContextCalls++;
    s.input += u.input_tokens; s.read += read; s.w1 += w1; s.w5 += created - w1;
    if (!read && !created) s.misses++;
    if (created && !read && prevWrote) s.rewrites++;
    prevWrote = created > 0 && !read;
  }
  const total = s.input + s.read + s.w5 + s.w1;
  const cost = s.input + s.w5 * WRITE_FACTOR["5m"] + s.w1 * WRITE_FACTOR["1h"] + s.read * rf;
  return { ...s, total, readFactor: rf, hitRate: total ? s.read / total : 0, costFactor: total ? cost / total : 1 };
}

export function runPccCli(argv) {
  const [cmd, ...rest] = argv;
  const opt = (k) => { const i = rest.indexOf(k); return i >= 0 ? rest[i + 1] : undefined; };
  if (cmd === "--help" || cmd === "-h") {
    console.log(
      "usage: pcc.mjs request <body.json> [--model id] [--platform api|bedrock]\n" +
      "       pcc.mjs usage   <log.jsonl> --model id [--min-hit 0.5]\n" +
      "       pcc.mjs diff    <before.json> <after.json>\n" +
      "       pcc.mjs rules   [path...]"
    );
    return 0;
  }
  if (!cmd || !["request", "usage", "diff", "rules"].includes(cmd)) {
    console.error(
      "usage: pcc.mjs request <body.json> [--model id] [--platform api|bedrock]\n" +
      "       pcc.mjs usage   <log.jsonl> --model id [--min-hit 0.5]\n" +
      "       pcc.mjs diff    <before.json> <after.json>\n" +
      "       pcc.mjs rules   [path...]"
    );
    return 2;
  }

  if (cmd === "rules") {
    const targets = rest.length ? rest : ["."];
    const r = lintRulesFiles(targets);
    for (const f of r.findings) console.log(`${f.level.padEnd(5)} ${f.file}: ${f.msg}`);
    console.log(`geprüft=${r.filesChecked}  warnungen=${r.findings.length}`);
    return r.ok ? 0 : 1;
  }

  if (cmd === "diff") {
    const [f1, f2] = rest;
    if (!f1 || !f2) { console.error("usage: pcc.mjs diff <before.json> <after.json>"); return 2; }
    let b1, b2;
    try { b1 = JSON.parse(fs.readFileSync(f1, "utf8")); b2 = JSON.parse(fs.readFileSync(f2, "utf8")); }
    catch (e) { console.error(e.message); return 2; }
    const d = diffRequests(b1, b2);
    console.log(`Cache-Ebenen: tools=${d.tiers.tools}  system=${d.tiers.system}  messages=${d.tiers.messages}  (+${d.appendedMessages} neue Nachrichten)`);
    for (const msg of d.findings) console.log(`BRUCH ${msg}`);
    return d.ok ? 0 : 1;
  }

  const file = rest[0];
  if (!file) { console.error(`Datei fehlt für '${cmd}'`); return 2; }
  let raw;
  try { raw = fs.readFileSync(file, "utf8"); } catch (e) { console.error(e.message); return 2; }

  if (cmd === "request") {
    let body; try { body = JSON.parse(raw); } catch (e) { console.error(`kein gültiges JSON: ${e.message}`); return 2; }
    const f = lintRequest(body, opt("--model"), { platform: opt("--platform") });
    for (const x of f) console.log(`${x.level.padEnd(5)} ${x.msg}`);
    const errs = f.filter((x) => x.level === "ERROR").length, warns = f.filter((x) => x.level === "WARN").length;
    console.log(`\n${errs} ERROR, ${warns} WARN`);
    return errs ? 1 : 0;
  }

  const model = opt("--model");
  if (!model) { console.error("--model fehlt (bestimmt den Lese-Faktor)"); return 2; }
  const recs = raw.split(/\r?\n/).filter(Boolean).flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });
  const r = usageReport(recs, model);
  if (!r.n) { console.error("keine usage-Objekte gefunden"); return 2; }
  const pct = (x) => `${(x * 100).toFixed(1)} %`;
  console.log(`Anfragen          ${r.n}`);
  console.log(`Input gesamt      ${r.total} Token (gelesen ${r.read}, geschrieben 5m ${r.w5} / 1h ${r.w1}, ungecacht ${r.input})`);
  console.log(`Trefferquote      ${pct(r.hitRate)}`);
  console.log(`Kosten vs. ohne   ${pct(r.costFactor)}  (Lese-Faktor ${r.readFactor}) → Ersparnis ${pct(1 - r.costFactor)}`);
  if (r.longContextCalls) console.log(`INFO  ${r.longContextCalls}× Haiku 5.5 > 100k Token – Cache-Reads/-Writes zählen zur Long-Context-Stufe ($0,50 Basis / $0,05 Read).`);
  if (r.misses) console.log(`WARN  ${r.misses} Anfrage(n) ohne Lesen und Schreiben – Präfix unter Mindestlänge oder kein cache_control.`);
  if (r.rewrites) console.log(`WARN  ${r.rewrites}× erneut geschrieben ohne Treffer – Präfix ändert sich zwischen Anfragen oder TTL abgelaufen.`);
  const minHit = opt("--min-hit");
  return minHit !== undefined && r.hitRate < Number(minHit) ? 1 : 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  process.exit(runPccCli(process.argv.slice(2)));
}
