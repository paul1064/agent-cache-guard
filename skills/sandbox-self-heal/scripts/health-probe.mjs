#!/usr/bin/env node
// Probes and heals agent sandbox environments (vault/environment network allowlists, header-only secrets, memory headroom, stale .tmp files).
//   node health-probe.mjs <probe|heal> [dir] [--json]
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const TOKEN_IN_URL = /https?:\/\/[^\s"']*(\$\{?[A-Z0-9_]*(TOKEN|KEY|SECRET)[A-Z0-9_]*\}?|gh[pousr]_[A-Za-z0-9_]{15,}|sk-ant-[a-z0-9_-]{10,})/i;
const RAW_SECRET = /\b(sk-ant-[a-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9_]{20,})\b/i;

const toPosix = (p) => String(p).replace(/\\/g, "/");

export function probeEnvironment(rootDir) {
  const root = path.resolve(rootDir);
  const issues = [];
  const staleTmpFiles = [];

  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.name === ".git" || e.name === "node_modules") continue;
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile()) {
        const rel = toPosix(path.relative(root, full));
        if (e.name.endsWith(".ck.tmp") || e.name === ".check.patch") {
          staleTmpFiles.push(rel);
        }
        if (/\.(ya?ml|md|sh|mjs)$/i.test(e.name) && !rel.endsWith("health-probe.mjs") && !/(^|[\/._-])tests?[\/._-]/i.test(rel)) {
          const txt = fs.readFileSync(full, "utf8");
          if (TOKEN_IN_URL.test(txt)) issues.push(`${rel}: Token/Secret in URL instead of Authorization header`);
          if (/vault\.ya?ml$/i.test(e.name) && RAW_SECRET.test(txt)) {
            issues.push(`${rel}: Plaintext secret in vault.yaml (only vault placeholders allowed)`);
          }
          if (/environment\.ya?ml$/i.test(e.name) && /networking:/i.test(txt) && !/allowed_hosts:/i.test(txt)) {
            issues.push(`${rel}: environment.yaml missing explicit allowed_hosts allowlist`);
          }
        }
      }
    }
  };
  walk(root);

  const freeMemMb = Math.round(os.freemem() / (1024 * 1024));
  const totalMemMb = Math.round(os.totalmem() / (1024 * 1024));

  return {
    healthy: issues.length === 0 && staleTmpFiles.length === 0,
    memory: { free_mb: freeMemMb, total_mb: totalMemMb },
    stale_tmp_files: staleTmpFiles,
    security_issues: issues,
  };
}

export function healEnvironment(rootDir) {
  const root = path.resolve(rootDir);
  const before = probeEnvironment(root);
  const healed = [];
  for (const rel of before.stale_tmp_files) {
    const full = path.join(root, rel);
    if (fs.existsSync(full)) {
      fs.rmSync(full, { force: true });
      healed.push(rel);
    }
  }
  const after = probeEnvironment(root);
  return { healed, after };
}

export function runHealthProbeCli(argvInput) {
  const argv = [...argvInput];
  if (argv[0] === "--help" || argv[0] === "-h") {
    console.log("usage: health-probe.mjs <probe|heal> [dir] [--json]");
    return 0;
  }
  const asJson = argv.includes("--json") && (argv.splice(argv.indexOf("--json"), 1), true);
  const [cmd, dirArg] = argv;
  if (!cmd || !["probe", "heal"].includes(cmd)) {
    console.error("usage: health-probe.mjs <probe|heal> [dir] [--json]");
    return 2;
  }
  const root = dirArg || ".";
  if (cmd === "probe") {
    const res = probeEnvironment(root);
    if (asJson) console.log(JSON.stringify(res, null, 2));
    else {
      for (const i of res.security_issues) console.error("SECURITY  " + i);
      for (const t of res.stale_tmp_files) console.error("ARTIFACT  " + t);
      console.log(`healthy=${res.healthy}  free_mem=${res.memory.free_mb}MB  issues=${res.security_issues.length}  stale_tmp=${res.stale_tmp_files.length}`);
    }
    return res.healthy ? 0 : 1;
  }

  const r = healEnvironment(root);
  if (asJson) console.log(JSON.stringify(r, null, 2));
  else {
    for (const h of r.healed) console.log("HEALED  " + h);
    console.log(`healed=${r.healed.length}  healthy=${r.after.healthy}`);
  }
  return r.after.healthy ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  process.exit(runHealthProbeCli(process.argv.slice(2)));
}
