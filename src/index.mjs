import fs from "node:fs";
import path from "node:path";
import {
  lintRequest,
  diffRequests,
  lintRulesFiles,
  usageReport,
  normModel,
  minTokens,
  readFactor,
  runPccCli,
} from "../skills/prompt-cache-check/scripts/pcc.mjs";
import {
  classifyRule,
  auditSettings,
  generateFromLines,
  runAllowlistCli,
} from "../skills/permission-allowlist/scripts/allowlist.mjs";
import {
  probeEnvironment,
  healEnvironment,
  runHealthProbeCli,
} from "../skills/sandbox-self-heal/scripts/health-probe.mjs";
import {
  sha256Hex,
  verifyTokenConstantTime,
  createLockdownState,
  setLockdownState,
  enforceLockdown,
  appendAuditEntryMut,
  verifyAuditChain,
  evaluateCommandSafety,
  runLockdownCli,
} from "../skills/lockdown-audit-chain/scripts/lockdown-audit.mjs";
import {
  isLuhnValid,
  scanTextForLeaks,
  readZipTextEntries,
  scanPath,
  checkManifestDelta,
  indexGrokJson,
  indexGeminiActivity,
  resolveFactConflicts,
  runMemorySyncCli,
} from "../skills/unified-memory-sync/scripts/memory-sync.mjs";

export {
  lintRequest,
  diffRequests,
  lintRulesFiles,
  usageReport,
  normModel,
  minTokens,
  readFactor,
  runPccCli,
  classifyRule,
  auditSettings,
  generateFromLines,
  runAllowlistCli,
  probeEnvironment,
  healEnvironment,
  runHealthProbeCli,
  sha256Hex,
  verifyTokenConstantTime,
  createLockdownState,
  setLockdownState,
  enforceLockdown,
  appendAuditEntryMut,
  verifyAuditChain,
  evaluateCommandSafety,
  runLockdownCli,
  isLuhnValid,
  scanTextForLeaks,
  readZipTextEntries,
  scanPath,
  checkManifestDelta,
  indexGrokJson,
  indexGeminiActivity,
  resolveFactConflicts,
  runMemorySyncCli,
};

/**
 * Runs a unified zero-proxy FinOps & Security scorecard across a workspace directory.
 */
export function runFullRepoAudit(targetDir = ".") {
  const root = path.resolve(targetDir);
  const rules = lintRulesFiles([root]);
  const sandbox = probeEnvironment(root);
  const leaks = scanPath(root);

  let allowlistIssues = [];
  const claudeSettingsPath = path.join(root, ".claude", "settings.json");
  if (fs.existsSync(claudeSettingsPath)) {
    try {
      allowlistIssues = auditSettings(JSON.parse(fs.readFileSync(claudeSettingsPath, "utf8")));
    } catch (e) {
      allowlistIssues = [{ safe: false, rule: ".claude/settings.json", reason: e.message }];
    }
  }

  const penalty =
    rules.findings.length * 10 +
    sandbox.security_issues.length * 25 +
    sandbox.stale_tmp_files.length * 5 +
    leaks.length * 30 +
    allowlistIssues.length * 20;
  const score = Math.max(0, 100 - penalty);
  const ok =
    rules.ok &&
    sandbox.healthy &&
    leaks.length === 0 &&
    allowlistIssues.length === 0;

  return {
    allowlistIssues,
    leaks,
    ok,
    rules,
    sandbox,
    score,
  };
}
