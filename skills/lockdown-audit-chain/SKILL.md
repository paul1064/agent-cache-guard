---
name: lockdown-audit-chain
description: "O(1) SHA-256 tamper-evident audit ledger, constant-time admin token verifier, shell-segment command safety classifier, and instant READ_ONLY_LOCKDOWN kill-switch guard for autonomous agent runtimes."
argument-hint: "check-cmd \"<cmd>\" [--lockdown] | append <ledger.json> --action <name> | verify-ledger <ledger.json>"
---

# Lockdown-Audit-Chain

Cryptographic auditability and an instant `READ_ONLY_LOCKDOWN` circuit breaker for multi-agent bridges, MCP servers, and CI runners.

```bash
npx agent-cache-guard lockdown check-cmd "git status && rm -rf /" --lockdown
npx agent-cache-guard lockdown append ./audit.json --actor ci --action POLICY_CHECK
npx agent-cache-guard lockdown verify-ledger ./audit.json
```

<!-- INVARIANT START -->
## Invariants

1. Every ledger record chains `prevHash` (genesis = 64 zeros) into `sha256(JSON({seq, timestamp, actor, action, target, detail, prevHash}))`; mutating any historical field invalidates `verifyAuditChain` at the exact tampered `seq`.
2. When `READ_ONLY_LOCKDOWN` is active (`lockdownActive: true`), only verified side-effect-free read/test segments pass; every write, network, redirection (`>`, `<`), or subshell (`$(...)`) command returns `allowed: false` (HTTP `423 Locked`).
3. Multi-segment shell chains (`;`, `&&`, `||`, `|`) are split outside quotes and scored by their highest-risk segment so a safe prefix (`git status && ...`) never masks a destructive payload.
<!-- INVARIANT END -->

## Workflow

1. **Classify Shell Commands Before Execution:**
   ```bash
   node skills/lockdown-audit-chain/scripts/lockdown-audit.mjs check-cmd "git status" --lockdown --json
   ```
2. **Append & Verify Tamper-Evident SHA-256 Audit Entries:**
   ```bash
   node skills/lockdown-audit-chain/scripts/lockdown-audit.mjs append audit-ledger.json --actor ci-runner --action CACHE_GATE_PASS
   node skills/lockdown-audit-chain/scripts/lockdown-audit.mjs verify-ledger audit-ledger.json
   ```
