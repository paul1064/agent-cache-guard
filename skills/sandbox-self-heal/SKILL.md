---
name: sandbox-self-heal
description: "Probes and heals local or cloud agent sandboxes: enforces allowed_hosts network policies in environment.yaml, blocks tokens in URLs or plaintext vault.yaml files, reports memory headroom, and cleans orphaned .ck.tmp/.check.patch artifacts."
argument-hint: "<probe|heal> [dir] [--json]"
---

# Sandbox-Self-Heal

Keep autonomous agent sandboxes clean, memory-safe, and free of URL-leaked credentials.

```bash
npx agent-cache-guard sandbox probe . --json
npx agent-cache-guard sandbox heal .
```

<!-- INVARIANT START -->
## Invariants

1. `vault.yaml` and `environment.yaml` must never store raw API tokens; secrets are injected strictly via HTTP headers at runtime, never in URLs or query strings.
2. `heal` deletes exclusively incomplete temporary artifacts (`*.ck.tmp`, `.check.patch`) and never touches valid checkpoints (`.ck`, `.bak`), user files, or Git branches.
3. Every self-heal action emits an explicit audit trail before re-verifying green status.
<!-- INVARIANT END -->

## Workflow

1. **Run Non-Destructive Sandbox Probe:**
   ```bash
   node skills/sandbox-self-heal/scripts/health-probe.mjs probe . --json
   ```
2. **Execute Idempotent Cleanup:**
   ```bash
   node skills/sandbox-self-heal/scripts/health-probe.mjs heal .
   ```
