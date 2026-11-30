---
name: permission-allowlist
description: "Distills strictly read-only .claude/settings.json permission allowlists from JSONL session transcripts and audits existing agent/MCP permission policies against destructive wildcards, mutations, and shell chaining."
argument-hint: "<audit|generate> <path-or-jsonl> [--out .claude/settings.json]"
---

# Permission-Allowlist

Prompts ask an agent to behave safely; allowlists enforce least privilege in code.

```bash
npx agent-cache-guard allowlist generate skills/permission-allowlist/examples/sample-transcript.jsonl
npx agent-cache-guard allowlist audit .claude/settings.json
```

<!-- INVARIANT START -->
## Invariants

1. Unscoped entries in `permissions.allow` may only grant side-effect-free read operations (`Get-*`, `git status|log|diff|branch|show`, `mcp__*__read_*|get_*|list_*`).
2. Mutating, deleting, network-exfiltrating, or privilege-escalating rules (`rm`, `Remove-Item`, `mutate`, `git push`, `sudo`, `curl -X POST`, `;`, `&&`, `$(...)`) are rejected with Exit `1`.
3. Any `Edit(...)` or `Write(...)` rule must be bounded to a dedicated skill sub-tree (`Edit(/.claude/skills/<name>/**)`), never `*` or repository root.
<!-- INVARIANT END -->

## Workflow

1. **Generate Read-Only Allowlist from Session Transcripts (`JSONL`):**
   ```bash
   node skills/permission-allowlist/scripts/allowlist.mjs generate session.jsonl --out .claude/settings.json
   ```
2. **Audit Existing `.claude/settings.json` in CI:**
   ```bash
   node skills/permission-allowlist/scripts/allowlist.mjs audit .claude/settings.json
   ```
   Returns Exit `0` when all rules pass positive read-only verification, or Exit `1` listing every unsafe rule.
