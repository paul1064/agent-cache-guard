---
name: prompt-cache-check
description: "Zero-proxy LLM FinOps prompt-cache linter, two-request prefix-invalidation differ, rule-volatility scanner (GEMINI.md, AGENTS.md, CLAUDE.md, SKILL.md), and usage JSONL ROI calculator for Claude 5.5, Bedrock, and Gemini."
argument-hint: "request <body.json> | diff <before.json> <after.json> | rules [path...] | usage <log.jsonl> --model <id>"
---

# Prompt-Cache-Check

Verify that repeated agent prefixes hit the prompt cache (`cache_read_input_tokens > 0` from request 2 onward) without routing live traffic through a third-party proxy.

```bash
npx agent-cache-guard cache rules .
npx agent-cache-guard cache request examples/request-good.json
npx agent-cache-guard cache diff req1.json req2.json
npx agent-cache-guard cache usage examples/usage.jsonl --model claude-opus-5-5 --min-hit 0.7
```

<!-- INVARIANT START -->
## Invariants

1. Hard success signal is `cache_read_input_tokens > 0` from request 2 onward — never merely the presence of `cache_control` in code.
2. Token minimums, read/write multipliers, and breakpoint limits strictly track official model specifications (`opus-5-5` / `sonnet-5-5` = 0.05x read, 512 min tokens; `fable-5-2` / `mythos-5-1` = 0.025x read).
3. Never commit API keys, session tokens, or unredacted customer payloads into fixtures or logs.
<!-- INVARIANT END -->

## Workflow

1. **Audit Rule & Skill Files for Volatile Prefixes (`GEMINI.md`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md`):**
   ```bash
   node skills/prompt-cache-check/scripts/pcc.mjs rules .
   ```
   Flags timestamps, UUIDs, `$(date)` substitutions, and dynamic `current mode:` switches inside static system/rule prose.
2. **Lint Outbound Request Payloads (`messages.create` / Bedrock):**
   ```bash
   node skills/prompt-cache-check/scripts/pcc.mjs request body.json --platform api
   ```
   Catches `> 4` breakpoints, `1h` TTL placed after `5m`, Bedrock top-level `cache_control` 400 errors, `thinking`-block cache markers, `max_tokens: 0` pre-warm traps, and `> 20` block lookback gaps.
3. **Diff Two Consecutive Requests Across `tools` -> `system` -> `messages`:**
   ```bash
   node skills/prompt-cache-check/scripts/pcc.mjs diff turn1.json turn2.json
   ```
   Pinpoints exact cache invalidation causes including JSON key-order shuffles in `tools` or historical `messages`.
4. **Compute Realized Hit Rate & Cost Factor from `usage` Logs:**
   ```bash
   node skills/prompt-cache-check/scripts/pcc.mjs usage usage.jsonl --model claude-sonnet-5-5 --min-hit 0.65
   ```
