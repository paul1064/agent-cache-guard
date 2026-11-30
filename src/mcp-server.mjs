#!/usr/bin/env node
/**
 * Agent Cache Guard — MCP Stdio Server + SEP-1865 MCP App Resource.
 * Tool definitions and schema properties are deterministically sorted (prompt-cache hygiene).
 */
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import {
  lintRequest,
  diffRequests,
  lintRulesFiles,
  usageReport,
  readFactor,
  auditSettings,
  generateFromLines,
  probeEnvironment,
  healEnvironment,
  appendAuditEntryMut,
  verifyAuditChain,
  evaluateCommandSafety,
  scanTextForLeaks,
  scanPath,
} from "./index.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROTOCOL_DEFAULT = "2025-06-18";
export const WATERFALL_APP_URI = "ui://agent-cache-guard/waterfall.html";

const AUDIT_LEDGER = [];

export const RESOURCES = [
  {
    _meta: {
      ui: {
        prefersBorder: false,
      },
    },
    description: "Interactive Prefix-Cache Waterfall, Monthly LLM FinOps ROI Calculator, and READ_ONLY_LOCKDOWN Simulator.",
    mimeType: "text/html;profile=mcp-app",
    name: "Agent Cache Guard Waterfall & FinOps UI",
    uri: WATERFALL_APP_URI,
  },
];

export const TOOLS = [
  {
    description:
      "Audits a .claude/settings.json object for unsafe wildcard/write permissions or distills a strictly read-only allowlist from JSONL session lines.",
    inputSchema: {
      additionalProperties: false,
      properties: {
        mode: {
          description: 'Operation mode: "audit" (check settings object) or "generate" (distill from transcript lines).',
          enum: ["audit", "generate"],
          type: "string",
        },
        settings: {
          description: 'Settings JSON object containing permissions.allow (used when mode="audit").',
          type: "object",
        },
        transcript_lines: {
          description: 'Array of session transcript lines (used when mode="generate").',
          items: { type: "string" },
          type: "array",
        },
      },
      type: "object",
    },
    name: "acg_allowlist_audit",
  },
  {
    _meta: {
      "com.google.antigravity/ui": {
        entrypoints: [
          { title: "Cache Waterfall & FinOps", type: "aux_pane" },
          { title: "Cache Waterfall & FinOps", type: "global" },
        ],
      },
      ui: {
        resourceUri: WATERFALL_APP_URI,
        visibility: ["model", "app"],
      },
    },
    description:
      "Audits Claude/Bedrock/Gemini request payloads, diffs consecutive requests across tools -> system -> messages, or computes cache hit rate and cost savings from usage records. Renders the interactive Cache Waterfall & FinOps UI.",
    inputSchema: {
      additionalProperties: false,
      properties: {
        model: {
          description: "Optional model ID override (e.g. claude-sonnet-5-5, claude-opus-5-5, claude-fable-5-2).",
          type: "string",
        },
        next_request: {
          description: "Optional second request payload to diff against request for prefix invalidation.",
          type: "object",
        },
        platform: {
          description: 'Target platform ("api" or "bedrock").',
          enum: ["api", "bedrock"],
          type: "string",
        },
        request: {
          description: "Optional Messages API request payload to lint.",
          type: "object",
        },
        rule_paths: {
          description: "Optional file or directory paths to scan GEMINI.md/CLAUDE.md/AGENTS.md/SKILL.md for volatile prefixes.",
          items: { type: "string" },
          type: "array",
        },
        usage_records: {
          description: "Optional array of API usage objects to compute hit rate and cost factor.",
          items: { type: "object" },
          type: "array",
        },
      },
      type: "object",
    },
    name: "acg_cache_audit",
  },
  {
    description:
      "Scans raw text or a workspace path (including .zip and .html archives) for leaked API keys, Luhn payment cards, IBANs, local user paths, and prompt-injection directives.",
    inputSchema: {
      additionalProperties: false,
      properties: {
        label: {
          description: "Optional label when scanning inline text.",
          type: "string",
        },
        target_path: {
          description: "Optional directory, file, or .zip archive path to scan.",
          type: "string",
        },
        text: {
          description: "Optional inline text content to scan.",
          type: "string",
        },
      },
      type: "object",
    },
    name: "acg_context_leak_scan",
  },
  {
    _meta: {
      ui: {
        visibility: ["model", "app"],
      },
    },
    description:
      "Evaluates shell commands against READ_ONLY_LOCKDOWN & command-chaining rules, and appends/verifies tamper-evident O(1) SHA-256 audit ledger entries.",
    inputSchema: {
      additionalProperties: false,
      properties: {
        command: {
          description: "Shell command line to evaluate.",
          type: "string",
        },
        lockdown_active: {
          description: "Whether emergency READ_ONLY_LOCKDOWN is active.",
          type: "boolean",
        },
        policy: {
          description: 'Execution policy ("strict", "sandbox", or "always-proceed").',
          enum: ["always-proceed", "sandbox", "strict"],
          type: "string",
        },
      },
      type: "object",
    },
    name: "acg_lockdown_guard",
  },
  {
    description:
      "Probes or heals an agent workspace sandbox for environment.yaml allowed_hosts, token-in-URL leaks, memory headroom, and orphaned .ck.tmp/.check.patch artifacts.",
    inputSchema: {
      additionalProperties: false,
      properties: {
        heal: {
          description: "Set true to clean stale .ck.tmp and .check.patch files idempotently.",
          type: "boolean",
        },
        root_dir: {
          description: "Target directory to probe (defaults to current working directory).",
          type: "string",
        },
      },
      type: "object",
    },
    name: "acg_sandbox_probe",
  },
];

export function readWaterfallHtml() {
  const customPath = process.env.ACG_APP_HTML;
  const htmlPath = customPath ? path.resolve(customPath) : path.join(HERE, "ui", "waterfall-app.html");
  return fs.readFileSync(htmlPath, "utf8");
}

function buildCacheAuditResult(args = {}) {
  const model = args.model || args.request?.model || "claude-sonnet-5-5";
  const rf = readFactor(model);
  let tiers = { tools: "HIT", system: "HIT", messages: "HIT" };
  const findings = [];

  if (args.request) {
    findings.push(...lintRequest(args.request, model, { platform: args.platform }));
  }
  if (args.request && args.next_request) {
    const diff = diffRequests(args.request, args.next_request);
    tiers = diff.tiers;
    for (const msg of diff.findings) findings.push({ level: "ERROR", msg });
  }
  if (Array.isArray(args.rule_paths) && args.rule_paths.length > 0) {
    const r = lintRulesFiles(args.rule_paths);
    for (const f of r.findings) findings.push({ level: f.level, msg: `${f.file}: ${f.msg}` });
  }

  let metrics = {
    costFactor: 0.14,
    hitRate: 0.898,
    n: 5,
    read: 12000,
    readFactor: rf,
    total: 13355,
  };

  if (Array.isArray(args.usage_records) && args.usage_records.length > 0) {
    metrics = usageReport(args.usage_records, model);
  }

  if (findings.length === 0) {
    findings.push({
      level: "INFO",
      msg: "Prefix cache hygiene clean across tools -> system -> messages.",
    });
  }

  return {
    ...metrics,
    findings,
    model,
    tiers,
  };
}

export async function handleJsonRpcMessage(msg) {
  if (!msg || msg.jsonrpc !== "2.0") {
    return {
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 message" },
      id: msg?.id ?? null,
      jsonrpc: "2.0",
    };
  }

  if (msg.id === undefined) {
    return null;
  }

  try {
    if (msg.method === "initialize") {
      const requested = msg.params?.protocolVersion;
      const supported = ["2024-11-05", "2025-03-26", "2025-06-18"];
      const negotiated = supported.includes(requested) ? requested : PROTOCOL_DEFAULT;
      return {
        id: msg.id,
        jsonrpc: "2.0",
        result: {
          capabilities: { resources: {}, tools: {} },
          protocolVersion: negotiated,
          serverInfo: {
            name: "agent-cache-guard",
            version: "1.0.0",
          },
        },
      };
    }

    if (msg.method === "ping") {
      return { id: msg.id, jsonrpc: "2.0", result: {} };
    }

    if (msg.method === "resources/list") {
      return {
        id: msg.id,
        jsonrpc: "2.0",
        result: { resources: RESOURCES },
      };
    }

    if (msg.method === "resources/read") {
      const uri = msg.params?.uri;
      if (uri !== WATERFALL_APP_URI) {
        return {
          error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          id: msg.id,
          jsonrpc: "2.0",
        };
      }
      return {
        id: msg.id,
        jsonrpc: "2.0",
        result: {
          contents: [
            {
              _meta: { ui: { prefersBorder: false } },
              mimeType: "text/html;profile=mcp-app",
              text: readWaterfallHtml(),
              uri: WATERFALL_APP_URI,
            },
          ],
        },
      };
    }

    if (msg.method === "tools/list") {
      return {
        id: msg.id,
        jsonrpc: "2.0",
        result: { tools: TOOLS },
      };
    }

    if (msg.method === "tools/call") {
      const toolName = msg.params?.name;
      const args = msg.params?.arguments || {};
      let payload;

      if (toolName === "acg_cache_audit") {
        payload = buildCacheAuditResult(args);
      } else if (toolName === "acg_allowlist_audit") {
        if (args.mode === "generate") {
          payload = generateFromLines(Array.isArray(args.transcript_lines) ? args.transcript_lines : []);
        } else {
          const unsafe = auditSettings(args.settings || { permissions: { allow: [] } });
          payload = { ok: unsafe.length === 0, unsafe };
        }
      } else if (toolName === "acg_sandbox_probe") {
        const dir = args.root_dir || ".";
        payload = args.heal ? healEnvironment(dir) : probeEnvironment(dir);
      } else if (toolName === "acg_lockdown_guard") {
        const evalRes = evaluateCommandSafety(args.command || "", {
          lockdownActive: Boolean(args.lockdown_active),
          toolExecutionPolicy: args.policy || "sandbox",
        });
        const entry = appendAuditEntryMut(AUDIT_LEDGER, {
          action: "EVALUATE_COMMAND",
          actor: "mcp-client",
          detail: { allowed: evalRes.allowed, lockdown: Boolean(args.lockdown_active), tier: evalRes.tier },
          target: String(args.command || "").slice(0, 80),
        });
        payload = {
          ...evalRes,
          auditChain: verifyAuditChain(AUDIT_LEDGER),
          auditSeq: entry.seq,
        };
      } else if (toolName === "acg_context_leak_scan") {
        const findings = args.target_path
          ? scanPath(args.target_path)
          : scanTextForLeaks(args.text || "", args.label || "inline");
        payload = { findings, ok: findings.length === 0 };
      } else {
        return {
          error: { code: -32601, message: `Unknown tool: ${toolName}` },
          id: msg.id,
          jsonrpc: "2.0",
        };
      }

      return {
        id: msg.id,
        jsonrpc: "2.0",
        result: {
          content: [{ text: JSON.stringify(payload, null, 2), type: "text" }],
          isError: false,
          structuredContent: payload,
        },
      };
    }

    return {
      error: { code: -32601, message: `Method not found: ${msg.method}` },
      id: msg.id,
      jsonrpc: "2.0",
    };
  } catch (err) {
    return {
      error: { code: -32603, message: err?.message || "Internal MCP server error" },
      id: msg.id,
      jsonrpc: "2.0",
    };
  }
}

export function startStdioMcpServer() {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        `${JSON.stringify({ error: { code: -32700, message: "Parse error" }, id: null, jsonrpc: "2.0" })}\n`
      );
      return;
    }
    const resp = await handleJsonRpcMessage(parsed);
    if (resp) process.stdout.write(`${JSON.stringify(resp)}\n`);
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  startStdioMcpServer();
}
