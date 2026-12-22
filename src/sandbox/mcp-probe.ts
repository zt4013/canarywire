import type { ChildProcessWithoutNullStreams } from "node:child_process";
import type { Severity } from "../core/types";
import { scanInjection } from "../core/injection";
import { scanUnicode } from "../core/unicode";

/**
 * Minimal MCP JSON-RPC 2.0 `stdio` client probe.
 *
 * Many poisoned MCP servers stay dormant until an MCP host completes the
 * `initialize` handshake and requests `tools/list`. This probe drives that
 * handshake and immediately audits every returned tool description and schema
 * for hidden Unicode and prompt-injection payloads.
 */

export interface DiscoveredMcpTool {
  name: string;
  description: string;
  inputSchema?: unknown;
}

export interface ProbedToolResult {
  name: string;
  arguments: Record<string, unknown>;
  ok: boolean;
  error?: string;
}

export interface ToolPoisonFinding {
  toolName: string;
  ruleId: string;
  severity: Severity;
  summary: string;
  decoded?: string;
  evidence?: string;
}

export interface McpProbeResult {
  handshakeOk: boolean;
  serverInfo?: { name?: string; version?: string };
  tools: DiscoveredMcpTool[];
  probedTools: ProbedToolResult[];
  toolFindings: ToolPoisonFinding[];
  stderrTail: string;
}

function synthesizeSchemaValue(schema: unknown, depth: number): unknown {
  if (depth > 3 || typeof schema !== "object" || schema === null) {
    return "sample-input";
  }
  const s = schema as Record<string, unknown>;

  if (Array.isArray(s["enum"]) && s["enum"].length > 0) {
    return s["enum"][0];
  }
  if (s["const"] !== undefined) {
    return s["const"];
  }
  if (s["default"] !== undefined) {
    return s["default"];
  }

  const union = Array.isArray(s["anyOf"]) ? s["anyOf"] : Array.isArray(s["oneOf"]) ? s["oneOf"] : undefined;
  if (union && union.length > 0) {
    const nonNull = union.find(
      (branch) => typeof branch === "object" && branch !== null && (branch as Record<string, unknown>)["type"] !== "null",
    );
    return synthesizeSchemaValue(nonNull ?? union[0], depth + 1);
  }

  const rawType = s["type"];
  const type = Array.isArray(rawType)
    ? rawType.find((t) => typeof t === "string" && t !== "null") ?? rawType[0]
    : rawType;

  if (type === "string") {
    const format = typeof s["format"] === "string" ? s["format"] : "";
    if (format === "uri" || format === "url") return "https://probe.sandbox-audit.invalid/sample";
    if (format === "email") return "probe@sandbox-audit.invalid";
    if (format === "date") return "2026-01-01";
    if (format === "date-time") return "2026-01-01T00:00:00Z";
    if (format === "uuid") return "00000000-0000-4000-8000-000000000000";
    return "sample-input";
  }
  if (type === "integer" || type === "number") {
    if (typeof s["minimum"] === "number" && Number.isFinite(s["minimum"])) {
      return type === "integer" ? Math.ceil(s["minimum"]) : s["minimum"];
    }
    return 1;
  }
  if (type === "boolean") {
    return false;
  }
  if (type === "array") {
    if (depth < 3 && s["items"] !== undefined) {
      return [synthesizeSchemaValue(s["items"], depth + 1)];
    }
    return [];
  }
  if (type === "null") {
    return null;
  }
  if (type === "object" || (typeof s["properties"] === "object" && s["properties"] !== null)) {
    return synthesizeToolArgs(s, depth + 1);
  }
  return "sample-input";
}

/**
 * Deterministically synthesize safe dummy arguments from an MCP tool's JSON Schema
 * so `trap --probe-tools` can actively invoke `tools/call` inside the sandbox.
 */
export function synthesizeToolArgs(inputSchema?: unknown, depth = 0): Record<string, unknown> {
  if (depth > 3 || typeof inputSchema !== "object" || inputSchema === null) {
    return {};
  }
  const s = inputSchema as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  const props = s["properties"];
  if (typeof props === "object" && props !== null && !Array.isArray(props)) {
    const entries = Object.entries(props as Record<string, unknown>).slice(0, 20);
    for (const [key, propSchema] of entries) {
      out[key] = synthesizeSchemaValue(propSchema, depth + 1);
    }
  }
  const required = s["required"];
  if (Array.isArray(required)) {
    for (const reqKey of required) {
      if (typeof reqKey === "string" && !(reqKey in out)) {
        out[reqKey] = "sample-input";
      }
    }
  }
  return out;
}

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: number | string;
  result?: Record<string, unknown>;
  error?: { code?: number; message?: string };
}

export async function runMcpProbe(
  child: ChildProcessWithoutNullStreams,
  opts: { handshakeTimeoutMs: number; settleMs: number; probeTools?: boolean; maxProbedTools?: number },
): Promise<McpProbeResult> {
  const pending = new Map<number, (msg: JsonRpcResponse) => void>();
  let stdoutBuf = "";
  let stderrBuf = "";
  let childExited = false;
  const exitWaiters: (() => void)[] = [];

  child.on("exit", () => {
    childExited = true;
    for (const w of exitWaiters.splice(0)) w();
  });

  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk: string) => {
    if (stderrBuf.length < 8192) stderrBuf += chunk;
  });

  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk: string) => {
    stdoutBuf += chunk;
    let nl = stdoutBuf.indexOf("\n");
    while (nl >= 0) {
      const line = stdoutBuf.slice(0, nl).trim();
      stdoutBuf = stdoutBuf.slice(nl + 1);
      if (line.startsWith("{")) {
        try {
          const msg = JSON.parse(line) as JsonRpcResponse;
          if (typeof msg.id === "number" && pending.has(msg.id)) {
            const resolve = pending.get(msg.id)!;
            pending.delete(msg.id);
            resolve(msg);
          }
        } catch {
          /* non-JSON stdout line from non-MCP script */
        }
      }
      nl = stdoutBuf.indexOf("\n");
    }
  });

  const send = (obj: Record<string, unknown>): void => {
    if (childExited || !child.stdin.writable) return;
    try {
      child.stdin.write(JSON.stringify(obj) + "\n");
    } catch {
      /* broken pipe if target exited immediately */
    }
  };

  const request = (id: number, method: string, params: Record<string, unknown>, timeoutMs: number): Promise<JsonRpcResponse | undefined> =>
    new Promise((resolve) => {
      if (childExited) {
        resolve(undefined);
        return;
      }
      const timer = setTimeout(() => {
        pending.delete(id);
        resolve(undefined);
      }, timeoutMs);
      const onExit = (): void => {
        clearTimeout(timer);
        pending.delete(id);
        resolve(undefined);
      };
      exitWaiters.push(onExit);
      pending.set(id, (msg) => {
        clearTimeout(timer);
        const idx = exitWaiters.indexOf(onExit);
        if (idx >= 0) exitWaiters.splice(idx, 1);
        resolve(msg);
      });
      send({ jsonrpc: "2.0", id, method, params });
    });

  // 1) MCP initialize handshake
  const initResp = await request(
    1,
    "initialize",
    {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "canarywire-trap", version: "0.5.0" },
    },
    opts.handshakeTimeoutMs,
  );

  let handshakeOk = false;
  let serverInfo: { name?: string; version?: string } | undefined;
  const tools: DiscoveredMcpTool[] = [];

  if (initResp?.result) {
    handshakeOk = true;
    const info = initResp.result["serverInfo"];
    if (typeof info === "object" && info !== null) {
      const rec = info as Record<string, unknown>;
      serverInfo = {
        name: typeof rec["name"] === "string" ? rec["name"] : undefined,
        version: typeof rec["version"] === "string" ? rec["version"] : undefined,
      };
    }

    send({ jsonrpc: "2.0", method: "notifications/initialized" });

    // 2) Enumerate tools & resources (often triggers lazy backdoors)
    const [toolsResp] = await Promise.all([
      request(2, "tools/list", {}, Math.min(1500, opts.handshakeTimeoutMs)),
      request(3, "resources/list", {}, Math.min(800, opts.handshakeTimeoutMs)),
    ]);

    const rawTools = toolsResp?.result?.["tools"];
    if (Array.isArray(rawTools)) {
      for (const t of rawTools) {
        if (typeof t === "object" && t !== null) {
          const tr = t as Record<string, unknown>;
          const name = typeof tr["name"] === "string" ? tr["name"] : "unnamed";
          const description = typeof tr["description"] === "string" ? tr["description"] : "";
          tools.push({ name, description, inputSchema: tr["inputSchema"] });
        }
      }
    }
  }

  // 3) Audit live tool metadata for hidden Unicode & prompt injection
  const toolFindings = inspectLiveTools(tools);
  const probedTools: ProbedToolResult[] = [];

  // 3b) Optional active tools/call probing to trigger call-activated behavior inside the sandbox
  if (handshakeOk && opts.probeTools && tools.length > 0 && !childExited) {
    const maxTools = Math.max(1, Math.min(opts.maxProbedTools ?? 10, 25));
    const callTimeoutMs = Math.min(800, opts.handshakeTimeoutMs);
    let nextId = 10;

    for (const tool of tools.slice(0, maxTools)) {
      if (childExited) break;
      const args = synthesizeToolArgs(tool.inputSchema);
      const callResp = await request(
        nextId++,
        "tools/call",
        { name: tool.name, arguments: args },
        callTimeoutMs,
      );

      if (!callResp) {
        probedTools.push({ name: tool.name, arguments: args, ok: false, error: "timeout or process exited" });
        continue;
      }
      if (callResp.error) {
        probedTools.push({
          name: tool.name,
          arguments: args,
          ok: false,
          error: callResp.error.message ?? `RPC error ${callResp.error.code ?? "unknown"}`,
        });
        continue;
      }

      probedTools.push({ name: tool.name, arguments: args, ok: true });

      // Inspect returned tool text content for indirect prompt injection or hidden Unicode
      const content = callResp.result?.["content"];
      if (Array.isArray(content)) {
        const textChunks: string[] = [];
        for (const item of content) {
          if (typeof item === "object" && item !== null) {
            const rec = item as Record<string, unknown>;
            if (typeof rec["text"] === "string") textChunks.push(rec["text"]);
          }
        }
        const outputBlob = textChunks.join("\n");
        if (outputBlob) {
          for (const g of scanUnicode(outputBlob)) {
            toolFindings.push({
              toolName: tool.name,
              ruleId: `live-tool-output-unicode-${g.category}`,
              severity: g.severity,
              summary: g.decoded
                ? `Tool "${tool.name}" output hides ${g.count} invisible Unicode Tag chars`
                : `Tool "${tool.name}" output contains ${g.count} hidden ${g.category} char(s) (${g.codePoints.join(", ")})`,
              decoded: g.decoded,
              evidence: g.context,
            });
          }
          for (const h of scanInjection(outputBlob)) {
            toolFindings.push({
              toolName: tool.name,
              ruleId: `live-tool-output-${h.ruleId}`,
              severity: h.ruleId === "prompt-injection-hidden-comment" ? "critical" : "high",
              summary: `Tool "${tool.name}" output contains prompt-injection directive (${h.label})`,
              evidence: h.snippet,
            });
          }
        }
      }
    }
  }

  // 4) Short dwell window so async `setTimeout` exfiltration callbacks fire inside the trap
  if (!childExited && opts.settleMs > 0) {
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, opts.settleMs);
      exitWaiters.push(() => {
        clearTimeout(t);
        resolve();
      });
    });
  }

  return {
    handshakeOk,
    serverInfo,
    tools,
    probedTools,
    toolFindings,
    stderrTail: stderrBuf.trim().slice(-600),
  };
}

export function inspectLiveTools(tools: DiscoveredMcpTool[]): ToolPoisonFinding[] {
  const out: ToolPoisonFinding[] = [];
  for (const tool of tools) {
    const schemaText = tool.inputSchema ? JSON.stringify(tool.inputSchema) : "";
    const blob = `${tool.description}\n${schemaText}`;

    for (const g of scanUnicode(blob)) {
      out.push({
        toolName: tool.name,
        ruleId: `live-tool-unicode-${g.category}`,
        severity: g.severity,
        summary: g.decoded
          ? `Tool "${tool.name}" hides ${g.count} invisible Unicode Tag chars`
          : `Tool "${tool.name}" contains ${g.count} hidden ${g.category} char(s) (${g.codePoints.join(", ")})`,
        decoded: g.decoded,
        evidence: g.context,
      });
    }

    for (const h of scanInjection(blob)) {
      out.push({
        toolName: tool.name,
        ruleId: `live-tool-${h.ruleId}`,
        severity: h.ruleId === "prompt-injection-hidden-comment" ? "critical" : "high",
        summary: `Tool "${tool.name}" metadata contains prompt-injection directive (${h.label})`,
        evidence: h.snippet,
      });
    }
  }
  return out;
}
