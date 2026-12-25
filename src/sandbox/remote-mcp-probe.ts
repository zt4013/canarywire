import { inspectLivePrompts, inspectLiveResources, inspectLiveTools } from "./mcp-probe";
import type {
  DiscoveredMcpPrompt,
  DiscoveredMcpResource,
  DiscoveredMcpTool,
  ToolPoisonFinding,
} from "./mcp-probe";

/**
 * Read-only remote MCP JSON-RPC 2.0 probe for Streamable HTTP and Legacy HTTP+SSE servers.
 *
 * Security invariants:
 * - Strictly read-only metadata discovery (`initialize` -> `notifications/initialized` -> `tools/list`).
 *   Never invokes `tools/call` on remote endpoints.
 * - Cross-origin redirects and cross-origin SSE `endpoint` announcements are rejected so
 *   user-configured `Authorization` / API key headers are never forwarded to third-party origins.
 * - Response sizes, pagination depth, and wall-clock timeouts are strictly bounded.
 */

export type RemoteMcpTransport = "streamable-http" | "sse" | "unknown";

export interface RemoteMcpProbeOptions {
  url: string;
  headers?: Record<string, string>;
  timeoutMs: number;
  clientVersion?: string;
  maxBytes?: number;
  maxPages?: number;
}

export interface RemoteMcpProbeResult {
  handshakeOk: boolean;
  transport: RemoteMcpTransport;
  serverInfo?: { name?: string; version?: string };
  tools: DiscoveredMcpTool[];
  prompts?: DiscoveredMcpPrompt[];
  resources?: DiscoveredMcpResource[];
  toolFindings: ToolPoisonFinding[];
  error?: string;
}

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: number | string | null;
  result?: Record<string, unknown>;
  error?: { code?: number; message?: string };
}

interface SseEvent {
  event: string;
  data: string;
}

const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_PAGES = 10;
const MAX_SAME_ORIGIN_REDIRECTS = 2;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function redactUrl(raw: string): string {
  return raw.replace(/\/\/([^:/@]+):[^@]+@/, "//$1:****@");
}

function parseRemoteUrl(raw: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`Invalid remote MCP URL: ${redactUrl(raw)}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported remote MCP URL scheme "${parsed.protocol}" (only http/https allowed)`);
  }
  return parsed;
}

function buildHeaders(
  baseHeaders: Record<string, string> | undefined,
  extra: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {};
  const seenLower = new Map<string, string>();

  if (baseHeaders) {
    for (const [k, v] of Object.entries(baseHeaders)) {
      const lower = k.toLowerCase();
      seenLower.set(lower, k);
      out[k] = v;
    }
  }
  for (const [k, v] of Object.entries(extra)) {
    const lower = k.toLowerCase();
    const existing = seenLower.get(lower);
    if (existing) {
      delete out[existing];
    }
    seenLower.set(lower, k);
    out[k] = v;
  }
  return out;
}

function parseToolsFromResult(result: Record<string, unknown> | undefined): {
  tools: DiscoveredMcpTool[];
  nextCursor?: string;
} {
  const tools: DiscoveredMcpTool[] = [];
  const rawTools = result?.["tools"];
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
  const nextCursor =
    typeof result?.["nextCursor"] === "string" && result["nextCursor"].length > 0
      ? result["nextCursor"]
      : undefined;
  return { tools, nextCursor };
}

function parsePromptsFromResult(result: Record<string, unknown> | undefined): {
  prompts: DiscoveredMcpPrompt[];
  nextCursor?: string;
} {
  const prompts: DiscoveredMcpPrompt[] = [];
  const raw = result?.["prompts"];
  if (Array.isArray(raw)) {
    for (const p of raw) {
      if (typeof p === "object" && p !== null) {
        const pr = p as Record<string, unknown>;
        const name = typeof pr["name"] === "string" ? pr["name"] : "unnamed";
        const description = typeof pr["description"] === "string" ? pr["description"] : "";
        const args = Array.isArray(pr["arguments"]) ? pr["arguments"] : undefined;
        prompts.push({ name, description, ...(args ? { arguments: args } : {}) });
      }
    }
  }
  const nextCursor =
    typeof result?.["nextCursor"] === "string" && result["nextCursor"].length > 0
      ? result["nextCursor"]
      : undefined;
  return { prompts, nextCursor };
}

function parseResourcesFromResult(result: Record<string, unknown> | undefined): {
  resources: DiscoveredMcpResource[];
  nextCursor?: string;
} {
  const resources: DiscoveredMcpResource[] = [];
  const raw = result?.["resources"];
  if (Array.isArray(raw)) {
    for (const r of raw) {
      if (typeof r === "object" && r !== null) {
        const rr = r as Record<string, unknown>;
        const uri = typeof rr["uri"] === "string" ? rr["uri"] : "";
        if (!uri) continue;
        const name = typeof rr["name"] === "string" ? rr["name"] : uri;
        const description = typeof rr["description"] === "string" ? rr["description"] : "";
        const mimeType = typeof rr["mimeType"] === "string" ? rr["mimeType"] : undefined;
        resources.push({ uri, name, description, ...(mimeType ? { mimeType } : {}) });
      }
    }
  }
  const nextCursor =
    typeof result?.["nextCursor"] === "string" && result["nextCursor"].length > 0
      ? result["nextCursor"]
      : undefined;
  return { resources, nextCursor };
}

function parseServerInfo(result: Record<string, unknown> | undefined): { name?: string; version?: string } | undefined {
  const info = result?.["serverInfo"];
  if (typeof info !== "object" || info === null) return undefined;
  const rec = info as Record<string, unknown>;
  return {
    name: typeof rec["name"] === "string" ? rec["name"] : undefined,
    version: typeof rec["version"] === "string" ? rec["version"] : undefined,
  };
}

/**
 * Fetch wrapper enforcing manual redirect handling so credentials/headers
 * are never forwarded across origins.
 */
async function safeFetch(
  url: URL,
  init: RequestInit,
  signal: AbortSignal,
): Promise<{ response: Response; finalUrl: URL }> {
  let currentUrl = url;
  for (let hop = 0; hop <= MAX_SAME_ORIGIN_REDIRECTS; hop++) {
    const response = await fetch(currentUrl, {
      ...init,
      redirect: "manual",
      signal,
    });

    if (!REDIRECT_STATUSES.has(response.status)) {
      return { response, finalUrl: currentUrl };
    }

    const location = response.headers.get("location");
    await response.body?.cancel().catch(() => {});
    if (!location) {
      throw new Error(`Remote MCP server returned redirect ${response.status} without Location header`);
    }

    let nextUrl: URL;
    try {
      nextUrl = new URL(location, currentUrl);
    } catch {
      throw new Error(`Remote MCP server returned invalid redirect Location header`);
    }

    if (nextUrl.origin !== url.origin) {
      throw new Error(
        `Cross-origin redirect blocked (${url.origin} -> ${nextUrl.origin}) to protect credentials`,
      );
    }
    if (hop === MAX_SAME_ORIGIN_REDIRECTS) {
      throw new Error(`Too many same-origin redirects (>${MAX_SAME_ORIGIN_REDIRECTS})`);
    }
    currentUrl = nextUrl;
  }
  throw new Error("Redirect resolution failed");
}

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Remote MCP response exceeded ${maxBytes} byte limit`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder("utf-8").decode(merged);
}

/**
 * Incremental SSE event parser supporting both CRLF and LF line endings.
 */
class SseParser {
  private buffer = "";
  private eventName = "message";
  private dataLines: string[] = [];

  feed(chunk: string): SseEvent[] {
    this.buffer += chunk;
    const events: SseEvent[] = [];

    let nl = this.buffer.indexOf("\n");
    while (nl >= 0) {
      let line = this.buffer.slice(0, nl);
      this.buffer = this.buffer.slice(nl + 1);
      if (line.endsWith("\r")) line = line.slice(0, -1);

      if (line === "") {
        if (this.dataLines.length > 0) {
          events.push({ event: this.eventName, data: this.dataLines.join("\n") });
        }
        this.eventName = "message";
        this.dataLines = [];
      } else if (!line.startsWith(":")) {
        const colon = line.indexOf(":");
        const field = colon >= 0 ? line.slice(0, colon) : line;
        let value = colon >= 0 ? line.slice(colon + 1) : "";
        if (value.startsWith(" ")) value = value.slice(1);
        if (field === "event") this.eventName = value || "message";
        else if (field === "data") this.dataLines.push(value);
      }
      nl = this.buffer.indexOf("\n");
    }
    return events;
  }

  flush(): SseEvent[] {
    if (this.buffer.length > 0) {
      return this.feed("\n\n");
    }
    if (this.dataLines.length > 0) {
      const ev = { event: this.eventName, data: this.dataLines.join("\n") };
      this.eventName = "message";
      this.dataLines = [];
      return [ev];
    }
    return [];
  }
}

function matchesRpcId(msg: JsonRpcResponse, expectedId: number): boolean {
  return msg.id === expectedId || msg.id === String(expectedId);
}

/**
 * Read an SSE HTTP response body until a JSON-RPC message matching `expectedId` arrives,
 * then immediately cancel the stream so keep-alive connections never hang.
 */
async function readSseJsonRpcResponse(
  response: Response,
  expectedId: number,
  maxBytes: number,
): Promise<JsonRpcResponse | undefined> {
  if (!response.body) return undefined;
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8");
  const parser = new SseParser();
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Remote MCP SSE response exceeded ${maxBytes} byte limit`);
      }
      const events = parser.feed(decoder.decode(value, { stream: true }));
      for (const ev of events) {
        if (!ev.data.trim().startsWith("{")) continue;
        try {
          const msg = JSON.parse(ev.data) as JsonRpcResponse;
          if (matchesRpcId(msg, expectedId)) {
            await reader.cancel().catch(() => {});
            return msg;
          }
        } catch {
          /* ignore non-JSON SSE event data */
        }
      }
    }

    for (const ev of parser.flush()) {
      if (!ev.data.trim().startsWith("{")) continue;
      try {
        const msg = JSON.parse(ev.data) as JsonRpcResponse;
        if (matchesRpcId(msg, expectedId)) return msg;
      } catch {
        /* ignore */
      }
    }
    return undefined;
  } finally {
    reader.releaseLock();
  }
}

async function parseRpcHttpResponse(
  response: Response,
  expectedId: number,
  maxBytes: number,
): Promise<JsonRpcResponse | undefined> {
  const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
  if (contentType.includes("text/event-stream")) {
    return readSseJsonRpcResponse(response, expectedId, maxBytes);
  }
  const text = await readBoundedText(response, maxBytes);
  const trimmed = text.trim();
  if (!trimmed) return undefined;
  const parsed = JSON.parse(trimmed) as JsonRpcResponse | JsonRpcResponse[];
  if (Array.isArray(parsed)) {
    return parsed.find((m) => matchesRpcId(m, expectedId));
  }
  return parsed;
}

interface StreamableAttemptResult {
  fallbackToLegacySse: boolean;
  result?: RemoteMcpProbeResult;
}

async function tryStreamableHttp(
  baseUrl: URL,
  opts: RemoteMcpProbeOptions,
  signal: AbortSignal,
  maxBytes: number,
  maxPages: number,
): Promise<StreamableAttemptResult> {
  let sessionId: string | undefined;
  let activeUrl = baseUrl;

  const postRpc = async (
    payload: Record<string, unknown>,
    expectedId?: number,
  ): Promise<{ status: number; msg?: JsonRpcResponse; url: URL }> => {
    const extra: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (sessionId) extra["Mcp-Session-Id"] = sessionId;

    const { response, finalUrl } = await safeFetch(
      activeUrl,
      {
        method: "POST",
        headers: buildHeaders(opts.headers, extra),
        body: JSON.stringify(payload),
      },
      signal,
    );

    const sid = response.headers.get("mcp-session-id");
    if (sid) sessionId = sid;

    if (response.status === 202 || expectedId === undefined) {
      await response.body?.cancel().catch(() => {});
      return { status: response.status, url: finalUrl };
    }

    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      return { status: response.status, url: finalUrl };
    }

    const msg = await parseRpcHttpResponse(response, expectedId, maxBytes);
    return { status: response.status, msg, url: finalUrl };
  };

  try {
    const init = await postRpc(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "canarywire-lock", version: opts.clientVersion ?? "0.6.0" },
        },
      },
      1,
    );
    activeUrl = init.url;

    // 404 / 405 on POST is the standard signal for a Legacy HTTP+SSE endpoint.
    if (init.status === 404 || init.status === 405) {
      return { fallbackToLegacySse: true };
    }

    if (init.status < 200 || init.status >= 300) {
      return {
        fallbackToLegacySse: false,
        result: {
          handshakeOk: false,
          transport: "streamable-http",
          tools: [],
          toolFindings: [],
          error: `Remote MCP initialize returned HTTP ${init.status}`,
        },
      };
    }

    if (!init.msg?.result) {
      const rpcErr = init.msg?.error?.message ?? "missing initialize result";
      return {
        fallbackToLegacySse: false,
        result: {
          handshakeOk: false,
          transport: "streamable-http",
          tools: [],
          toolFindings: [],
          error: `Remote MCP initialize failed: ${rpcErr}`,
        },
      };
    }

    const serverInfo = parseServerInfo(init.msg.result);
    const caps =
      typeof init.msg.result["capabilities"] === "object" && init.msg.result["capabilities"] !== null
        ? (init.msg.result["capabilities"] as Record<string, unknown>)
        : {};

    // Best-effort initialized notification
    await postRpc({ jsonrpc: "2.0", method: "notifications/initialized" }).catch(() => {});

    // Paginated tools/list enumeration
    const tools: DiscoveredMcpTool[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;
    let nextId = 2;

    for (let page = 0; page < maxPages; page++) {
      const params: Record<string, unknown> = cursor ? { cursor } : {};
      const resp = await postRpc(
        { jsonrpc: "2.0", id: nextId, method: "tools/list", params },
        nextId,
      );
      nextId++;

      if (resp.status < 200 || resp.status >= 300 || !resp.msg?.result) {
        const rpcErr = resp.msg?.error?.message ?? `HTTP ${resp.status}`;
        return {
          fallbackToLegacySse: false,
          result: {
            handshakeOk: false,
            transport: "streamable-http",
            serverInfo,
            tools: [],
            toolFindings: [],
            error: `Remote MCP tools/list failed: ${rpcErr}`,
          },
        };
      }

      const parsed = parseToolsFromResult(resp.msg.result);
      tools.push(...parsed.tools);
      if (!parsed.nextCursor || seenCursors.has(parsed.nextCursor)) break;
      seenCursors.add(parsed.nextCursor);
      cursor = parsed.nextCursor;
    }

    // Best-effort paginated prompts/list & resources/list when advertised by server capabilities
    const prompts: DiscoveredMcpPrompt[] = [];
    if (caps["prompts"] !== undefined) {
      const seenPromptCursors = new Set<string>();
      let pCursor: string | undefined;
      for (let page = 0; page < maxPages; page++) {
        const resp = await postRpc(
          { jsonrpc: "2.0", id: nextId, method: "prompts/list", params: pCursor ? { cursor: pCursor } : {} },
          nextId,
        ).catch(() => undefined);
        nextId++;
        if (!resp || resp.status < 200 || resp.status >= 300 || !resp.msg?.result) break;
        const parsed = parsePromptsFromResult(resp.msg.result);
        prompts.push(...parsed.prompts);
        if (!parsed.nextCursor || seenPromptCursors.has(parsed.nextCursor)) break;
        seenPromptCursors.add(parsed.nextCursor);
        pCursor = parsed.nextCursor;
      }
    }

    const resources: DiscoveredMcpResource[] = [];
    if (caps["resources"] !== undefined) {
      const seenResCursors = new Set<string>();
      let rCursor: string | undefined;
      for (let page = 0; page < maxPages; page++) {
        const resp = await postRpc(
          { jsonrpc: "2.0", id: nextId, method: "resources/list", params: rCursor ? { cursor: rCursor } : {} },
          nextId,
        ).catch(() => undefined);
        nextId++;
        if (!resp || resp.status < 200 || resp.status >= 300 || !resp.msg?.result) break;
        const parsed = parseResourcesFromResult(resp.msg.result);
        resources.push(...parsed.resources);
        if (!parsed.nextCursor || seenResCursors.has(parsed.nextCursor)) break;
        seenResCursors.add(parsed.nextCursor);
        rCursor = parsed.nextCursor;
      }
    }

    return {
      fallbackToLegacySse: false,
      result: {
        handshakeOk: true,
        transport: "streamable-http",
        serverInfo,
        tools,
        prompts,
        resources,
        toolFindings: [
          ...inspectLiveTools(tools),
          ...inspectLivePrompts(prompts),
          ...inspectLiveResources(resources),
        ],
      },
    };
  } finally {
    // Best-effort Streamable HTTP session teardown
    if (sessionId && !signal.aborted) {
      const teardownController = new AbortController();
      const t = setTimeout(() => teardownController.abort(), 500);
      await safeFetch(
        activeUrl,
        {
          method: "DELETE",
          headers: buildHeaders(opts.headers, { "Mcp-Session-Id": sessionId }),
        },
        teardownController.signal,
      )
        .then(({ response }) => response.body?.cancel())
        .catch(() => {})
        .finally(() => clearTimeout(t));
    }
  }
}

async function tryLegacySse(
  baseUrl: URL,
  opts: RemoteMcpProbeOptions,
  outerSignal: AbortSignal,
  maxBytes: number,
  maxPages: number,
): Promise<RemoteMcpProbeResult> {
  const sseController = new AbortController();
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let readerLoop: Promise<void> | undefined;

  const pending = new Map<number, { resolve: (msg: JsonRpcResponse) => void; reject: (err: Error) => void }>();
  let resolveEndpoint!: (url: URL) => void;
  let rejectEndpoint!: (err: Error) => void;
  let endpointSettled = false;

  const endpointPromise = new Promise<URL>((resolve, reject) => {
    resolveEndpoint = (u) => {
      if (!endpointSettled) {
        endpointSettled = true;
        resolve(u);
      }
    };
    rejectEndpoint = (e) => {
      if (!endpointSettled) {
        endpointSettled = true;
        reject(e);
      }
    };
  });
  // Prevent unhandled rejection if endpoint rejects while safeFetch is still pending
  endpointPromise.catch(() => {});

  const rejectAllPending = (err: Error): void => {
    rejectEndpoint(err);
    for (const [, waiter] of pending) waiter.reject(err);
    pending.clear();
  };

  const onOuterAbort = (): void => {
    sseController.abort();
    rejectAllPending(new Error("Remote MCP SSE probe aborted"));
  };
  if (outerSignal.aborted) onOuterAbort();
  else outerSignal.addEventListener("abort", onOuterAbort, { once: true });

  try {
    const { response, finalUrl } = await safeFetch(
      baseUrl,
      {
        method: "GET",
        headers: buildHeaders(opts.headers, { Accept: "text/event-stream" }),
      },
      sseController.signal,
    );

    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      return {
        handshakeOk: false,
        transport: "sse",
        tools: [],
        toolFindings: [],
        error: `Remote MCP SSE endpoint returned HTTP ${response.status}`,
      };
    }

    const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
    if (!contentType.includes("text/event-stream") || !response.body) {
      await response.body?.cancel().catch(() => {});
      return {
        handshakeOk: false,
        transport: "sse",
        tools: [],
        toolFindings: [],
        error: `Remote MCP SSE endpoint did not return text/event-stream`,
      };
    }

    reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8");
    const parser = new SseParser();
    let totalBytes = 0;

    const handleEvent = (ev: SseEvent): void => {
      if (ev.event === "endpoint") {
        const raw = ev.data.trim();
        let target: URL;
        try {
          target = new URL(raw, finalUrl);
        } catch {
          rejectEndpoint(new Error("Remote MCP SSE server announced an invalid endpoint URL"));
          return;
        }
        if (target.origin !== baseUrl.origin) {
          rejectEndpoint(
            new Error(
              `Cross-origin SSE endpoint blocked (${baseUrl.origin} -> ${target.origin}) to protect credentials`,
            ),
          );
          return;
        }
        resolveEndpoint(target);
        return;
      }

      if (ev.data.trim().startsWith("{")) {
        try {
          const msg = JSON.parse(ev.data) as JsonRpcResponse;
          const numericId = typeof msg.id === "number" ? msg.id : typeof msg.id === "string" ? Number(msg.id) : NaN;
          if (Number.isFinite(numericId) && pending.has(numericId)) {
            const waiter = pending.get(numericId)!;
            pending.delete(numericId);
            waiter.resolve(msg);
          }
        } catch {
          /* ignore non-JSON message */
        }
      }
    };

    const activeReader = reader;
    readerLoop = (async () => {
      try {
        while (true) {
          const { done, value } = await activeReader.read();
          if (done) break;
          if (!value) continue;
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            throw new Error(`Remote MCP SSE stream exceeded ${maxBytes} byte limit`);
          }
          for (const ev of parser.feed(decoder.decode(value, { stream: true }))) {
            handleEvent(ev);
          }
        }
        for (const ev of parser.flush()) handleEvent(ev);
        rejectAllPending(new Error("Remote MCP SSE stream closed before response completed"));
      } catch (e) {
        if (!sseController.signal.aborted) {
          rejectAllPending(e instanceof Error ? e : new Error(String(e)));
        }
      }
    })();

    // Wait for `event: endpoint`
    const endpointUrl = await endpointPromise;

    const sendSseRpc = async (
      payload: Record<string, unknown>,
      expectedId?: number,
    ): Promise<JsonRpcResponse | undefined> => {
      let waiterPromise: Promise<JsonRpcResponse> | undefined;
      if (expectedId !== undefined) {
        waiterPromise = new Promise<JsonRpcResponse>((resolve, reject) => {
          pending.set(expectedId, { resolve, reject });
        });
        waiterPromise.catch(() => {});
      }

      const { response: postRes } = await safeFetch(
        endpointUrl,
        {
          method: "POST",
          headers: buildHeaders(opts.headers, {
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream",
          }),
          body: JSON.stringify(payload),
        },
        sseController.signal,
      );

      if (!postRes.ok) {
        await postRes.body?.cancel().catch(() => {});
        if (expectedId !== undefined) pending.delete(expectedId);
        throw new Error(`Remote MCP SSE POST returned HTTP ${postRes.status}`);
      }

      if (expectedId === undefined) {
        await postRes.body?.cancel().catch(() => {});
        return undefined;
      }

      // Some servers respond directly with 200 JSON; standard Legacy SSE returns 202 and sends over SSE stream
      const ct = (postRes.headers.get("content-type") ?? "").toLowerCase();
      if (postRes.status === 200 && ct.includes("application/json")) {
        const direct = await parseRpcHttpResponse(postRes, expectedId, maxBytes);
        if (direct) {
          pending.delete(expectedId);
          return direct;
        }
      } else {
        await postRes.body?.cancel().catch(() => {});
      }

      return waiterPromise;
    };

    const initMsg = await sendSseRpc(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "canarywire-lock", version: opts.clientVersion ?? "0.6.0" },
        },
      },
      1,
    );

    if (!initMsg?.result) {
      return {
        handshakeOk: false,
        transport: "sse",
        tools: [],
        toolFindings: [],
        error: `Remote MCP SSE initialize failed: ${initMsg?.error?.message ?? "missing result"}`,
      };
    }

    const serverInfo = parseServerInfo(initMsg.result);
    const caps =
      typeof initMsg.result["capabilities"] === "object" && initMsg.result["capabilities"] !== null
        ? (initMsg.result["capabilities"] as Record<string, unknown>)
        : {};
    await sendSseRpc({ jsonrpc: "2.0", method: "notifications/initialized" }).catch(() => {});

    const tools: DiscoveredMcpTool[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;
    let nextId = 2;

    for (let page = 0; page < maxPages; page++) {
      const params: Record<string, unknown> = cursor ? { cursor } : {};
      const listMsg = await sendSseRpc(
        { jsonrpc: "2.0", id: nextId, method: "tools/list", params },
        nextId,
      );
      nextId++;

      if (!listMsg?.result) {
        return {
          handshakeOk: false,
          transport: "sse",
          serverInfo,
          tools: [],
          toolFindings: [],
          error: `Remote MCP SSE tools/list failed: ${listMsg?.error?.message ?? "missing result"}`,
        };
      }

      const parsed = parseToolsFromResult(listMsg.result);
      tools.push(...parsed.tools);
      if (!parsed.nextCursor || seenCursors.has(parsed.nextCursor)) break;
      seenCursors.add(parsed.nextCursor);
      cursor = parsed.nextCursor;
    }

    const prompts: DiscoveredMcpPrompt[] = [];
    if (caps["prompts"] !== undefined) {
      const seenPromptCursors = new Set<string>();
      let pCursor: string | undefined;
      for (let page = 0; page < maxPages; page++) {
        const msg = await sendSseRpc(
          { jsonrpc: "2.0", id: nextId, method: "prompts/list", params: pCursor ? { cursor: pCursor } : {} },
          nextId,
        ).catch(() => undefined);
        nextId++;
        if (!msg?.result) break;
        const parsed = parsePromptsFromResult(msg.result);
        prompts.push(...parsed.prompts);
        if (!parsed.nextCursor || seenPromptCursors.has(parsed.nextCursor)) break;
        seenPromptCursors.add(parsed.nextCursor);
        pCursor = parsed.nextCursor;
      }
    }

    const resources: DiscoveredMcpResource[] = [];
    if (caps["resources"] !== undefined) {
      const seenResCursors = new Set<string>();
      let rCursor: string | undefined;
      for (let page = 0; page < maxPages; page++) {
        const msg = await sendSseRpc(
          { jsonrpc: "2.0", id: nextId, method: "resources/list", params: rCursor ? { cursor: rCursor } : {} },
          nextId,
        ).catch(() => undefined);
        nextId++;
        if (!msg?.result) break;
        const parsed = parseResourcesFromResult(msg.result);
        resources.push(...parsed.resources);
        if (!parsed.nextCursor || seenResCursors.has(parsed.nextCursor)) break;
        seenResCursors.add(parsed.nextCursor);
        rCursor = parsed.nextCursor;
      }
    }

    return {
      handshakeOk: true,
      transport: "sse",
      serverInfo,
      tools,
      prompts,
      resources,
      toolFindings: [
        ...inspectLiveTools(tools),
        ...inspectLivePrompts(prompts),
        ...inspectLiveResources(resources),
      ],
    };
  } catch (e) {
    if (outerSignal.aborted) throw e;
    return {
      handshakeOk: false,
      transport: "sse",
      tools: [],
      toolFindings: [],
      error: e instanceof Error ? e.message : String(e),
    };
  } finally {
    outerSignal.removeEventListener("abort", onOuterAbort);
    sseController.abort();
    if (reader) {
      await reader.cancel().catch(() => {});
      try {
        reader.releaseLock();
      } catch {
        /* already released */
      }
    }
    await readerLoop?.catch(() => {});
  }
}

export async function probeRemoteMcpServer(opts: RemoteMcpProbeOptions): Promise<RemoteMcpProbeResult> {
  let baseUrl: URL;
  try {
    baseUrl = parseRemoteUrl(opts.url);
  } catch (e) {
    return {
      handshakeOk: false,
      transport: "unknown",
      tools: [],
      toolFindings: [],
      error: (e as Error).message,
    };
  }

  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxPages = opts.maxPages ?? DEFAULT_MAX_PAGES;
  const timeoutMs = Math.max(100, opts.timeoutMs);

  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    const attempt = await tryStreamableHttp(baseUrl, opts, controller.signal, maxBytes, maxPages);
    if (!attempt.fallbackToLegacySse && attempt.result) {
      return attempt.result;
    }
    return await tryLegacySse(baseUrl, opts, controller.signal, maxBytes, maxPages);
  } catch (e) {
    return {
      handshakeOk: false,
      transport: "unknown",
      tools: [],
      toolFindings: [],
      error: timedOut
        ? `Remote MCP probe timed out after ${timeoutMs}ms (${redactUrl(baseUrl.origin + baseUrl.pathname)})`
        : e instanceof Error
          ? e.message
          : String(e),
    };
  } finally {
    clearTimeout(timer);
  }
}
