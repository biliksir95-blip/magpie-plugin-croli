// magpie-plugin-croli — standalone signed access to Croli free models
//
// Croli 0.0.18+ gates its free models on device-signed requests. This plugin
// does that signing itself, so the Croli app does not need to be running:
//
//   1. It reuses the login already on this machine (%APPDATA%\Croli\auth.json),
//      refreshing the Clerk session through Clerk's OAuth endpoint when needed.
//   2. It owns a P-256 device key (created once, stored locally), registers the
//      public key with Croli's device API, and signs every model request:
//      METHOD \n PATH \n timestamp \n nonce \n sha256(body) \n sha256(sk).
//   3. GET /relay/api/relay/search provides the free-pool URL and session key.
//
// Fallbacks, only when standalone mode is unavailable or disabled:
//   CROLI_NATIVE=0
//   1. CROLI_FREE_PROXY_BASE + CROLI_FREE_PROXY_KEY  (explicit override)
//   2. Discovery from a live Croli agent process (Windows): the claude agent is
//      kept alive by the desktop, so its environment carries the current port,
//      path token, and session key. discover-free-proxy.ps1 reads only that.
//   3. CROLI_RELAY_KEY / croli.db relay credentials (pre-gate direct relay)
//
// Discovery is cached for DISCOVERY_TTL_MS and refreshed once automatically if
// the proxy rejects a request (401/403/404) or the connection fails, which is
// what happens after Croli restarts (new port + new session key).
//
// The key is never logged, returned to Magpie, or persisted; it is sent only to
// the loopback proxy Croli itself chose.
//
//   CROLI_VERSION_URL  update manifest used to report the newest version
//   CROLI_APP_VERSION  pin the reported version instead of reading the feed
//
// The model catalog is fetched from `{base}/models` with the same key, so
// Magpie lists exactly what the endpoint currently serves. Claude names are
// mapped to the keys Magpie users already know:
//   claude-opus-5.5   -> claude-opus-5-5
//   claude-sonnet-5   -> claude-sonnet-5-5

import { spawn } from "node:child_process"
import { appendFileSync, existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { getNativeConfig, invalidateNativeConfig, refreshSession, signModelRequest } from "./native.mjs"

const PROVIDER_ID = "croli-local"
const DEFAULT_BASE = "https://ds.croli.net/v1"

// The relay sits behind Croli's client-version gate. Croli's own binary sends
// `User-Agent: croli/<version>`; we do the same, but with the version currently
// published in Croli's update feed instead of the (possibly stale) installed
// one, so an old local Croli profile cannot make the proxy look outdated.
const DEFAULT_VERSION_URL = "https://download.croli.net/release/latest.yml"
const FALLBACK_VERSION = "0.0.17"
const VERSION_TTL_MS = 6 * 60 * 60 * 1000

// Magpie-readable keys for relay model IDs that differ from their API id.
const KEY_BY_UPSTREAM = {
  "claude-opus-5.5": "claude-opus-5-5",
  "claude-sonnet-5": "claude-sonnet-5-5",
}
const UPSTREAM_BY_KEY = Object.fromEntries(
  Object.entries(KEY_BY_UPSTREAM).map(([upstream, key]) => [key, upstream]),
)

const DISPLAY_NAMES = {
  "claude-opus-5-5": "Claude Opus 5.5",
  "claude-sonnet-5-5": "Claude Sonnet 5.5",
  "claude-fable-5-2": "Claude Fable 5.2",
  "claude-haiku-4-5-20251001": "Claude Haiku 4.5",
  "claude-sonnet-4-5-20250929": "Claude Sonnet 4.5",
}
const CONTEXTS = {
  "claude-opus-5-5": 1000000,
  "claude-sonnet-5-5": 1000000,
  "claude-fable-5-2": 1000000,
}

// Used only when the relay cannot be reached at plugin load. Kept minimal on
// purpose: the live /v1/models answer is the source of truth.
const FALLBACK_CATALOG = [
  { upstream: "claude-opus-5.5", key: "claude-opus-5-5", name: "Claude Opus 5.5", context: 1000000 },
  { upstream: "gpt-5.6-luna", key: "gpt-5.6-luna", name: "gpt-5.6-luna", context: 200000 },
  { upstream: "gpt-6.1-sol", key: "gpt-6.1-sol", name: "gpt-6.1-sol", context: 200000 },
  { upstream: "gpt-5.6-sol", key: "gpt-5.6-sol", name: "gpt-5.6-sol", context: 200000 },
  { upstream: "DeepSeek-V4.1-Flash", key: "DeepSeek-V4.1-Flash", name: "DeepSeek V4.1 Flash", context: 200000 },
]

function baseUrl() {
  return String(process.env.CROLI_RELAY_BASE || DEFAULT_BASE).replace(/\/+$/, "")
}

// Endpoint bases are used with `${base}/chat/completions`, so every base must
// end in /v1. Relay bases already do; discovered proxy bases may not.
function normalizeBase(raw) {
  const base = String(raw || "").trim().replace(/\/+$/, "")
  if (!base) return ""
  return /\/v1$/.test(base) ? base : `${base}/v1`
}

const DISCOVERY_TTL_MS = 5 * 60 * 1000
const DISCOVERY_FAIL_TTL_MS = 30 * 1000
const DISCOVERY_TIMEOUT_MS = 8000

let proxyCache = { value: null, at: 0, checkedAt: 0 }
let proxyInflight = null

function discoveryScriptPath() {
  return join(dirname(fileURLToPath(import.meta.url)), "discover-free-proxy.ps1")
}

function runDiscovery() {
  return new Promise((resolve) => {
    let child
    try {
      child = spawn(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-File", discoveryScriptPath()],
        { windowsHide: true, stdio: ["ignore", "pipe", "ignore"] },
      )
    } catch {
      resolve(null)
      return
    }
    let settled = false
    let out = ""
    const finish = (value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(value)
    }
    const timer = setTimeout(() => {
      try { child.kill() } catch {}
      finish(null)
    }, DISCOVERY_TIMEOUT_MS)
    child.stdout?.setEncoding("utf8")
    child.stdout?.on("data", (chunk) => {
      out += chunk
      if (out.length > 64 * 1024) finish(null)
    })
    child.on("error", () => finish(null))
    child.on("close", (code) => {
      if (code !== 0) return finish(null)
      try {
        const found = JSON.parse(out.trim())
        if (found && typeof found.base === "string" && typeof found.key === "string" && found.key) {
          finish({ base: normalizeBase(found.base), key: found.key, kind: "proxy" })
          return
        }
      } catch {}
      finish(null)
    })
  })
}

// The loopback endpoint Croli currently hands its agents. Cached; a miss is
// cached briefly so a stopped Croli does not make every request spawn
// PowerShell. `force` re-reads the live process environment.
async function discoverLocalProxy({ force = false } = {}) {
  const overrideBase = String(process.env.CROLI_FREE_PROXY_BASE || "").trim()
  const overrideKey = String(process.env.CROLI_FREE_PROXY_KEY || "").trim()
  if (overrideBase && overrideKey) {
    return { base: normalizeBase(overrideBase), key: overrideKey, kind: "proxy" }
  }
  if (process.platform !== "win32") return null
  const now = Date.now()
  const ttl = proxyCache.value ? DISCOVERY_TTL_MS : DISCOVERY_FAIL_TTL_MS
  if (!force && proxyCache.checkedAt && now - proxyCache.checkedAt < ttl) {
    return proxyCache.value
  }
  if (proxyInflight) return proxyInflight
  proxyInflight = runDiscovery()
    .then((found) => {
      proxyCache = { value: found, at: Date.now(), checkedAt: Date.now() }
      return found
    })
    .finally(() => { proxyInflight = null })
  return proxyInflight
}

function versionUrl() {
  return String(process.env.CROLI_VERSION_URL || DEFAULT_VERSION_URL)
}

function parseVersionManifest(text) {
  const match = /^version:\s*['"]?([0-9][0-9A-Za-z.+-]*)['"]?\s*$/m.exec(String(text || ""))
  return match ? match[1] : null
}

let versionCache = { value: null, at: 0 }

// Latest published Croli version. Order: CROLI_APP_VERSION override, the update
// feed (electron-updater `latest.yml`), then a conservative fallback. Cached so
// the feed is not fetched on every request.
async function latestVersion({ force = false } = {}) {
  const now = Date.now()
  if (!force && versionCache.value && now - versionCache.at < VERSION_TTL_MS) {
    return versionCache.value
  }
  const override = String(process.env.CROLI_APP_VERSION || "").trim()
  if (override) {
    versionCache = { value: override, at: now }
    return override
  }
  try {
    const res = await fetch(versionUrl(), {
      headers: { "user-agent": `croli/${versionCache.value || FALLBACK_VERSION}` },
      signal: AbortSignal.timeout(5000),
    })
    if (res.ok) {
      const version = parseVersionManifest(await res.text())
      if (version) {
        versionCache = { value: version, at: now }
        return version
      }
    }
  } catch {}
  versionCache = { value: versionCache.value || FALLBACK_VERSION, at: now }
  return versionCache.value
}

function clientVersionHeaders(version) {
  return { "user-agent": `croli/${version}` }
}

function dbPath() {
  return (
    process.env.CROLI_DB ||
    join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"), "Croli", "croli.db")
  )
}

// Read the relay key from Croli's profile. Only `agent_setting.env_json` is
// read, and only OPENAI_API_KEY / OPENAI_BASE_URL are used. The row chosen is
// the installed Codex agent's, which is the one Croli itself uses for the same
// relay.
async function readKeyFromDb() {
  const path = dbPath()
  if (!existsSync(path)) return null
  let db
  try {
    const { Database } = await import("bun:sqlite")
    db = new Database(path, { readonly: true })
  } catch {
    try {
      const { DatabaseSync } = await import("node:sqlite")
      db = new DatabaseSync(path, { readOnly: true })
    } catch {
      return null
    }
  }
  try {
    const sql = `select agent_type as agent_type, env_json as env_json
                   from agent_setting
                  where installed_version is not null
                    and installed_version <> ''
                    and env_json is not null`
    const statement = typeof db.query === "function" ? db.query(sql) : db.prepare(sql)
    for (const row of statement.all()) {
      let agent = String(row?.agent_type || "").trim()
      if (agent.startsWith('"') && agent.endsWith('"')) {
        try { agent = JSON.parse(agent) } catch { agent = agent.slice(1, -1) }
      }
      if (agent !== "codex") continue
      let env
      try { env = JSON.parse(row.env_json) } catch { continue }
      if (!env || typeof env !== "object") continue
      const key = typeof env.OPENAI_API_KEY === "string" ? env.OPENAI_API_KEY.trim() : ""
      if (!key) continue
      const base = typeof env.OPENAI_BASE_URL === "string" ? env.OPENAI_BASE_URL.trim() : ""
      return { key, base: base || null }
    }
    return null
  } catch {
    return null
  } finally {
    try { db.close?.() } catch {}
  }
}

async function getRelayConfig({ force = false } = {}) {
  const envKey = String(process.env.CROLI_RELAY_KEY || "").trim()
  if (envKey) return { key: envKey, base: normalizeBase(baseUrl()), kind: "relay" }
  const overrideBase = String(process.env.CROLI_FREE_PROXY_BASE || "").trim()
  const overrideKey = String(process.env.CROLI_FREE_PROXY_KEY || "").trim()
  if (overrideBase && overrideKey) {
    return { base: normalizeBase(overrideBase), key: overrideKey, kind: "proxy" }
  }
  // Standalone mode (default): the plugin signs with its own device key using
  // the Croli login already on this machine. Croli itself does not need to run.
  if (String(process.env.CROLI_NATIVE || "") !== "0") {
    try {
      const native = await getNativeConfig({ force })
      if (native) return native
    } catch (e) {
      nativeError = e
    }
  }
  const proxy = await discoverLocalProxy({ force })
  if (proxy) return proxy
  const fromDb = await readKeyFromDb()
  if (!fromDb) {
    if (nativeError) throw nativeError
    return null
  }
  return {
    key: fromDb.key,
    base: normalizeBase(fromDb.base || baseUrl()),
    kind: "relay",
  }
}

let nativeError = null

// Headers for one upstream call. Standalone requests are signed per call (the
// signature covers method, path, timestamp, nonce and body hash); proxy/relay
// requests just carry the discovered key.
async function relayHeaders(cfg, method, url, bodyText) {
  if (cfg.kind === "native") {
    return {
      ...signModelRequest({ device: cfg.device, sk: cfg.sk, method, url, body: bodyText }),
      "content-type": "application/json",
    }
  }
  return {
    authorization: `Bearer ${cfg.key}`,
    "content-type": "application/json",
    ...clientVersionHeaders(await latestVersion()),
  }
}

function displayName(upstream) {
  const key = KEY_BY_UPSTREAM[upstream] || upstream
  return DISPLAY_NAMES[key] || upstream
}

function entryFromUpstream(upstream) {
  const key = KEY_BY_UPSTREAM[upstream] || upstream
  return {
    upstream,
    key,
    name: displayName(upstream),
    context: CONTEXTS[key] || 200000,
  }
}

function catalogFromModels(payload) {
  const list = Array.isArray(payload?.data) ? payload.data : Array.isArray(payload) ? payload : []
  const seen = new Set()
  const out = []
  for (const item of list) {
    const upstream = typeof item === "string" ? item : item?.id
    if (typeof upstream !== "string" || !upstream.trim()) continue
    const entry = entryFromUpstream(upstream.trim())
    if (seen.has(entry.key)) continue
    seen.add(entry.key)
    out.push(entry)
  }
  return out
}

let catalogCache = null
let catalogCacheAt = 0
let catalogCacheBase = null
const CATALOG_TTL_MS = 10 * 60 * 1000

async function loadCatalog({ force = false } = {}) {
  const now = Date.now()
  let cfg = null
  try {
    cfg = await getRelayConfig({ force })
  } catch {
    cfg = null
  }
  if (
    !force &&
    catalogCache &&
    catalogCacheBase === (cfg?.base || null) &&
    now - catalogCacheAt < CATALOG_TTL_MS
  ) {
    return catalogCache
  }
  if (cfg) {
    try {
      const modelsUrl = `${cfg.base}/models`
      const res = await fetch(modelsUrl, {
        headers: await relayHeaders(cfg, "GET", modelsUrl, ""),
      })
      if (res.ok) {
        const models = catalogFromModels(await res.json())
        if (models.length) {
          catalogCache = models
          catalogCacheAt = now
          catalogCacheBase = cfg.base
          return catalogCache
        }
      }
    } catch {}
  }
  catalogCache = FALLBACK_CATALOG.map((entry) => ({ ...entry }))
  catalogCacheAt = now
  catalogCacheBase = cfg?.base || null
  return catalogCache
}

function resolveEntry(catalog, raw) {
  const requested = String(raw || "").trim()
  if (!requested) return null
  const prefix = `${PROVIDER_ID}/`
  const key = requested.startsWith(prefix) ? requested.slice(prefix.length) : requested
  return (
    catalog.find((entry) => entry.key === key) ||
    catalog.find((entry) => entry.upstream === key) ||
    catalog.find((entry) => entry.upstream === UPSTREAM_BY_KEY[key]) ||
    null
  )
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  })
}

function errorResponse(message, status = 502) {
  return jsonResponse(
    { error: { message, type: "croli_relay_error", code: status } },
    status,
  )
}

// Statuses a Croli relay channel returns when the channel (not the model pool)
// is out of capacity or unhealthy; a different channel usually serves the same
// model. 402 carries quota errors such as `MONTHLY_REQUEST_COUNT`.
const TRANSIENT_STATUS = new Set([402, 408, 425, 429, 500, 502, 503, 504])
const UPSTREAM_ATTEMPTS = 3
const UPSTREAM_BACKOFF_MS = [700, 1800]
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

const FORWARDED_PARAMS = [
  "temperature",
  "top_p",
  "max_tokens",
  "max_completion_tokens",
  "stop",
  "presence_penalty",
  "frequency_penalty",
  "seed",
  "response_format",
  "tools",
  "tool_choice",
]

// Chat Completions only understands `text` and `image_url` content parts.
// Responses-style parts (`input_text`/`output_text`) and Anthropic-style blocks
// reach us from clients such as Claude Desktop and Codex; forwarding them
// unchanged makes the pool see a message with no readable text (the model then
// answers that the input was empty) or reject the body outright.
function normalizeContent(content) {
  if (content == null) return ""
  if (typeof content === "string") return content
  if (!Array.isArray(content)) return typeof content === "object" ? JSON.stringify(content) : String(content)
  const parts = []
  const pushText = (text) => {
    if (typeof text === "string" && text.length) parts.push({ type: "text", text })
  }
  for (const part of content) {
    if (part == null) continue
    if (typeof part === "string") { pushText(part); continue }
    const type = String(part.type || "")
    if (type === "text" || type === "input_text" || type === "output_text") pushText(part.text)
    else if (type === "refusal") pushText(part.refusal)
    else if (type === "image_url") {
      const image = typeof part.image_url === "string" ? { url: part.image_url } : part.image_url
      if (image?.url) parts.push({ type: "image_url", image_url: image })
    } else if (type === "input_image") {
      const url = part.image_url || part.url
      if (url) parts.push({ type: "image_url", image_url: { url } })
    } else if (type === "tool_result") {
      // Tool output is plain text as far as a chat-completions pool is concerned.
      const inner = Array.isArray(part.content)
        ? part.content.map((item) => (typeof item === "string" ? item : item?.text || "")).join("\n")
        : normalizeContent(part.content)
      pushText(inner)
    }
  }
  if (!parts.length) return ""
  // A text-only turn is safest as a plain string: some channels reject unknown
  // part objects but every channel accepts a string.
  if (parts.every((part) => part.type === "text")) return parts.map((part) => part.text).join("\n")
  return parts
}

function systemText(system) {
  if (!system) return ""
  if (typeof system === "string") return system
  if (Array.isArray(system)) return system.map((part) => (typeof part === "string" ? part : part?.text || "")).join("\n")
  return ""
}

// Responses-API input items -> chat messages, used only when the client sent no
// `messages` at all.
function messagesFromInput(input) {
  if (!Array.isArray(input)) return []
  const out = []
  for (const item of input) {
    if (!item || typeof item !== "object") continue
    if (item.type === "message" || item.role) {
      const role = item.role === "developer" ? "system" : item.role
      if (!role) continue
      out.push({ role, content: normalizeContent(item.content) })
    } else if (item.type === "function_call_output") {
      out.push({ role: "tool", content: normalizeContent(item.output) })
    } else if (item.type === "input_text" && typeof item.text === "string") {
      out.push({ role: "user", content: item.text })
    }
  }
  return out
}

// Build the message list the pool will actually read. Returns [] when the
// request carries no user-readable content.
function normalizeMessages(body) {
  let messages = Array.isArray(body?.messages) ? body.messages : []
  if (!messages.length) messages = messagesFromInput(body?.input)
  if (!messages.length && typeof body?.prompt === "string") messages = [{ role: "user", content: body.prompt }]
  const out = []
  for (const message of messages) {
    if (!message || typeof message !== "object") continue
    const role = String(message.role || "user")
    const next = { ...message, role, content: normalizeContent(message.content) }
    if (next.content === "" && !next.tool_calls) continue
    out.push(next)
  }
  const system = systemText(body?.system ?? body?.instructions)
  if (system && !out.some((message) => message.role === "system" || message.role === "developer")) {
    out.unshift({ role: "system", content: system })
  }
  return out
}

// Structure-only diagnostics (no message text). Enabled by setting
// CROLI_DEBUG to a file path, or by creating the marker file
// %APPDATA%\Croli\magpie-debug.on (handy when the env cannot reach Magpie's
// plugin host).
function debugFile() {
  if (process.env.CROLI_DEBUG) return process.env.CROLI_DEBUG
  try {
    const marker = join(process.env.APPDATA || homedir(), "Croli", "magpie-debug.on")
    if (existsSync(marker)) return join(process.env.APPDATA || homedir(), "Croli", "magpie-debug.jsonl")
  } catch {}
  return ""
}

function describeContent(content) {
  if (typeof content === "string") return { type: "string", len: content.length }
  if (Array.isArray(content)) return { type: "array", parts: content.map((part) => (part?.type || typeof part)) }
  return { type: typeof content }
}

function debugResponse(upstream, stream) {
  const file = debugFile()
  if (!file) return
  try {
    const keep = {}
    for (const name of ["x-magpie-provider", "x-magpie-model", "x-new-api-version", "x-oneapi-request-id", "server", "content-type"]) {
      const value = upstream?.headers?.get?.(name)
      if (value) keep[name] = value
    }
    appendFileSync(file, `${JSON.stringify({ at: new Date().toISOString(), event: "response", stream, status: upstream?.status, headers: keep })}\n`)
  } catch {}
}

function debugShape(body, outbound) {
  const file = debugFile()
  if (!file) return
  try {
    const messages = Array.isArray(body?.messages) ? body.messages : []
    const shape = {
      at: new Date().toISOString(),
      keys: Object.keys(body || {}).sort(),
      model: body?.model,
      stream: Boolean(body?.stream),
      hasSystem: Boolean(body?.system ?? body?.instructions),
      hasInput: Array.isArray(body?.input),
      tools: Array.isArray(body?.tools) ? body.tools.length : 0,
      messages: messages.map((message) => ({
        role: message?.role,
        content: describeContent(message?.content),
        keys: Object.keys(message || {}),
        toolCalls: Array.isArray(message?.tool_calls) ? message.tool_calls.map((call) => call?.id) : 0,
        toolCallId: message?.tool_call_id,
      })),
    }
    if (outbound) {
      shape.outbound = {
        messages: (outbound.messages || []).map((message) => ({
          role: message?.role,
          content: describeContent(message?.content),
          keys: Object.keys(message || {}),
          toolCalls: Array.isArray(message?.tool_calls) ? message.tool_calls.map((call) => call?.id) : 0,
          toolCallId: message?.tool_call_id,
        })),
        tools: Array.isArray(outbound.tools) ? outbound.tools.length : 0,
      }
    }
    appendFileSync(file, `${JSON.stringify(shape)}\n`)
  } catch {}
}

// Some Croli upstream channels answer an OpenAI chat request with SSE even when
// `stream:false` was requested (observed for claude-opus-5.5). Magpie expects a
// JSON body for non-stream calls, so rebuild one from the chunks.
function aggregateSse(text) {
  const chunks = []
  for (const line of String(text || "").split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue
    const data = line.slice(5).trim()
    if (!data || data === "[DONE]") continue
    try { chunks.push(JSON.parse(data)) } catch {}
  }
  if (!chunks.length) return null
  const first = chunks[0] || {}
  let content = ""
  let reasoning = ""
  let finishReason = null
  let usage = null
  let model = first.model
  for (const chunk of chunks) {
    if (chunk.model) model = chunk.model
    if (chunk.usage) usage = chunk.usage
    for (const choice of chunk.choices || []) {
      const delta = choice.delta || choice.message || {}
      if (typeof delta.content === "string") content += delta.content
      if (typeof delta.reasoning_content === "string") reasoning += delta.reasoning_content
      if (choice.finish_reason) finishReason = choice.finish_reason
    }
  }
  const message = { role: "assistant", content }
  if (reasoning) message.reasoning_content = reasoning
  return {
    id: first.id || `chatcmpl-${Date.now()}`,
    object: "chat.completion",
    created: first.created || Math.floor(Date.now() / 1000),
    model: model || "",
    choices: [{ index: 0, message, finish_reason: finishReason }],
    usage,
  }
}

async function handleFetch(init, fallbackModel) {
  let body
  try {
    body = JSON.parse(String(init?.body ?? "{}"))
  } catch {
    return errorResponse("request body is not JSON", 400)
  }
  const catalog = await loadCatalog()
  const entry = resolveEntry(catalog, body.model ?? fallbackModel)
  if (!entry) {
    const available = catalog.map((item) => item.key).join(", ")
    return errorResponse(`unknown Croli model "${body.model ?? fallbackModel}"; available: ${available}`, 400)
  }
  let cfg
  try {
    cfg = await getRelayConfig()
  } catch (e) {
    return errorResponse(`Croli setup failed: ${String(e?.message || e)}`, 502)
  }
  if (!cfg) {
    return errorResponse(
      "no Croli endpoint found: sign in with the Croli desktop app once so the plugin can reuse the " +
        "session (standalone mode), or start Croli, or set CROLI_FREE_PROXY_BASE/CROLI_FREE_PROXY_KEY " +
        "or CROLI_RELAY_KEY",
      502,
    )
  }

  const requestedStream = Boolean(body.stream)
  const messages = normalizeMessages(body)
  debugShape(body)
  if (!messages.length) {
    return errorResponse(
      "request has no message content for the model (send messages[] with text, or include system/instructions only if intentional)",
      400,
    )
  }
  const payloadFor = (stream) => {
    const payload = { model: entry.upstream, stream }
    payload.messages = messages
    for (const name of FORWARDED_PARAMS) {
      if (body[name] !== undefined) payload[name] = body[name]
    }
    return payload
  }
  let payload = payloadFor(requestedStream)

  const send = async (config, requestBody = payload) => {
    debugShape(body, requestBody)
    const url = `${config.base}/chat/completions`
    const bodyText = JSON.stringify(requestBody)
    const res = await fetch(url, {
      method: "POST",
      headers: await relayHeaders(config, "POST", url, bodyText),
      body: bodyText,
      signal: init?.signal,
    })
    debugResponse(res, requestBody.stream)
    return res
  }

  // The endpoint can move under us: a proxy restart changes port/key, and a
  // standalone device signature is rejected once the pool key rotates or the
  // Clerk session is refreshed. Reload once and retry before surfacing it.
  const refreshEndpoint = async () => {
    if (cfg.kind === "native") {
      invalidateNativeConfig()
      // The upstream may have rejected the Clerk access token itself; refresh
      // it unconditionally once before rebuilding the endpoint.
      try { await refreshSession(cfg.authPath, { force: true }) } catch {}
      const fresh = await getRelayConfig({ force: true })
      if (!fresh || fresh.kind !== "native") return false
      cfg = fresh
      return true
    }
    if (cfg.kind !== "proxy") return false
    const fresh = await getRelayConfig({ force: true })
    if (!fresh || fresh.kind !== "proxy") return false
    cfg = fresh
    return true
  }

  let upstream
  try {
    upstream = await send(cfg)
  } catch (e) {
    if (await refreshEndpoint()) {
      try {
        upstream = await send(cfg)
      } catch (e2) {
        return errorResponse(`croli request failed: ${String(e2?.message || e2)}`, 502)
      }
    } else {
      return errorResponse(`croli request failed: ${String(e?.message || e)}`, 502)
    }
  }

  if (upstream.status === 401 || upstream.status === 403 || upstream.status === 404) {
    const stale = await upstream.text().catch(() => "")
    if (await refreshEndpoint()) {
      try {
        upstream = await send(cfg)
      } catch (e) {
        return errorResponse(`croli request failed: ${String(e?.message || e)}`, 502)
      }
      if (!upstream.ok) {
        const text = await upstream.text().catch(() => stale)
        return new Response(text || stale || JSON.stringify({ error: { message: "croli endpoint rejected the request" } }), {
          status: upstream.status,
          headers: { "content-type": upstream.headers.get("content-type") || "application/json" },
        })
      }
    } else if (!upstream.ok) {
      return new Response(
        stale ||
          JSON.stringify({
            error: {
              message:
                "Croli's free-model endpoint rejected the request; make sure you are signed in to Croli (the plugin reuses that login) or that Croli 0.0.19+ is running",
            },
          }),
        { status: upstream.status, headers: { "content-type": "application/json" } },
      )
    }
  }

  if (upstream.status === 426) {
    // A version gate answers 426 (or similar). Re-read the feed once and retry
    // with the freshly published version before giving up.
    const stale = await upstream.text().catch(() => "")
    await latestVersion({ force: true })
    const retried = await send(cfg)
    if (retried.ok) {
      upstream = retried
    } else {
      const text = await retried.text().catch(() => "")
      return new Response(text || stale || JSON.stringify({ error: { message: "version rejected" } }), {
        status: retried.status,
        headers: { "content-type": retried.headers.get("content-type") || "application/json" },
      })
    }
  }

  // Croli routes each model by model + stream flag, so a single healthy request
  // is not guaranteed on the first channel. Retry transient channel failures;
  // the last attempt switches the stream mode, which lands on a different
  // channel path for most models.
  let errorText = ""
  for (let attempt = 1; !upstream.ok; attempt++) {
    errorText = await upstream.text().catch(() => "")
    if (init?.signal?.aborted || !TRANSIENT_STATUS.has(upstream.status) || attempt >= UPSTREAM_ATTEMPTS) break
    await sleep(UPSTREAM_BACKOFF_MS[attempt - 1] ?? 2000)
    if (init?.signal?.aborted) break
    if (attempt === 2) payload = payloadFor(!requestedStream)
    try {
      upstream = await send(cfg)
    } catch (e) {
      errorText = JSON.stringify({ error: { message: `croli request failed: ${String(e?.message || e)}` } })
      break
    }
  }

  if (!upstream.ok) {
    return new Response(errorText || JSON.stringify({ error: { message: "relay error" } }), {
      status: upstream.status,
      headers: { "content-type": upstream.headers.get("content-type") || "application/json" },
    })
  }

  const contentType = upstream.headers.get("content-type") || ""
  if (!requestedStream && contentType.includes("text/event-stream")) {
    const aggregated = aggregateSse(await upstream.text().catch(() => ""))
    if (!aggregated) return errorResponse("croli upstream returned an empty event stream", 502)
    return jsonResponse(aggregated)
  }

  if (requestedStream) {
    if (!contentType.includes("text/event-stream")) {
      // Upstream answered with plain JSON although streaming was requested.
      // Wrap it in one SSE chunk so the client always receives SSE.
      const json = await upstream.json().catch(() => null)
      if (!json) return errorResponse("croli relay returned an invalid JSON body", 502)
      const content = json.choices?.[0]?.message?.content ?? ""
      const chunk = {
        id: json.id,
        object: "chat.completion.chunk",
        created: json.created,
        model: json.model,
        choices: [{ index: 0, delta: { role: "assistant", content }, finish_reason: json.choices?.[0]?.finish_reason ?? "stop" }],
        usage: json.usage,
      }
      return new Response(`data: ${JSON.stringify(chunk)}\n\ndata: [DONE]\n\n`, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      })
    }
    return new Response(upstream.body, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    })
  }

  const json = await upstream.json().catch(() => null)
  if (!json) return errorResponse("croli relay returned an invalid JSON body", 502)
  return jsonResponse(json)
}

const server = async () => ({
  config: async (cfg) => {
    const catalog = await loadCatalog()
    cfg.provider ??= {}
    cfg.provider[PROVIDER_ID] = {
      name: "Croli (standalone)",
      npm: "@ai-sdk/openai-compatible",
      api: "http://croli-relay.invalid/v1",
      models: Object.fromEntries(
        catalog.map((entry) => [
          entry.key,
          {
            name: entry.name,
            limit: { context: entry.context || 200000, output: 16384 },
            tool_call: true,
          },
        ]),
      ),
    }
  },
  auth: {
    provider: PROVIDER_ID,
    methods: [
      {
        type: "api",
        label: "Croli account (reuses your Croli login; Croli does not need to run)",
        placeholder: "local",
      },
    ],
    async loader(getAuth) {
      try { await getAuth() } catch {}
      return {
        apiKey: "local",
        baseURL: "http://croli-relay.invalid/v1",
        async fetch(url, init) {
          return handleFetch(init)
        },
      }
    },
  },
})

export default { id: "magpie-plugin-croli", server }

// Kept for tests; not part of the plugin entry contract.
export const _internal = {
  handleFetch,
  loadCatalog,
  resolveEntry,
  catalogFromModels,
  aggregateSse,
  getRelayConfig,
  relayHeaders,
  readKeyFromDb,
  discoverLocalProxy,
  normalizeBase,
  baseUrl,
  latestVersion,
  parseVersionManifest,
  FORWARDED_PARAMS,
  native: { getNativeConfig, invalidateNativeConfig },
}
