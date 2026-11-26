import http from "node:http"
import assert from "node:assert/strict"

// Standalone mode: the plugin must talk HTTP to the relay and must not start
// any process. A local HTTP server stands in for https://ds.croli.net/v1.
// Two modes are exercised against the same mock: relay credentials via
// CROLI_RELAY_KEY (no process discovery) and the local signed-proxy override
// via CROLI_FREE_PROXY_BASE/KEY. The real discovery helper is Windows-only and
// needs a live Croli, so the override is what the test covers.
const calls = []
const modelAuths = []
const counts = {}
const streamFlags = {}
const server = http.createServer((req, res) => {
  let raw = ""
  req.on("data", (chunk) => { raw += chunk })
  req.on("end", () => {
    const auth = req.headers.authorization || ""
    if (req.url === "/release/latest.yml") {
      res.writeHead(200, { "content-type": "text/yaml" })
      res.end("version: 9.9.9\nfiles:\n  - url: Croli-Setup-9.9.9-x64.exe\n")
      return
    }
    if (req.url.endsWith("/v1/models")) {
      modelAuths.push(auth)
      assert.equal(req.headers["user-agent"], "croli/9.9.9", "catalog fetch must report the latest version")
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({
        data: [
          { id: "claude-fable-5-2" },
          { id: "gpt-6-luna" },
          { id: "gpt-6.1-sol" },
          { id: "gpt-5.6-luna" },
          { id: "gpt-5.6-sol" },
          { id: "claude-sonnet-5" },
          { id: "claude-opus-5.5" },
          { id: "claude-sse-test" },
          { id: "json-test" },
          { id: "flaky-402" },
          { id: "flip-402" },
          { id: "dead-402" },
        ],
      }))
      return
    }
    if (req.url.endsWith("/v1/chat/completions")) {
      const body = JSON.parse(raw)
      calls.push({ auth, ua: req.headers["user-agent"], body })
      counts[body.model] = (counts[body.model] || 0) + 1
      ;(streamFlags[body.model] ??= []).push(Boolean(body.stream))
      if (body.model === "dead-402" || (body.model === "flaky-402" && counts[body.model] === 1) || (body.model === "flip-402" && !body.stream)) {
        // A single relay channel out of quota; the pool still serves the model.
        res.writeHead(402, { "content-type": "application/json" })
        res.end(JSON.stringify({ error: { message: "opencodezen-x: MONTHLY_REQUEST_COUNT", type: "new_api_error" } }))
        return
      }
      if (body.model === "json-test") {
        // Upstream ignores stream:true and answers with plain JSON.
        res.writeHead(200, { "content-type": "application/json" })
        res.end(JSON.stringify({
          id: "msg_plain",
          object: "chat.completion",
          created: 1795500001,
          model: body.model,
          choices: [{ index: 0, message: { role: "assistant", content: "PLAIN" }, finish_reason: "stop" }],
          usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 },
        }))
        return
      }
      if (body.stream || body.model === "claude-sse-test") {
        // claude-sse-test mimics Croli's claude channel: SSE even for stream:false.
        res.writeHead(200, { "content-type": "text/event-stream" })
        res.write(`data: ${JSON.stringify({
          id: "msg_stream",
          object: "chat.completion.chunk",
          model: body.model,
          choices: [{ index: 0, delta: { content: "SSE-" }, finish_reason: null }],
        })}\n\n`)
        res.write(`data: ${JSON.stringify({
          id: "msg_stream",
          object: "chat.completion.chunk",
          model: body.model,
          choices: [{ index: 0, delta: { content: "AGG" }, finish_reason: "stop" }],
        })}\n\n`)
        res.write(`data: ${JSON.stringify({
          id: "msg_stream",
          object: "chat.completion.chunk",
          model: body.model,
          choices: [],
          usage: { prompt_tokens: 7, completion_tokens: 2, total_tokens: 9 },
        })}\n\n`)
        res.end("data: [DONE]\n\n")
        return
      }
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({
        id: "msg_upstream_1",
        object: "chat.completion",
        created: 1795500000,
        model: `group/auto-${body.model}`,
        choices: [{ index: 0, message: { role: "assistant", content: "UPSTREAM-REPLY" }, finish_reason: "stop" }],
        usage: { prompt_tokens: 11, completion_tokens: 2, total_tokens: 13 },
      }))
      return
    }
    res.writeHead(404)
    res.end()
  })
})
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve))
const port = server.address().port

process.env.CROLI_RELAY_BASE = `http://127.0.0.1:${port}/v1`
process.env.CROLI_RELAY_KEY = "test-key"
process.env.CROLI_VERSION_URL = `http://127.0.0.1:${port}/release/latest.yml`
process.env.CROLI_DB = "C:/nonexistent-croli.db"
delete process.env.CROLI_APP_VERSION

const { default: plugin, _internal } = await import("../index.mjs")

const hooks = await plugin.server({})
const cfg = {}
await hooks.config(cfg)
const models = cfg.provider["croli-local"].models
const keys = Object.keys(models)
console.log("provider:", Object.keys(cfg.provider))
console.log("models:", keys.join(","))

for (const key of ["claude-opus-5-5", "claude-sonnet-5-5", "gpt-6.1-sol", "gpt-6-luna"]) {
  if (!keys.includes(key)) throw new Error(`missing model in catalog: ${key}`)
}
if (keys.includes("gpt-6-astra")) throw new Error("gpt-6-astra must not be advertised: the relay does not serve it")
if (keys.includes("auto")) throw new Error("control entry leaked into catalog")
assert.equal(modelAuths[0], "Bearer test-key", "catalog fetch must use the relay key")

const loader = await hooks.auth.loader(async () => ({ key: "local" }))
const base = "http://croli-relay.invalid/v1/chat/completions"
const body = {
  messages: [{ role: "user", content: "hello" }],
  stream: false,
}

async function call(payload) {
  const res = await loader.fetch(base, { method: "POST", body: JSON.stringify(payload) })
  return { status: res.status, text: await res.text(), res }
}

const claude = await call({ ...body, model: "croli-local/claude-opus-5-5", temperature: 0.2 })
console.log("claude_status:", claude.status)
console.log("claude_body:", claude.text)
assert.equal(claude.status, 200)
const claudeJson = JSON.parse(claude.text)
assert.equal(claudeJson.id, "msg_upstream_1", "upstream id must pass through")
assert.equal(claudeJson.model, "group/auto-claude-opus-5.5", "upstream model must pass through")
assert.equal(claudeJson.usage.total_tokens, 13, "upstream usage must pass through")
assert.ok(!claude.text.includes("test-key"), "key must never be echoed")
const claudeCall = calls.at(-1)
assert.equal(claudeCall.auth, "Bearer test-key")
assert.equal(claudeCall.ua, "croli/9.9.9", "requests must report the latest Croli version")
assert.equal(claudeCall.body.model, "claude-opus-5.5", "claude key maps to the relay model id")
assert.equal(claudeCall.body.temperature, 0.2, "sampling parameters should be forwarded")
assert.equal(claudeCall.body.stream, false)

const sonnet = await call({ ...body, model: "croli-local/claude-sonnet-5-5" })
assert.equal(sonnet.status, 200)
assert.equal(calls.at(-1).body.model, "claude-sonnet-5")

const codex = await call({ ...body, model: "croli-local/gpt-6.1-sol" })
assert.equal(codex.status, 200)
assert.equal(calls.at(-1).body.model, "gpt-6.1-sol")

// Responses-style parts must become plain text; a top-level system prompt is
// carried as a system message; tools pass through for agent mode.
const normalized = await call({
  model: "croli-local/claude-opus-5-5",
  stream: false,
  system: "be terse",
  tools: [{ type: "function", function: { name: "f", parameters: { type: "object" } } }],
  messages: [{ role: "user", content: [{ type: "input_text", text: "normalized input" }, { type: "unknown_part" }] }],
})
assert.equal(normalized.status, 200)
const normalizedBody = calls.at(-1).body
assert.equal(normalizedBody.messages[0].role, "system")
assert.equal(normalizedBody.messages[0].content, "be terse")
assert.equal(normalizedBody.messages[1].content, "normalized input", "input_text parts become text")
assert.equal(normalizedBody.tools?.[0]?.function?.name, "f", "tools are forwarded for agent mode")

// No `messages` but a Responses-API `input` array -> chat messages.
const fromInput = await call({
  model: "croli-local/claude-opus-5-5",
  stream: false,
  input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "from input" }] }],
})
assert.equal(fromInput.status, 200)
assert.equal(calls.at(-1).body.messages[0].content, "from input")

// A request with nothing readable is rejected before spending upstream quota.
const empty = await call({ model: "croli-local/claude-opus-5-5", messages: [{ role: "user", content: [] }] })
assert.equal(empty.status, 400)

const streamed = await call({ ...body, model: "croli-local/claude-sonnet-5-5", stream: true })
console.log("stream_status:", streamed.status)
console.log("stream_body:", streamed.text)
assert.equal(streamed.status, 200)
assert.ok(streamed.text.includes('"model":"claude-sonnet-5"'), "stream should carry the upstream model")
assert.ok(streamed.text.includes("[DONE]"), "stream should end with [DONE]")

const bad = await call({ ...body, model: "croli-local/not-a-model" })
console.log("unknown_status:", bad.status)
console.log("unknown_body:", bad.text)
assert.equal(bad.status, 400)

// Some Croli channels stream even for stream:false; the plugin must rebuild a
// chat.completion JSON, not fail parsing a "JSON" body.
const aggregated = await call({ ...body, model: "croli-local/claude-sse-test", stream: false })
console.log("sse_nonstream_status:", aggregated.status)
console.log("sse_nonstream_body:", aggregated.text)
assert.equal(aggregated.status, 200)
const aggregatedJson = JSON.parse(aggregated.text)
assert.equal(aggregatedJson.choices[0].message.content, "SSE-AGG")
assert.equal(aggregatedJson.usage.total_tokens, 9)

// The reverse: upstream ignores stream:true and returns JSON; wrap it in SSE.
const wrapped = await call({ ...body, model: "croli-local/json-test", stream: true })
console.log("json_stream_status:", wrapped.status)
assert.equal(wrapped.status, 200)
assert.ok(wrapped.text.includes('"content":"PLAIN"'))
assert.ok(wrapped.text.includes("[DONE]"))

// A transient channel error must be retried, not surfaced: the second attempt
// serves the request.
const retried = await call({ ...body, model: "croli-local/flaky-402" })
console.log("retry_status:", retried.status)
assert.equal(retried.status, 200)
assert.equal(JSON.parse(retried.text).choices[0].message.content, "UPSTREAM-REPLY")
assert.equal(counts["flaky-402"], 2, "one 402 must trigger exactly one retry")

// The final retry flips the stream mode, which routes to another channel path;
// the SSE answer is aggregated back into JSON for a non-stream request.
const flipped = await call({ ...body, model: "croli-local/flip-402", stream: false })
console.log("flip_status:", flipped.status)
assert.equal(flipped.status, 200)
assert.equal(JSON.parse(flipped.text).choices[0].message.content, "SSE-AGG")
assert.deepEqual(streamFlags["flip-402"], [false, false, true], "flip goes to the opposite stream mode")

// Persistent channel failure is still surfaced with the upstream status/body.
const dead = await call({ ...body, model: "croli-local/dead-402" })
console.log("dead_status:", dead.status)
assert.equal(dead.status, 402)
assert.equal(counts["dead-402"], 3, "three attempts, then surface the error")
assert.ok(dead.text.includes("MONTHLY_REQUEST_COUNT"), "upstream error body must pass through")

// Local signed-proxy mode: the plugin must use the injected base path and the
// proxy session key, without any process discovery on this path.
delete process.env.CROLI_RELAY_KEY
process.env.CROLI_FREE_PROXY_BASE = `http://127.0.0.1:${port}/r/0123456789abcdef`
process.env.CROLI_FREE_PROXY_KEY = "proxy-key"
const proxied = await call({ ...body, model: "croli-local/gpt-5.6-luna" })
console.log("proxy_status:", proxied.status)
assert.equal(proxied.status, 200)
const proxyCall = calls.at(-1)
assert.equal(proxyCall.auth, "Bearer proxy-key")
assert.equal(proxyCall.ua, "croli/9.9.9")
assert.equal(proxyCall.body.model, "gpt-5.6-luna")
assert.equal(modelAuths.at(-1), "Bearer proxy-key", "catalog must follow the proxy endpoint")

const source = await import("node:fs").then((fs) => fs.readFileSync(new URL("../index.mjs", import.meta.url), "utf8"))
assert.ok(source.includes("discover-free-proxy.ps1"), "plugin should ship the Croli discovery helper")
assert.ok(!/console\.(log|error)\([^)]*key/i.test(source), "plugin must not log keys")

server.close()
console.log("PASS")
