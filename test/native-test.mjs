// Standalone-mode test: no Croli process, no discovery. A mock api.croli.net
// serves challenge/register/search and a mock ds pool verifies the per-request
// signature produced by the plugin's own device key.
import http from "node:http"
import assert from "node:assert/strict"
import { createHash, createPublicKey, generateKeyPairSync, verify } from "node:crypto"
import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const SPKI_P256_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex")
const sha256 = (d) => createHash("sha256").update(d).digest("hex")

const dir = mkdtempSync(join(tmpdir(), "croli-native-"))
const statePath = join(dir, "device.json")
const authPath = join(dir, "auth.json")
const now = Math.floor(Date.now() / 1000)
const fakeJwt = [
  Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ sub: "user_test", exp: now + 3600, iat: now })).toString("base64url"),
  "sig",
].join(".")
writeFileSync(authPath, JSON.stringify({ access_token: fakeJwt, refresh_token: "r".repeat(48), expires_at: now + 3600 }))

const SK = "csk_" + "ef".repeat(32)
const challenge = "ab".repeat(32)
let registeredPub = null
let registeredId = null
let base = ""

function checkSigned(req, raw, path) {
  const id = req.headers["x-croli-device-id"]
  const ts = String(req.headers["x-croli-timestamp"] || "")
  const nonce = String(req.headers["x-croli-nonce"] || "")
  const sig = String(req.headers["x-croli-signature"] || "")
  assert.equal(req.headers.authorization, `Bearer ${SK}`)
  assert.equal(id, registeredId, "device id must match the registered key")
  assert.match(nonce, /^[0-9a-f]{32}$/)
  assert.ok(Math.abs(now - Number(ts)) < 300, "timestamp near now")
  const canonical = `${req.method}\n${path}\n${ts}\n${nonce}\n${sha256(raw)}\n${sha256(SK)}`
  const pub = createPublicKey({ key: Buffer.concat([SPKI_P256_PREFIX, registeredPub]), format: "der", type: "spki" })
  const ok = verify("sha256", Buffer.from(canonical), { key: pub, dsaEncoding: "der" }, Buffer.from(sig, "base64url"))
  assert.ok(ok, "signature verifies against the registered public key")
}

const server = http.createServer((req, res) => {
  const chunks = []
  req.on("data", (c) => chunks.push(c))
  req.on("end", () => {
    const raw = Buffer.concat(chunks)
    const send = (obj, status = 200) => {
      res.writeHead(status, { "content-type": "application/json" })
      res.end(JSON.stringify(obj))
    }
    try {
      if (req.url === "/relay/api/device/challenge" && req.method === "POST") {
        assert.equal(req.headers.authorization, `Bearer ${fakeJwt}`)
        return send({ challenge, expiresIn: 120 })
      }
      if (req.url === "/relay/api/device/register" && req.method === "POST") {
        const b = JSON.parse(raw.toString())
        const pub = Buffer.from(b.publicKey, "base64url")
        assert.equal(pub.length, 65)
        assert.equal(b.challenge, challenge)
        assert.equal(b.deviceId, sha256(pub))
        assert.equal(b.machineHash.length, 64)
        const spki = createPublicKey({ key: Buffer.concat([SPKI_P256_PREFIX, pub]), format: "der", type: "spki" })
        const canonical = `croli-device-register\n${challenge}\n${b.machineHash}`
        assert.ok(verify("sha256", Buffer.from(canonical), { key: spki, dsaEncoding: "der" }, Buffer.from(b.signature, "base64url")),
          "register signature must verify")
        registeredPub = pub
        registeredId = b.deviceId
        return send({ success: true, deviceId: b.deviceId })
      }
      if (req.url === "/relay/api/relay/search" && req.method === "GET") {
        assert.equal(req.headers.authorization, `Bearer ${fakeJwt}`)
        assert.ok(registeredPub, "device must register before the pool is read")
        return send({ resources: [{ id: "deepseek-free-pool", name: "pool", url: `${base}/v1`, status: "ok", models: ["gpt-5.6-luna"], sk: SK }] })
      }
      if (req.url === "/v1/models" && req.method === "GET") {
        checkSigned(req, raw, "/v1/models")
        return send({ data: [{ id: "gpt-5.6-luna" }, { id: "claude-sonnet-5" }] })
      }
      if (req.url === "/v1/chat/completions" && req.method === "POST") {
        checkSigned(req, raw, "/v1/chat/completions")
        const body = JSON.parse(raw.toString())
        return send({
          id: "chatcmpl-test",
          object: "chat.completion",
          model: body.model,
          choices: [{ index: 0, message: { role: "assistant", content: "STANDALONE-OK" }, finish_reason: "stop" }],
        })
      }
      res.writeHead(404, { "content-type": "application/json" })
      res.end("{}")
    } catch (e) {
      res.writeHead(500, { "content-type": "application/json" })
      res.end(JSON.stringify({ error: String(e?.message || e) }))
    }
  })
})
await new Promise((r) => server.listen(0, "127.0.0.1", r))
base = `http://127.0.0.1:${server.address().port}`

process.env.CROLI_AUTH_JSON = authPath
process.env.CROLI_PLUGIN_STATE = statePath
process.env.CROLI_API_BASE = base
delete process.env.CROLI_NATIVE
delete process.env.CROLI_RELAY_KEY
delete process.env.CROLI_FREE_PROXY_BASE
delete process.env.CROLI_FREE_PROXY_KEY
delete process.env.CROLI_DB

const plugin = (await import("../index.mjs")).default
const { _internal } = await import("../index.mjs")

const res = await _internal.handleFetch({
  body: JSON.stringify({ model: "croli-local/gpt-5.6-luna", messages: [{ role: "user", content: "hi" }] }),
})
assert.equal(res.status, 200)
const body = await res.json()
assert.equal(body.choices[0].message.content, "STANDALONE-OK")
assert.ok(registeredPub, "device registration happened")
server.close()
console.log("PASS native")
