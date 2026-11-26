// Native (standalone) Croli free-model access — no Croli process required.
//
// Flow (verified against Croli 0.0.19 / api.croli.net / ds.croli.net):
//
//   1. The user's Clerk session from Croli's own login file
//      (%APPDATA%\Croli\auth.json) is refreshed through Clerk's OAuth endpoint
//      when it is about to expire.
//   2. The plugin owns a P-256 device key. On first use it registers the public
//      key with /relay/api/device/register (challenge + signature), exactly as
//      the desktop app does. The key lives in a plugin state file, never leaves
//      the machine, and is never logged.
//   3. GET /relay/api/relay/search returns the free pool entry: {url, sk}.
//   4. Every model request is signed:
//        canonical = METHOD \n PATH \n unix_ts \n nonce32hex
//                      \n sha256(body) \n sha256(sk)
//      and sent with
//        authorization: Bearer <sk>
//        x-croli-device-id / x-croli-timestamp / x-croli-nonce / x-croli-signature
//      where signature is base64url(DER ECDSA P-256 over sha256(canonical)).

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { homedir, hostname } from "node:os"
import { dirname, join } from "node:path"

const DEFAULT_API_BASE = "https://api.croli.net"
const CLERK_OAUTH = "https://clerk.croli.net/oauth/token"
const CLERK_CLIENT_ID = "znV4SkcUsY1AektQ"
const TOKEN_SAFETY_MS = 5 * 60 * 1000
const POOL_TTL_MS = 30 * 60 * 1000

function apiBase() {
  return String(process.env.CROLI_API_BASE || DEFAULT_API_BASE).replace(/\/+$/, "")
}

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex")
}

function b64url(buf) {
  return Buffer.from(buf).toString("base64url")
}

function appDataDir() {
  return process.env.APPDATA || join(homedir(), "AppData", "Roaming")
}

export function authFile() {
  return process.env.CROLI_AUTH_JSON || join(appDataDir(), "Croli", "auth.json")
}

export function stateFile() {
  return process.env.CROLI_PLUGIN_STATE || join(appDataDir(), "Croli", "magpie-device.json")
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"))
  } catch {
    return null
  }
}

function writeJsonAtomic(path, value) {
  const dir = dirname(path)
  try { mkdirSync(dir, { recursive: true }) } catch {}
  const tmp = `${path}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`
  writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 })
  renameSync(tmp, path)
}

function jwtPayload(token) {
  try {
    return JSON.parse(Buffer.from(String(token).split(".")[1], "base64url").toString("utf8"))
  } catch {
    return null
  }
}

function tokenExpiryMs(auth) {
  const claim = jwtPayload(auth?.access_token)
  if (claim?.exp) return claim.exp * 1000
  if (Number.isFinite(auth?.expires_at)) return Number(auth.expires_at) * 1000
  return 0
}

// Clerk refresh tokens rotate on every use and reuse revokes the session, so
// refreshes are serialized with a lock file and the rotated pair is persisted
// immediately.
async function withLock(path, fn) {
  const lock = `${path}.lock`
  const deadline = Date.now() + 15_000
  for (;;) {
    try {
      writeFileSync(lock, String(process.pid), { flag: "wx" })
      break
    } catch {
      if (Date.now() > deadline) {
        try { rmSync(lock, { force: true }) } catch {}
        break
      }
      await new Promise((r) => setTimeout(r, 120))
    }
  }
  try {
    return await fn()
  } finally {
    try { rmSync(lock, { force: true }) } catch {}
  }
}

export async function refreshSession(authPath = authFile(), { force = false } = {}) {
  return withLock(authPath, async () => {
    const current = readJson(authPath)
    if (!current?.refresh_token) return null
    // Another process may have refreshed while we waited for the lock.
    if (!force && tokenExpiryMs(current) - Date.now() > TOKEN_SAFETY_MS) return current
    const res = await fetch(CLERK_OAUTH, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: CLERK_CLIENT_ID,
        refresh_token: current.refresh_token,
      }).toString(),
      signal: AbortSignal.timeout(30_000),
    })
    if (!res.ok) {
      let detail = ""
      try { detail = (await res.text()).slice(0, 200) } catch {}
      const hint = res.status === 400 ? "; sign in again with the Croli app" : ""
      const err = new Error(`croli session refresh failed (${res.status})${detail ? `: ${detail}` : ""}${hint}`)
      err.code = "croli_session_refresh_failed"
      throw err
    }
    const out = await res.json()
    const next = {
      ...current,
      access_token: out.access_token,
      refresh_token: out.refresh_token || current.refresh_token,
      expires_at: Math.floor(Date.now() / 1000) + Number(out.expires_in || 86_400),
    }
    writeJsonAtomic(authPath, next)
    return next
  })
}

export async function loadSession({ forceRefresh = false } = {}) {
  const path = authFile()
  const auth = readJson(path)
  if (!auth?.access_token) {
    const err = new Error(
      `Croli login not found at ${path}; sign in with the Croli desktop app once so the plugin can reuse the session`,
    )
    err.code = "croli_auth_missing"
    throw err
  }
  if (!forceRefresh && tokenExpiryMs(auth) - Date.now() > TOKEN_SAFETY_MS) return auth
  const refreshed = await refreshSession(path, { force: forceRefresh })
  if (refreshed) return refreshed
  return auth
}

function loadOrCreateDevice(path = stateFile()) {
  const saved = readJson(path)
  if (saved?.privateKeyPem && saved?.deviceId) {
    try {
      const key = createPrivateKey(saved.privateKeyPem)
      return { ...saved, privateKey: key, statePath: path }
    } catch {}
  }
  const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const jwk = pair.publicKey.export({ format: "jwk" })
  const raw = Buffer.concat([
    Buffer.from([4]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ])
  const deviceId = sha256Hex(raw)
  const device = {
    version: 1,
    privateKeyPem: pair.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    publicKey: raw.toString("base64url"),
    deviceId,
    machineHash: sha256Hex(`magpie|${hostname()}|${raw.toString("base64url")}`),
    deviceName: hostname() || "Magpie",
    deviceModel: "System Product Name",
    registered: false,
  }
  writeJsonAtomic(path, device)
  return { ...device, privateKey: pair.privateKey, statePath: path }
}

function signCanonical(privateKey, message) {
  return cryptoSign("sha256", Buffer.from(message, "utf8"), { key: privateKey, dsaEncoding: "der" }).toString("base64url")
}

async function apiPost(path, body, jwt, timeout = 30_000) {
  return fetch(apiBase() + path, {
    method: "POST",
    headers: { authorization: `Bearer ${jwt}`, "content-type": "application/json" },
    body: JSON.stringify(body ?? {}),
    signal: AbortSignal.timeout(timeout),
  })
}

export async function registerDevice({ device, jwt }) {
  const challengeRes = await apiPost("/relay/api/device/challenge", {}, jwt)
  if (!challengeRes.ok) {
    const text = await challengeRes.text().catch(() => "")
    const hint = challengeRes.status === 401 ? "; sign in again with the Croli app so the plugin can reuse the fresh session" : ""
    throw new Error(`croli device challenge failed (${challengeRes.status}) ${text.slice(0, 160)}${hint}`.trim())
  }
  const { challenge } = await challengeRes.json()
  if (!challenge) throw new Error("croli device challenge returned no challenge")
  const canonical = `croli-device-register\n${challenge}\n${device.machineHash}`
  const signature = signCanonical(device.privateKey, canonical)
  const registerRes = await apiPost("/relay/api/device/register", {
    deviceId: device.deviceId,
    publicKey: device.publicKey,
    challenge,
    signature,
    keyStorage: "keychain",
    machineHash: device.machineHash,
    deviceName: device.deviceName,
    deviceModel: device.deviceModel,
  }, jwt)
  const payload = await registerRes.json().catch(() => ({}))
  if (!registerRes.ok || payload?.success !== true) {
    const code = payload?.error || `http_${registerRes.status}`
    const err = new Error(
      code === "account_device_limit"
        ? "Croli account is at its 3-device limit; remove an old device in Croli settings and retry"
        : `croli device registration failed: ${code}`,
    )
    err.code = code
    throw err
  }
  const saved = readJson(device.statePath) || {}
  writeJsonAtomic(device.statePath, { ...saved, registered: true, deviceId: payload.deviceId || device.deviceId })
  return { ...device, registered: true }
}

export async function fetchPool(jwt) {
  const res = await fetch(`${apiBase()}/relay/api/relay/search`, {
    headers: { authorization: `Bearer ${jwt}` },
    signal: AbortSignal.timeout(30_000),
  })
  if (!res.ok) {
    const text = await res.text().catch(() => "")
    const hint = res.status === 401 ? "; sign in again with the Croli app so the plugin can reuse the fresh session" : ""
    throw new Error(`croli free pool lookup failed (${res.status}) ${text.slice(0, 160)}${hint}`.trim())
  }
  const payload = await res.json()
  const resources = Array.isArray(payload?.resources) ? payload.resources : []
  const resource =
    resources.find((item) => item?.id === "deepseek-free-pool") ||
    resources.find((item) => typeof item?.url === "string" && typeof item?.sk === "string") ||
    null
  if (!resource?.url || !resource?.sk) throw new Error("croli free pool is not available for this account")
  return { url: String(resource.url).replace(/\/+$/, ""), sk: resource.sk }
}

export function signModelRequest({ device, sk, method, url, body }) {
  const path = new URL(url).pathname
  const bodyText = body == null ? "" : String(body)
  const ts = String(Math.floor(Date.now() / 1000))
  const nonce = randomBytes(16).toString("hex")
  const canonical = `${method.toUpperCase()}\n${path}\n${ts}\n${nonce}\n${sha256Hex(bodyText)}\n${sha256Hex(sk)}`
  return {
    authorization: `Bearer ${sk}`,
    "x-croli-device-id": device.deviceId,
    "x-croli-timestamp": ts,
    "x-croli-nonce": nonce,
    "x-croli-signature": signCanonical(device.privateKey, canonical),
  }
}

// Resolved native endpoint + signer, cached per process.
let nativeCache = { value: null, at: 0 }

export async function getNativeConfig({ force = false } = {}) {
  const now = Date.now()
  if (!force && nativeCache.value && now - nativeCache.at < POOL_TTL_MS) {
    return nativeCache.value
  }
  const session = await loadSession()
  const jwt = session.access_token
  const device = loadOrCreateDevice()
  if (!device.registered) await registerDevice({ device, jwt })
  const pool = await fetchPool(jwt)
  const value = {
    kind: "native",
    get jwt() { return session.access_token },
    device,
    base: pool.url,
    sk: pool.sk,
    authPath: authFile(),
    session,
  }
  nativeCache = { value, at: now }
  return value
}

export function invalidateNativeConfig() {
  nativeCache = { value: null, at: 0 }
}

export function __resetForTests() {
  nativeCache = { value: null, at: 0 }
}

export const _internal = {
  sha256Hex,
  b64url,
  jwtPayload,
  tokenExpiryMs,
  loadOrCreateDevice,
  signCanonical,
  signModelRequest,
  readJson,
  writeJsonAtomic,
}
