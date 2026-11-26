# magpie-plugin-croli

A [Magpie](https://usemagpie.ai) provider plugin that exposes Croli's free
models to Magpie (and any client behind it, e.g. Claude Desktop or Codex).

Croli 0.0.18+ requires device-signed requests for its free pool. The plugin
signs them itself: it reuses the Croli login already on the machine, registers
its own device key, and calls the pool directly. **The Croli desktop app does
not need to be running** once you have signed in once.

## Requirements

- Windows
- Magpie installed
- Croli desktop app signed in at least once (the plugin reads
  `%APPDATA%\Croli\auth.json`)

## Install

```powershell
magpie plugin add D:\path\to\magpie-plugin-croli
magpie plugin login croli-local     # placeholder key; nothing is sent to Magpie
magpie plugin list                  # should show "Croli (standalone)"
```

Or install from a clone of this repository:

```powershell
git clone https://github.com/biliksir95-blip/magpie-plugin-croli.git
magpie plugin add .\magpie-plugin-croli
```

Restart the Croli app once after installing if Magpie does not show the new
provider immediately.

## How it works

```
Magpie -> plugin.handleFetch -> signed POST {pool}/chat/completions -> ds.croli.net
```

1. Reads the Croli session from `%APPDATA%\Croli\auth.json` and refreshes it
   through Clerk's OAuth endpoint when it is near expiry (rotated tokens are
   written back atomically under a lock).
2. Creates a P-256 device key on first use and registers it
   (`/relay/api/device/challenge` + `/relay/api/device/register`).
3. Reads the free model pool from `/relay/api/relay/search`.
4. Signs every model request with the device key and attaches the
   `x-croli-device-*` headers.

The device private key never leaves the machine and is never logged.

## Models

The catalog is fetched live from the pool. Currently:

| Magpie key | Upstream model |
|---|---|
| `claude-opus-5-5` | `claude-opus-5.5` |
| `claude-sonnet-5-5` | `claude-sonnet-5` |
| `gpt-5.6-luna` | `gpt-5.6-luna` |
| `gpt-5.6-sol` | `gpt-5.6-sol` |
| `gpt-6.1-sol` | `gpt-6.1-sol` |
| `DeepSeek-V4.1-Flash` | `DeepSeek-V4.1-Flash` |

Tool calling (`tools` / `tool_choice`) is forwarded and enabled, so agent
clients can use tools through the pool.

## Configuration

All optional, set as environment variables for the Magpie process:

| Variable | Default | Meaning |
|---|---|---|
| `CROLI_AUTH_JSON` | `%APPDATA%\Croli\auth.json` | Croli login file |
| `CROLI_PLUGIN_STATE` | `%APPDATA%\Croli\magpie-device.json` | device key file |
| `CROLI_NATIVE` | enabled | `0` disables standalone mode and falls back to a local Croli proxy |
| `CROLI_FREE_PROXY_BASE` / `CROLI_FREE_PROXY_KEY` | – | explicit Croli local-proxy override |
| `CROLI_RELAY_KEY` / `CROLI_RELAY_BASE` | – | direct relay key (paid/custom endpoints) |
| `CROLI_DB` | `%APPDATA%\Croli\croli.db` | Croli database (fallback credential lookup) |
| `CROLI_DEBUG` | – | file for structure-only request diagnostics (no message text) |

## Test

```powershell
node test\run-test.mjs
node test\native-test.mjs
```

The first mocks the relay/proxy path (catalog, response and usage passthrough,
SSE in both directions, transient retries, parameter forwarding). The second
mocks the device API and pool and verifies the registration signature, the
`deviceId` derivation and the per-request signature.

## Notes

- The plugin's device key occupies one of the account's device slots.
- Croli refresh tokens are single-use; do not run a second copy of the login
  against the same `auth.json`.
- If the session is revoked, sign in with the Croli app again.
- Upstream routing and quota belong to Croli. A pool channel can return a
  transient quota error (`402`) while another channel still serves the model;
  the plugin retries such failures automatically (last attempt flips the stream
  flag to reach a different channel).
- Some channels answer with SSE even for `stream: false`; the plugin aggregates
  those into one JSON response.
