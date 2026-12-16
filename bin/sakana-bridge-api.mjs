#!/usr/bin/env node
import crypto from "node:crypto"
import http from "node:http"
import readline from "node:readline/promises"
import { stdin as stdinStream, stdout as stdoutStream } from "node:process"
import { pathToFileURL } from "node:url"
import {
  cliCredsFilePath,
  extractSakanaCookie,
  getUserInfo,
  loadCliCreds,
  saveCliCreds,
} from "../src/auth.mjs"
import { DEFAULT_BASE_URL } from "../src/constants.mjs"
import { createSakanaFetch } from "../src/sakana-client.mjs"

const DEFAULT_HOST = "127.0.0.1"
const DEFAULT_PORT = 28192
const MAX_BODY_BYTES = 16 * 1024 * 1024
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"])

export function isLoopbackHost(host) {
  return LOOPBACK_HOSTS.has(String(host || "").trim().toLowerCase())
}

export function validateBindConfig({ host = DEFAULT_HOST, apiKey = "" } = {}) {
  if (!isLoopbackHost(host) && !String(apiKey || "").trim()) {
    throw new Error(`Refusing to bind to non-loopback host "${host}" without --api-key (or SAKANA_BRIDGE_API_KEY)`)
  }
}

function parseAllowedOrigins(raw) {
  if (Array.isArray(raw)) {
    return raw.map((v) => String(v || "").trim()).filter(Boolean)
  }
  return String(raw || "")
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean)
}

export function isAllowedHostHeader(hostHeader, boundPort, bindHost) {
  if (typeof hostHeader !== "string" || !hostHeader.trim()) return false
  const raw = hostHeader.trim().toLowerCase()
  const allowedHosts = new Set(["127.0.0.1", "localhost", "[::1]"])
  const normBind = String(bindHost || "").trim().toLowerCase()
  if (normBind && normBind !== "0.0.0.0" && normBind !== "::" && normBind !== "[::]") {
    allowedHosts.add(normBind.includes(":") && !normBind.startsWith("[") ? `[${normBind}]` : normBind)
  }

  let hostname = raw
  let port = ""
  if (raw.startsWith("[")) {
    const closeIdx = raw.indexOf("]")
    if (closeIdx === -1) return false
    hostname = raw.slice(0, closeIdx + 1)
    const rest = raw.slice(closeIdx + 1)
    if (rest) {
      if (!rest.startsWith(":")) return false
      port = rest.slice(1)
    }
  } else {
    const colonIdx = raw.lastIndexOf(":")
    if (colonIdx !== -1) {
      hostname = raw.slice(0, colonIdx)
      port = raw.slice(colonIdx + 1)
    }
  }

  if (!allowedHosts.has(hostname)) return false
  if (boundPort) return port === String(boundPort)
  return true
}

export function parseArgs(argv) {
  const opts = {
    host: process.env.SAKANA_BRIDGE_HOST || DEFAULT_HOST,
    port: Number(process.env.SAKANA_BRIDGE_PORT || DEFAULT_PORT),
    apiKey: process.env.SAKANA_BRIDGE_API_KEY || "",
    cookie: process.env.SAKANA_COOKIE || "",
    baseUrl: process.env.SAKANA_BASE_URL || DEFAULT_BASE_URL,
    allowedOrigins: parseAllowedOrigins(process.env.SAKANA_BRIDGE_ALLOWED_ORIGINS || ""),
    toolBridge: true,
    webSearch: false,
    autoCleanup: true,
    login: false,
    help: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === "--host" && argv[i + 1]) opts.host = argv[++i]
    else if (arg === "--port" && argv[i + 1]) opts.port = Number(argv[++i])
    else if (arg === "--api-key" && argv[i + 1]) opts.apiKey = argv[++i]
    else if (arg === "--cookie" && argv[i + 1]) opts.cookie = argv[++i]
    else if (arg === "--base-url" && argv[i + 1]) opts.baseUrl = argv[++i]
    else if (arg === "--allowed-origins" && argv[i + 1]) opts.allowedOrigins = parseAllowedOrigins(argv[++i])
    else if (arg === "--no-tool-bridge") opts.toolBridge = false
    else if (arg === "--web-search") opts.webSearch = true
    else if (arg === "--no-auto-cleanup") opts.autoCleanup = false
    else if (arg === "--login") opts.login = true
    else if (arg === "-h" || arg === "--help") opts.help = true
  }
  return opts
}

function constantTimeEqual(a, b) {
  const ba = Buffer.from(String(a || ""))
  const bb = Buffer.from(String(b || ""))
  if (ba.length !== bb.length) return false
  return crypto.timingSafeEqual(ba, bb)
}

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on("data", (chunk) => {
      size += chunk.length
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Request body too large"), { status: 413 }))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    req.on("error", reject)
  })
}

export function createLocalProxyServer({
  host = DEFAULT_HOST,
  port = DEFAULT_PORT,
  apiKey = "",
  allowedOrigins = [],
  resolveCookie,
  baseUrl = DEFAULT_BASE_URL,
  fetchImpl = globalThis.fetch,
  toolBridge = true,
  webSearch = false,
  autoCleanup = true,
} = {}) {
  validateBindConfig({ host, apiKey })
  const originSet = new Set(parseAllowedOrigins(allowedOrigins))

  const sakanaFetch = createSakanaFetch({
    fetchImpl,
    resolveCookie,
    resolveBaseUrl: () => baseUrl,
    getToolBridge: () => toolBridge,
    getWebSearch: () => webSearch,
    getAutoCleanup: () => autoCleanup,
  })

  const server = http.createServer(async (req, res) => {
    const boundPort = server.address()?.port || port

    // 1. Strict Host check (anti-DNS-rebinding)
    if (!isAllowedHostHeader(req.headers.host, boundPort, host)) {
      res.writeHead(403, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ error: { message: "Forbidden Host header", type: "invalid_request_error" } }))
      return
    }

    // 2. Strict Origin check (reject any Origin, including "null", unless allowlisted)
    const origin = req.headers.origin
    if (origin !== undefined) {
      if (!origin || origin === "null" || !originSet.has(origin)) {
        res.writeHead(403, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ error: { message: "Forbidden Origin", type: "invalid_request_error" } }))
        return
      }
      res.setHeader("Access-Control-Allow-Origin", origin)
      res.setHeader("Vary", "Origin")
    }

    if (req.method === "OPTIONS") {
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
      res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type")
      res.writeHead(204)
      res.end()
      return
    }

    const reqUrl = new URL(req.url || "/", `http://127.0.0.1:${boundPort}`)

    // 3. Health endpoint — never exposes secrets, cookies, or keys
    if (req.method === "GET" && reqUrl.pathname === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ status: "ok", provider: "sakana" }))
      return
    }

    // 4. Optional API key auth
    if (apiKey) {
      const authHeader = String(req.headers.authorization || "")
      const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : ""
      if (!token || !constantTimeEqual(token, apiKey)) {
        res.writeHead(401, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ error: { message: "Invalid API key", type: "authentication_error" } }))
        return
      }
    }

    // 5. Require JSON Content-Type on POST
    if (req.method === "POST") {
      const ct = String(req.headers["content-type"] || "").toLowerCase()
      if (!ct.includes("application/json")) {
        res.writeHead(415, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            error: { message: "Content-Type must be application/json", type: "invalid_request_error" },
          }),
        )
        return
      }
    }

    try {
      const body = req.method === "POST" ? await readRequestBody(req) : undefined
      const ac = new AbortController()
      req.on("close", () => {
        if (!res.writableEnded) ac.abort()
      })

      const response = await sakanaFetch(`http://127.0.0.1${reqUrl.pathname}`, {
        method: req.method,
        headers: { "Content-Type": "application/json" },
        body,
        signal: ac.signal,
      })

      const outHeaders = {}
      response.headers.forEach((v, k) => {
        outHeaders[k] = v
      })
      res.writeHead(response.status, outHeaders)

      if (!response.body) {
        res.end()
        return
      }
      const reader = response.body.getReader()
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        if (!res.writableEnded) res.write(Buffer.from(value))
      }
      if (!res.writableEnded) res.end()
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(err?.status || 500, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ error: { message: err?.message || "Internal proxy error", type: "api_error" } }))
      } else if (!res.writableEnded) {
        res.end()
      }
    }
  })

  return server
}

async function runCliLogin(baseUrl) {
  const rl = readline.createInterface({ input: stdinStream, output: stdoutStream })
  try {
    console.log(`\n1. Open ${baseUrl}/ in your browser and sign in.`)
    console.log("2. DevTools (F12) -> Application -> Cookies -> copy `sakana-chat` value (UUID / Cookie header / JSON).")
    const raw = await rl.question("\nPaste sakana-chat cookie: ")
    const cookieVal = extractSakanaCookie(raw)
    if (!cookieVal) {
      console.error("Failed: could not extract sakana-chat cookie.")
      process.exitCode = 1
      return
    }
    const user = await getUserInfo(cookieVal, { baseUrl })
    if (user.isAnonymous) {
      console.error("Failed: cookie belongs to an anonymous session. Please log in first.")
      process.exitCode = 1
      return
    }
    const credsPath = cliCredsFilePath()
    saveCliCreds(
      {
        access: cookieVal,
        accountId: user.email || user.username || user.id,
        savedAt: new Date().toISOString(),
      },
      credsPath,
    )
    console.log(`Signed in as ${user.email || user.username || user.id}. Saved to ${credsPath}`)
  } finally {
    rl.close()
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2))
  if (opts.help) {
    console.log(`Usage: sakana-bridge-api [options]

Options:
  --login                     Save and verify a sakana-chat cookie interactively
  --host <addr>               Bind host (default: ${DEFAULT_HOST})
  --port <num>                Bind port (default: ${DEFAULT_PORT})
  --api-key <key>             Protect /v1/* with Bearer token (required for non-loopback bind)
  --cookie <val>              Provide sakana-chat cookie directly (or SAKANA_COOKIE env)
  --allowed-origins <list>    Comma-separated CORS Origin allowlist
  --no-tool-bridge            Disable <tool_call> bridging
  --web-search                Enable Sakana web search
  --no-auto-cleanup           Keep temporary conversations in chat.sakana.ai history
`)
    return
  }

  if (opts.login) {
    await runCliLogin(opts.baseUrl)
    return
  }

  const server = createLocalProxyServer({
    host: opts.host,
    port: opts.port,
    apiKey: opts.apiKey,
    allowedOrigins: opts.allowedOrigins,
    baseUrl: opts.baseUrl,
    toolBridge: opts.toolBridge,
    webSearch: opts.webSearch,
    autoCleanup: opts.autoCleanup,
    resolveCookie: async () => {
      if (opts.cookie) return extractSakanaCookie(opts.cookie)
      const saved = loadCliCreds()
      return saved?.access ? extractSakanaCookie(saved.access) : ""
    },
  })

  server.listen(opts.port, opts.host, () => {
    const addr = server.address()
    console.log(`sakana-bridge local proxy listening on http://${opts.host}:${addr.port}/v1`)
  })
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href
if (isMain) {
  main().catch((err) => {
    console.error(err?.message || err)
    process.exit(1)
  })
}
