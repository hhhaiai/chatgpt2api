#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => (data += chunk));
    process.stdin.on("end", () => resolve(data));
    process.stdin.on("error", reject);
  });
}

function findBrowser(explicit) {
  const candidates = [
    explicit,
    process.env.CHATGPT2API_SENTINEL_BROWSER,
    "chromium-headless-shell",
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (candidate.includes("/") && fs.existsSync(candidate)) {
      return candidate;
    }
    if (!candidate.includes("/")) {
      const paths = String(process.env.PATH || "").split(path.delimiter);
      for (const dir of paths) {
        const full = path.join(dir, candidate);
        if (fs.existsSync(full)) return full;
      }
    }
  }
  throw new Error("no chromium-headless-shell/chromium/google-chrome executable found for Sentinel SDK");
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
    server.on("error", reject);
  });
}

function killBrowser(child) {
  if (!child?.pid) return;
  try {
    process.kill(-child.pid, "SIGKILL");
  } catch {
    try {
      child.kill("SIGKILL");
    } catch {}
  }
}

function waitForChildExit(child, timeoutMs) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.off("exit", onExit);
      resolve(false);
    }, timeoutMs);
    const onExit = () => {
      clearTimeout(timer);
      resolve(true);
    };
    child.once("exit", onExit);
  });
}

async function stopBrowser(child) {
  if (!child?.pid) return;
  try {
    process.kill(-child.pid, "SIGTERM");
  } catch {
    try {
      child.kill("SIGTERM");
    } catch {}
  }
  if (await waitForChildExit(child, 3000)) return;
  killBrowser(child);
  await waitForChildExit(child, 1000);
}

function startPageServer() {
  const html = "<!doctype html><html><head><meta charset=\"utf-8\"><title>sentinel sdk</title></head><body>sentinel sdk</body></html>";
  const server = http.createServer((_, response) => {
    response.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    response.end(html);
  });
  return new Promise((resolve, reject) => {
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port }));
    server.on("error", reject);
  });
}

async function waitForJson(url, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url);
      if (response.ok) return await response.json();
      lastError = new Error(`HTTP ${response.status}`);
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw lastError || new Error(`timeout waiting for ${url}`);
}

class CdpSocket {
  constructor(wsUrl) {
    const parsed = new URL(wsUrl);
    this.host = parsed.hostname;
    this.port = Number(parsed.port || 80);
    this.path = `${parsed.pathname}${parsed.search || ""}`;
    this.buffer = Buffer.alloc(0);
    this.nextId = 1;
    this.pending = new Map();
    this.eventHandlers = [];
  }

  connect(timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString("base64");
      const socket = net.createConnection({ host: this.host, port: this.port });
      this.socket = socket;
      const timer = setTimeout(() => reject(new Error("CDP websocket handshake timeout")), timeoutMs);
      let handshake = Buffer.alloc(0);
      socket.on("connect", () => {
        socket.write(
          `GET ${this.path} HTTP/1.1\r\n` +
          `Host: ${this.host}:${this.port}\r\n` +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Key: ${key}\r\n` +
          "Sec-WebSocket-Version: 13\r\n\r\n",
        );
      });
      const onHandshakeData = (chunk) => {
        handshake = Buffer.concat([handshake, chunk]);
        const end = handshake.indexOf("\r\n\r\n");
        if (end < 0) return;
        const header = handshake.slice(0, end).toString("utf8");
        if (!header.includes(" 101 ")) {
          clearTimeout(timer);
          reject(new Error(`CDP websocket handshake failed: ${header.split("\r\n")[0]}`));
          socket.destroy();
          return;
        }
        clearTimeout(timer);
        socket.off("data", onHandshakeData);
        socket.on("data", (data) => this.onData(data));
        const rest = handshake.slice(end + 4);
        if (rest.length) this.onData(rest);
        resolve();
      };
      socket.on("data", onHandshakeData);
      socket.on("error", reject);
      socket.on("close", () => {
        for (const { reject } of this.pending.values()) reject(new Error("CDP websocket closed"));
        this.pending.clear();
      });
    });
  }

  close() {
    this.socket?.end();
  }

  sendFrame(text) {
    const payload = Buffer.from(text, "utf8");
    let header;
    if (payload.length < 126) {
      header = Buffer.alloc(2);
      header[1] = 0x80 | payload.length;
    } else if (payload.length < 65536) {
      header = Buffer.alloc(4);
      header[1] = 0x80 | 126;
      header.writeUInt16BE(payload.length, 2);
    } else {
      header = Buffer.alloc(10);
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(payload.length), 2);
    }
    header[0] = 0x81;
    const mask = crypto.randomBytes(4);
    const masked = Buffer.alloc(payload.length);
    for (let i = 0; i < payload.length; i += 1) masked[i] = payload[i] ^ mask[i % 4];
    this.socket.write(Buffer.concat([header, mask, masked]));
  }

  command(method, params = {}) {
    const id = this.nextId++;
    this.sendFrame(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject, method }));
  }

  onEvent(handler) {
    this.eventHandlers.push(handler);
  }

  onData(data) {
    this.buffer = Buffer.concat([this.buffer, data]);
    while (this.buffer.length >= 2) {
      const first = this.buffer[0];
      const second = this.buffer[1];
      let offset = 2;
      let length = second & 0x7f;
      if (length === 126) {
        if (this.buffer.length < 4) return;
        length = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (this.buffer.length < 10) return;
        length = Number(this.buffer.readBigUInt64BE(2));
        offset = 10;
      }
      const masked = Boolean(second & 0x80);
      const maskOffset = offset;
      if (masked) offset += 4;
      if (this.buffer.length < offset + length) return;
      let payload = this.buffer.slice(offset, offset + length);
      if (masked) {
        const mask = this.buffer.slice(maskOffset, maskOffset + 4);
        payload = Buffer.from(payload.map((value, index) => value ^ mask[index % 4]));
      }
      this.buffer = this.buffer.slice(offset + length);
      const opcode = first & 0x0f;
      if (opcode === 0x8) return this.close();
      if (opcode !== 0x1) continue;
      this.onMessage(payload.toString("utf8"));
    }
  }

  onMessage(text) {
    const message = JSON.parse(text);
    if (message.id && this.pending.has(message.id)) {
      const pending = this.pending.get(message.id);
      this.pending.delete(message.id);
      if (message.error) pending.reject(new Error(`${pending.method}: ${JSON.stringify(message.error)}`));
      else pending.resolve(message.result);
      return;
    }
    for (const handler of this.eventHandlers) handler(message);
  }
}

async function run() {
  const input = JSON.parse((await readStdin()) || "{}");
  const flow = String(input.flow || "oauth_create_account");
  const deviceId = String(input.device_id || crypto.randomUUID());
  const observerWaitMs = Number(input.observer_wait_ms || 5000);
  const timeoutMs = Math.max(15000, Number(input.timeout_ms || 35000));
  const browser = findBrowser(input.browser);
  const { server, port: pagePort } = await startPageServer();
  const debugPort = await freePort();
  const profileDir = await mkdtemp(path.join(os.tmpdir(), "chatgpt2api-sentinel-"));
  const args = [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-extensions",
    "--mute-audio",
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${debugPort}`,
  ];
  if (input.user_agent) args.push(`--user-agent=${String(input.user_agent)}`);
  if (input.proxy) args.push(`--proxy-server=${String(input.proxy)}`);
  args.push(`http://127.0.0.1:${pagePort}/`);

  const child = spawn(browser, args, { stdio: ["ignore", "ignore", "pipe"], detached: true });
  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
    if (stderr.length > 4000) stderr = stderr.slice(-4000);
  });
  const hardTimer = setTimeout(() => {
    killBrowser(child);
    process.stdout.write(JSON.stringify({ ok: false, error: "sentinel sdk browser hard timeout" }));
    process.exit(1);
  }, timeoutMs + 10000);
  let cdp = null;

  try {
    const tabs = await waitForJson(`http://127.0.0.1:${debugPort}/json/list`, 10000);
    const page = Array.isArray(tabs) && tabs[0] ? tabs[0] : await waitForJson(`http://127.0.0.1:${debugPort}/json/new?http://127.0.0.1:${pagePort}/`, 10000);
    cdp = new CdpSocket(page.webSocketDebuggerUrl);
    await cdp.connect();
    const browserEvents = [];
    cdp.onEvent((event) => {
      if (event.method === "Runtime.exceptionThrown") browserEvents.push(event.params?.exceptionDetails?.exception?.description || event.params?.exceptionDetails?.text || "exception");
      if (event.method === "Runtime.consoleAPICalled") browserEvents.push((event.params?.args || []).map((arg) => arg.value || arg.description || "").join(" "));
    });
    await cdp.command("Page.enable");
    await cdp.command("Runtime.enable");
    await cdp.command("Network.enable");
    await cdp.command("Network.setCacheDisabled", { cacheDisabled: true });
    await cdp.command("Page.navigate", { url: `http://127.0.0.1:${pagePort}/` });
    await new Promise((resolve) => setTimeout(resolve, 500));
    const expression = `(async () => {
      const flow = ${JSON.stringify(flow)};
      const deviceId = ${JSON.stringify(deviceId)};
      const observerWaitMs = ${JSON.stringify(observerWaitMs)};
      document.cookie = "oai-did=" + encodeURIComponent(deviceId) + "; path=/";
      await new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = "https://sentinel.openai.com/backend-api/sentinel/sdk.js";
        script.async = true;
        script.onload = resolve;
        script.onerror = () => reject(new Error("sentinel sdk load failed"));
        document.head.appendChild(script);
      });
      for (let i = 0; i < 120; i += 1) {
        if (window.SentinelSDK && window.SentinelSDK.sessionObserverToken) break;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      if (!window.SentinelSDK || !window.SentinelSDK.sessionObserverToken) throw new Error("SentinelSDK not ready");
      await window.SentinelSDK.init(flow);
      await new Promise((resolve) => setTimeout(resolve, observerWaitMs));
      const sentinelToken = await window.SentinelSDK.token(flow);
      const soToken = await window.SentinelSDK.sessionObserverToken(flow);
      const sdkPattern = new RegExp("/sentinel/([^/]+)/sdk\\.js");
      const sdkSrc = Array.from(document.scripts).map((script) => script.src || "").find((src) => sdkPattern.test(src)) || "";
      const match = sdkSrc.match(sdkPattern);
      return {
        sentinel_token: sentinelToken || "",
        so_token: soToken || "",
        sdk_version: match ? match[1] : "unknown",
        user_agent: navigator.userAgent,
      };
    })()`;
    const result = await Promise.race([
      cdp.command("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }),
      new Promise((_, reject) => setTimeout(() => reject(new Error("sentinel sdk browser timeout")), timeoutMs)),
    ]);
    cdp.close();
    if (result.exceptionDetails) {
      throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text || "sentinel sdk exception");
    }
    const value = result.result?.value || {};
    const sentinelToken = String(value.sentinel_token || "");
    const soToken = String(value.so_token || "");
    if (!sentinelToken) throw new Error("official SDK returned empty Sentinel token");
    process.stdout.write(JSON.stringify({
      ok: true,
      sentinel_token: sentinelToken,
      so_token: soToken,
      sdk_version: String(value.sdk_version || "unknown"),
      user_agent: String(value.user_agent || ""),
      sentinel_len: sentinelToken.length,
      so_len: soToken.length,
      so_generated: Boolean(soToken),
    }));
  } finally {
    clearTimeout(hardTimer);
    cdp?.close();
    await stopBrowser(child);
    server.close();
    await rm(profileDir, { recursive: true, force: true });
  }
}

run().catch((error) => {
  process.stdout.write(JSON.stringify({ ok: false, error: String(error?.message || error) }));
  process.exit(1);
});
