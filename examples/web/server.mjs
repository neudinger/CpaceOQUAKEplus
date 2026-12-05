import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createResponder } from "./assets/cpace_oquake_plus/server.mjs";

const binaryType = "application/octet-stream";
const files = new Map();
for (const [path, type] of [
  ["/index.html", "text/html; charset=utf-8"],
  ["/assets/cpace_oquake_plus/client.mjs", "text/javascript"],
  ["/assets/cpace_oquake_plus/server.mjs", "text/javascript"],
  ["/assets/cpace_oquake_plus/wasm-runtime.mjs", "text/javascript"],
  ["/assets/cpace_oquake_plus_client.wasm", "application/wasm"],
  ["/assets/cpace_oquake_plus_server.wasm", "application/wasm"],
]) {
  files.set(path, { type, data: await readFile(new URL("." + path, import.meta.url)) });
}
const responderWasm = await WebAssembly.compile(files.get("/assets/cpace_oquake_plus_server.wasm").data);
const ids = { userId: Buffer.from("alice"), serverId: Buffer.from("bob") };
const exchanges = new Map();
const stages = {
  start: { next: "msg1", reply: "LoginStart" },
  msg1: { next: "msg3", reply: "msg2" },
  msg3: { next: "msg5", reply: "msg4" },
  msg5: { next: "start" },
};
const corsOrigin = process.env.CORS_ORIGIN;
const http = createServer(handleRequest);
http.listen(Number(process.env.PORT ?? 8000), "127.0.0.1", () => {
  console.log(`http://127.0.0.1:${http.address().port}/`);
});

// Reserve an exchange slot and start a responder for the registration record.
async function register(body, res) {
  if (exchanges.size >= 64) return res.writeHead(503).end();
  const id = randomUUID();
  exchanges.set(id, null);
  let responder;
  const discard = () => {
    exchanges.delete(id);
    responder?.close();
  };
  try {
    responder = await createResponder(responderWasm, ids);
    if (!responder.register(body)) return res.writeHead(403).end();
    exchanges.set(id, { responder, next: "start" });
    setTimeout(discard, 60_000).unref();
    console.log(`POST /register · record ${body.length} B → 204 registration stored`);
    res.writeHead(204, { "X-Exchange-Id": id }).end();
  } finally {
    if (!exchanges.get(id)) discard();
  }
}

// Process one login packet at the expected stage of the registered exchange.
function auth(headers, body, res) {
  const exchange = exchanges.get(headers["x-exchange-id"]);
  const stage = headers["x-auth-stage"];
  if (!exchange) return res.writeHead(403).end();
  if (!Object.hasOwn(stages, stage)) return res.writeHead(400).end();
  if (stage !== exchange.next) return res.writeHead(409).end();

  exchange.next = "start"; // A failed attempt can start another login.
  const reply = exchange.responder.auth(stage, body);
  if (reply === false) return res.writeHead(403).end();
  exchange.next = stages[stage].next;
  if (reply === true) {
    console.log(`POST /auth · ${stage} ${body.length} B → 204 login accepted`);
    return res.writeHead(204).end();
  }
  console.log(`POST /auth · ${stage} ${body.length} B → 200 ${stages[stage].reply} ${reply.byteLength} B`);
  res.writeHead(200, { "Content-Type": binaryType }).end(reply);
}

// Serve assets or read one bounded protocol request and dispatch it.
async function handleRequest(req, res) {
  const path = req.url.split("?", 1)[0];
  const file = files.get(path === "/" ? "/index.html" : path);
  if (file && req.method === "GET") return res.writeHead(200, { "Content-Type": file.type }).end(file.data);
  if (path !== "/register" && path !== "/auth") return res.writeHead(404).end();
  res.setHeader("Cache-Control", "no-store");
  if (applyCors(req, res)) return;
  if (req.method !== "POST") return res.writeHead(405, { Allow: "POST" }).end();
  if (req.headers["content-type"] !== binaryType) return res.writeHead(415).end();

  const buffer = Buffer.alloc(2048);
  let length = 0;
  try {
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
      if (length + chunk.length > buffer.length) {
        req.resume(); // Drain the oversized body so the response can complete.
        return res.writeHead(413).end();
      }
      length += chunk.copy(buffer, length);
    }
    const body = buffer.subarray(0, length);
    if (path === "/register") await register(body, res);
    else auth(req.headers, body, res);
  } catch (error) {
    res.writeHead(error.code === 1 ? 403 : 500).end();
  } finally {
    buffer.fill(0);
  }
}

// Set CORS headers for the configured origin and answer its preflight.
function applyCors(req, res) {
  if (!corsOrigin) return false;
  res.setHeader("Vary", "Origin");
  if (req.headers.origin !== corsOrigin) return false;
  res.setHeader("Access-Control-Allow-Origin", corsOrigin);
  res.setHeader("Access-Control-Expose-Headers", "X-Exchange-Id");
  if (req.method !== "OPTIONS") return false;
  res.writeHead(204, {
    "Access-Control-Allow-Methods": "POST",
    "Access-Control-Allow-Headers": "Content-Type, X-Auth-Stage, X-Exchange-Id",
  }).end();
  return true;
}
