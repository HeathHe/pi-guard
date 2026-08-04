#!/usr/bin/env node
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { SandboxManager } from "@anthropic-ai/sandbox-runtime";

const active = new Map();
let initialized = false;
let closing = false;

function send(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

function killTree(child) {
  if (!child.pid) return;
  try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
}

async function initialize(message) {
  if (initialized) throw new Error("sandbox worker is already initialized");
  if (!SandboxManager.isSupportedPlatform()) throw new Error(`sandbox-runtime does not support ${process.platform}`);
  await SandboxManager.initialize(message.config);
  initialized = true;
  send({ type: "ready" });
}

async function execute(message) {
  if (!initialized || closing) throw new Error("sandbox worker is not ready");
  if (!message.id || active.has(message.id)) throw new Error("sandbox worker received a duplicate execution id");
  const wrapped = await SandboxManager.wrapWithSandbox(message.command, undefined, message.customConfig);
  const child = spawn("bash", ["-c", wrapped], {
    cwd: message.cwd,
    env: message.env,
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  active.set(message.id, child);
  child.stdout?.on("data", (chunk) => send({ type: "data", id: message.id, stream: "stdout", data: Buffer.from(chunk).toString("base64") }));
  child.stderr?.on("data", (chunk) => send({ type: "data", id: message.id, stream: "stderr", data: Buffer.from(chunk).toString("base64") }));
  let timedOut = false;
  const timer = message.timeout && message.timeout > 0
    ? setTimeout(() => { timedOut = true; killTree(child); }, message.timeout * 1000)
    : undefined;
  child.once("error", (error) => {
    if (timer) clearTimeout(timer);
    killTree(child);
    active.delete(message.id);
    send({ type: "result", id: message.id, error: error.message });
  });
  child.once("close", (code) => {
    if (timer) clearTimeout(timer);
    // The foreground shell may have exited after spawning detached/background
    // descendants. Revoke the whole execution process group before returning
    // the tool result so once-only network/filesystem capabilities cannot live on.
    killTree(child);
    active.delete(message.id);
    SandboxManager.cleanupAfterCommand();
    send({ type: "result", id: message.id, exitCode: code, timedOut });
  });
}

async function shutdown() {
  if (closing) return;
  closing = true;
  for (const child of active.values()) killTree(child);
  active.clear();
  if (initialized) await SandboxManager.reset();
  send({ type: "stopped" });
  process.exitCode = 0;
  process.stdin.destroy();
}

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
lines.on("line", (line) => {
  void (async () => {
    let message;
    try { message = JSON.parse(line); } catch { throw new Error("sandbox worker received invalid JSON"); }
    if (message?.type === "init") await initialize(message);
    else if (message?.type === "exec") await execute(message);
    else if (message?.type === "abort") {
      const child = active.get(message.id);
      if (child) killTree(child);
    } else if (message?.type === "shutdown") await shutdown();
    else throw new Error("sandbox worker received an unknown message");
  })().catch((error) => send({ type: "error", id: (() => { try { return JSON.parse(line)?.id; } catch { return undefined; } })(), error: error instanceof Error ? error.message : String(error) }));
});

for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.once(signal, () => { void shutdown().catch(() => { process.exitCode = 1; }); });
}
