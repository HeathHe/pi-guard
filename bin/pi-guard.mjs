#!/usr/bin/env node
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";

const modeFlags = new Map([["--safe", "safe"], ["--full-auto", "full-auto"], ["--yolo", "yolo"]]);
export function parseCliArgs(argv) {
  const forwarded = [];
  const selected = [];
  let passthrough = false;
  for (const arg of argv) {
    if (arg === "--") { passthrough = true; forwarded.push(arg); continue; }
    const mode = !passthrough && modeFlags.get(arg);
    if (mode) selected.push(mode); else forwarded.push(arg);
  }
  if (selected.length > 1) throw new Error(`mode flags are mutually exclusive: ${selected.join(", ")}`);
  return { mode: selected[0], piArgs: forwarded };
}

export async function main(argv = process.argv.slice(2), options = {}) {
  let parsed;
  try { parsed = parseCliArgs(argv); } catch (error) { console.error(`pi-guard: ${error.message}`); return 2; }
  const env = { ...process.env };
  if (parsed.mode) env.PI_GUARD_MODE = parsed.mode;
  if (env.PI_GUARD_MODE === "yolo") console.error("\n⚠️  PI-GUARD YOLO: approvals, hard-deny policy, and OS sandbox are DISABLED for this process tree.\n");
  const child = (options.spawn ?? spawn)(options.piCommand ?? "pi", parsed.piArgs, { stdio: "inherit", env });
  return new Promise((resolve) => {
    const handlers = new Map();
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
      const handler = () => child.kill(signal); handlers.set(signal, handler); process.once(signal, handler);
    }
    const cleanup = () => { for (const [signal, handler] of handlers) process.removeListener(signal, handler); };
    child.once("error", (error) => { cleanup(); console.error(`pi-guard: failed to start pi: ${error.message}`); resolve(127); });
    child.once("exit", (code, signal) => { cleanup(); if (signal) { process.kill(process.pid, signal); return; } resolve(code ?? 1); });
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) process.exitCode = await main();
