#!/usr/bin/env node
import { createHash, randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { constants } from "node:fs";
import { chmod, lstat, mkdtemp, open, readFile, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { pathToFileURL } from "node:url";

const ATTESTATION_TIMEOUT_MS = 15_000;

async function canonicalRegularFile(path, label) {
  if (!path || !isAbsolute(path)) throw new Error(`${label} must be an absolute path`);
  const canonical = await realpath(path);
  const stat = await lstat(canonical);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`${label} is not a regular file: ${canonical}`);
  return canonical;
}

async function sha256File(path) {
  return createHash("sha256").update(await readFile(path)).digest("hex");
}

async function readOwnerOnlyJson(path, label) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || (stat.mode & 0o077) !== 0) throw new Error(`${label} is not an owner-only regular file`);
    if (typeof process.getuid !== "function" || stat.uid !== process.getuid()) throw new Error(`${label} has the wrong owner`);
    if (stat.size <= 0 || stat.size > 256 * 1024) throw new Error(`${label} size is invalid`);
    return JSON.parse(await handle.readFile("utf8"));
  } finally {
    await handle.close();
  }
}

function routePath(directory, parentSessionId) {
  return join(directory, `${createHash("sha256").update(parentSessionId).digest("hex")}.json`);
}

function validRoute(route, expectedParent) {
  const exact = [
    "version", "parentSessionId", "guardSessionId", "extensionPath", "extensionDigest",
    "policySnapshotPath", "policyDigest", "approvalPublicKey", "generation", "createdAt",
  ].sort();
  return route && typeof route === "object" && !Array.isArray(route)
    && Object.keys(route).sort().join("\0") === exact.join("\0")
    && route.version === 1
    && route.parentSessionId === expectedParent
    && typeof route.guardSessionId === "string" && route.guardSessionId.length > 0
    && typeof route.approvalPublicKey === "string" && route.approvalPublicKey.length > 0
    && /^[a-f0-9]{64}$/.test(route.extensionDigest)
    && /^[a-f0-9]{64}$/.test(route.policyDigest)
    && Number.isSafeInteger(route.generation) && route.generation > 0;
}

export function injectGuardExtension(argv, extensionPath) {
  const args = [...argv];
  const separator = args.indexOf("--");
  const insertion = separator >= 0 ? separator : Math.max(0, args.length - 1);
  args.splice(insertion, 0, "--extension", extensionPath);
  return args;
}

function attestationMatches(value, expected) {
  return value?.version === 1
    && value.nonce === expected.nonce
    && value.sessionId === expected.sessionId
    && value.policyDigest === expected.policyDigest
    && value.extensionDigest === expected.extensionDigest
    && Number.isSafeInteger(value.pid)
    && Number.isSafeInteger(value.readyAt);
}

export async function resolveLaunch(env) {
  if (env.PI_SUBAGENT_CHILD !== "1") throw new Error("child wrapper refuses a launch without PI_SUBAGENT_CHILD=1");
  const wrapper = await canonicalRegularFile(process.argv[1], "pi-guard child wrapper");
  const routerDirectory = env.PI_GUARD_LAUNCH_REGISTRY_DIR;
  if (!routerDirectory || !isAbsolute(routerDirectory)) throw new Error("pi-guard launch registry is missing");
  const routerStat = await lstat(routerDirectory);
  if (!routerStat.isDirectory() || routerStat.isSymbolicLink() || (routerStat.mode & 0o077) !== 0) {
    throw new Error("pi-guard launch registry is not owner-only");
  }
  if (typeof process.getuid !== "function" || routerStat.uid !== process.getuid()) throw new Error("pi-guard launch registry has the wrong owner");
  const rootRouteId = env.PI_GUARD_ROOT_ROUTE_ID || env.PI_SUBAGENT_PARENT_SESSION;
  if (!rootRouteId) throw new Error("child launch is missing PI_SUBAGENT_PARENT_SESSION");
  const route = await readOwnerOnlyJson(routePath(routerDirectory, rootRouteId), "pi-guard launch route");
  if (!validRoute(route, rootRouteId)) throw new Error("pi-guard launch route is invalid or stale");
  const extension = await canonicalRegularFile(route.extensionPath, "required pi-guard extension");
  const digest = await sha256File(extension);
  if (digest !== route.extensionDigest || digest !== env.PI_GUARD_EXTENSION_DIGEST) throw new Error("required pi-guard extension digest changed before child launch");
  const snapshotPath = await canonicalRegularFile(route.policySnapshotPath, "pi-guard policy snapshot");
  const snapshot = await readOwnerOnlyJson(snapshotPath, "pi-guard policy snapshot");
  if (snapshot?.sessionId !== route.guardSessionId || snapshot?.extensionDigest !== digest
    || snapshot?.policyDigest !== route.policyDigest || snapshot?.generation !== route.generation) {
    throw new Error("pi-guard policy snapshot identity is invalid at child launch");
  }

  const downstream = env.PI_GUARD_DOWNSTREAM_PI_BINARY?.trim();
  if (downstream) {
    if (isAbsolute(downstream) && await realpath(downstream).catch(() => undefined) === wrapper) {
      throw new Error("pi-guard child wrapper recursion detected");
    }
    return { command: downstream, prefixArgs: [], extension, digest, snapshot, snapshotPath, route, rootRouteId };
  }
  const node = await canonicalRegularFile(env.PI_GUARD_REAL_NODE_BINARY, "real Node executable");
  const cli = await canonicalRegularFile(env.PI_GUARD_REAL_PI_CLI, "real Pi CLI");
  if (cli === wrapper) throw new Error("pi-guard child wrapper recursion detected");
  return { command: node, prefixArgs: [cli], extension, digest, snapshot, snapshotPath, route, rootRouteId };
}

export async function main(argv = process.argv.slice(2), options = {}) {
  let launch;
  try {
    launch = await (options.resolveLaunch ?? resolveLaunch)(process.env);
  } catch (error) {
    console.error(`pi-guard child wrapper: ${error instanceof Error ? error.message : String(error)}`);
    return 78;
  }

  const readyDirectory = await mkdtemp(join(tmpdir(), "pi-guard-ready-"));
  await chmod(readyDirectory, 0o700);
  const readyPath = join(readyDirectory, "ready.json");
  const nonce = randomUUID();
  const childEnv = {
    ...process.env,
    PI_GUARD_REQUIRED: "1",
    PI_GUARD_READY_PATH: readyPath,
    PI_GUARD_READY_NONCE: nonce,
    PI_GUARD_ROOT_ROUTE_ID: launch.rootRouteId ?? process.env.PI_GUARD_ROOT_ROUTE_ID,
    PI_GUARD_SESSION_ID: launch.route?.guardSessionId ?? launch.snapshot.sessionId,
    PI_GUARD_APPROVAL_PUBLIC_KEY: launch.route?.approvalPublicKey ?? process.env.PI_GUARD_APPROVAL_PUBLIC_KEY,
    PI_GUARD_APPROVAL_DEPTH: process.env.PI_GUARD_APPROVAL_DEPTH ?? "0",
    PI_GUARD_POLICY_SNAPSHOT_PATH: launch.snapshotPath ?? process.env.PI_GUARD_POLICY_SNAPSHOT_PATH,
    PI_GUARD_POLICY_DIGEST: launch.snapshot.policyDigest,
    PI_GUARD_MODE: launch.snapshot.mode ?? process.env.PI_GUARD_MODE,
  };
  const args = [...launch.prefixArgs, ...injectGuardExtension(argv, launch.extension)];
  const child = (options.spawn ?? spawn)(launch.command, args, { stdio: "inherit", env: childEnv });
  let attested = false;
  let settled = false;
  let poll;
  const expected = {
    nonce,
    sessionId: launch.snapshot.sessionId,
    policyDigest: launch.snapshot.policyDigest,
    extensionDigest: launch.digest,
  };
  const checkAttestation = async () => {
    try {
      const value = JSON.parse(await readFile(readyPath, "utf8"));
      if (!attestationMatches(value, expected)) return false;
      attested = true;
      if (poll) clearInterval(poll);
      poll = undefined;
      return true;
    } catch {
      return false;
    }
  };

  const completion = new Promise((resolve) => {
    const finish = (code) => {
      if (settled) return;
      settled = true;
      if (poll) clearInterval(poll);
      resolve(code);
    };
    poll = setInterval(() => { void checkAttestation(); }, 20);
    poll.unref();
    const timer = setTimeout(() => {
      if (!attested && !settled) {
        console.error("pi-guard child wrapper: guard readiness attestation timed out; terminating child");
        child.kill("SIGKILL");
      }
    }, options.timeoutMs ?? ATTESTATION_TIMEOUT_MS);
    timer.unref();
    child.once("error", (error) => {
      clearTimeout(timer);
      console.error(`pi-guard child wrapper: failed to start Pi: ${error.message}`);
      finish(127);
    });
    child.once("exit", async (code, signal) => {
      clearTimeout(timer);
      await checkAttestation();
      if (signal && !attested) finish(78);
      else if (!attested) {
        console.error("pi-guard child wrapper: child exited without a valid guard readiness attestation");
        finish(78);
      } else finish(code ?? 1);
    });
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
      process.once(signal, () => child.kill(signal));
    }
  });

  try {
    return await completion;
  } finally {
    await rm(readyDirectory, { recursive: true, force: true });
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) process.exitCode = await main();
