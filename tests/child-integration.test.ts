import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { createApprovalSigningIdentity } from "../src/approval.ts";
import { installChildLauncher, sha256File } from "../src/child-launcher.ts";
import { createDefaultConfig } from "../src/config.ts";
import { createPolicySnapshotPublisher } from "../src/policy-snapshot.ts";

test("real Pi RPC child loads the forced guard and attests before exiting", { timeout: 20_000 }, async (t) => {
  if (process.platform !== "darwin" && process.platform !== "linux") {
    t.skip(`sandbox runtime is unsupported on ${process.platform}`);
    return;
  }
  const whichPi = spawnSync("sh", ["-c", "command -v pi"], { encoding: "utf8" });
  if (whichPi.status !== 0 || !whichPi.stdout.trim()) {
    t.skip("Pi CLI is not installed on PATH");
    return;
  }
  const root = await mkdtemp(join(tmpdir(), "pi-guard-real-child-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const wrapperPath = resolve("bin/pi-guard-child.mjs");
  const extensionPath = resolve("extensions/pi-guard.ts");
  const [realPiCli, extensionDigest] = await Promise.all([
    realpath(whichPi.stdout.trim()),
    sha256File(extensionPath),
  ]);
  const identity = createApprovalSigningIdentity();
  const sessionId = "real-child-integration-session";
  const publisher = await createPolicySnapshotPublisher({
    tempDirectory: root,
    sessionId,
    signingKey: identity.privateKey,
    rootWorkspace: process.cwd(),
    extensionDigest,
  });
  t.after(() => publisher.cleanup());
  const snapshot = await publisher.publish({
    generation: 1,
    mode: "full-auto",
    config: { ...createDefaultConfig(), sensitiveDirectories: [] },
  });
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PI_SUBAGENT_PI_BINARY: realPiCli,
  };
  const registration = await installChildLauncher({
    wrapperPath,
    extensionPath,
    snapshotPath: publisher.path,
    snapshot,
    parentSessionId: "real-pi-parent-session",
    approvalPublicKey: identity.publicKey,
    env,
  });
  t.after(() => registration.cleanup());
  Object.assign(env, {
    PI_SUBAGENT_CHILD: "1",
    PI_SUBAGENT_PARENT_SESSION: "real-pi-parent-session",
  });
  const child = spawn(wrapperPath, [
    "--mode", "rpc",
    "--no-extensions",
    "--no-session",
    "--no-skills",
    "--no-context-files",
  ], {
    cwd: process.cwd(),
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => { stdout += String(chunk); });
  child.stderr.on("data", (chunk) => { stderr += String(chunk); });
  const result = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => resolveExit({ code, signal }));
  });
  assert.equal(result.signal, null, stderr);
  assert.equal(result.code, 0, `real child failed\nstdout:\n${stdout}\nstderr:\n${stderr}`);
  assert.doesNotMatch(stderr, /readiness attestation|initialization failed|FAIL-CLOSED/i);
});
