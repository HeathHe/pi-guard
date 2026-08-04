import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { access, chmod, mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
// The child launcher intentionally stays plain ESM so it can run before a TS loader exists.
// @ts-expect-error no declaration file is shipped for the executable module
import { injectGuardExtension, main as childWrapperMain, resolveLaunch } from "../bin/pi-guard-child.mjs";
import {
  childLauncherEnvironmentReady,
  assertChildRouteLive,
  installChildLauncher,
  sha256File,
  writeReadyAttestation,
} from "../src/child-launcher.ts";
import { createApprovalSigningIdentity } from "../src/approval.ts";
import { createDefaultConfig } from "../src/config.ts";
import {
  createPolicySnapshotPublisher,
  loadPolicySnapshotFromEnv,
  verifyPolicySnapshot,
  type GuardPolicySnapshotV1,
} from "../src/policy-snapshot.ts";

const fixture = () => mkdtemp(join(tmpdir(), "pi-guard-phase1-"));

test("signed parent policy snapshots inherit config/mode and reject tampering or rollback", async (t) => {
  const root = await fixture();
  t.after(() => rm(root, { recursive: true, force: true }));
  const workspace = join(root, "workspace");
  await mkdir(workspace);
  const identity = createApprovalSigningIdentity();
  const extensionDigest = "a".repeat(64);
  const publisher = await createPolicySnapshotPublisher({
    tempDirectory: root,
    sessionId: "root-policy-session",
    signingKey: identity.privateKey,
    rootWorkspace: workspace,
    extensionDigest,
  });
  t.after(() => publisher.cleanup());
  const inheritedConfig = { ...createDefaultConfig(), allowCommands: ["git status"] };
  const first = await publisher.publish({ generation: 1, mode: "safe", config: inheritedConfig });
  const env: NodeJS.ProcessEnv = {
    PI_GUARD_SESSION_ID: first.sessionId,
    PI_GUARD_APPROVAL_PUBLIC_KEY: identity.publicKey,
    PI_GUARD_EXTENSION_DIGEST: extensionDigest,
    PI_GUARD_POLICY_SNAPSHOT_PATH: publisher.path,
  };
  const loaded = await loadPolicySnapshotFromEnv(env);
  assert.equal(loaded.mode, "safe");
  assert.deepEqual(loaded.config.allowCommands, ["git status"]);
  assert.equal(env.PI_GUARD_MODE, "safe");
  assert.equal(env.PI_GUARD_POLICY_DIGEST, first.policyDigest);
  assert.throws(
    () => verifyPolicySnapshot({
      value: { ...first, sessionId: "other" },
      publicKey: identity.publicKey,
      expectedSessionId: first.sessionId,
      expectedExtensionDigest: extensionDigest,
    }),
    /session does not match/,
  );

  const tampered = { ...first, config: { ...first.config, networkMode: "direct" } };
  await writeFile(publisher.path, `${JSON.stringify(tampered)}\n`, { mode: 0o600 });
  await assert.rejects(() => loadPolicySnapshotFromEnv(env), /digest verification failed/);

  const second = await publisher.publish({ generation: 2, mode: "full-auto", config: inheritedConfig });
  env.PI_GUARD_POLICY_SNAPSHOT_PATH = publisher.path;
  assert.equal((await loadPolicySnapshotFromEnv(env)).generation, 2);
  assert.notEqual(second.policyDigest, first.policyDigest);
  await assert.rejects(() => publisher.publish({ generation: 2, mode: "safe", config: inheritedConfig }), /increase monotonically/);
});

test("child launcher owns the public pi-subagents override, chains an existing launcher, and restores safely", async (t) => {
  const root = await fixture();
  t.after(() => rm(root, { recursive: true, force: true }));
  const wrapper = join(root, "pi-guard-child.mjs");
  const extension = join(root, "pi-guard.ts");
  const snapshotPath = join(root, "current.json");
  await Promise.all([
    writeFile(wrapper, "#!/usr/bin/env node\n"),
    writeFile(extension, "export default function guard() {}\n"),
    writeFile(snapshotPath, "{}\n", { mode: 0o600 }),
  ]);
  const extensionDigest = await sha256File(extension);
  const snapshot = {
    version: 1,
    sessionId: "launcher-session",
    generation: 1,
    mode: "safe",
    config: createDefaultConfig(),
    rootWorkspace: root,
    extensionDigest,
    issuedAt: Date.now(),
    policyDigest: "b".repeat(64),
    signature: "test",
  } satisfies GuardPolicySnapshotV1;
  const env: NodeJS.ProcessEnv = { PI_SUBAGENT_PI_BINARY: "/custom/pi-wrapper" };
  const approvalPublicKey = createApprovalSigningIdentity().publicKey;
  const registration = await installChildLauncher({ wrapperPath: wrapper, extensionPath: extension, snapshotPath, snapshot, approvalPublicKey, env });
  assert.equal(env.PI_SUBAGENT_PI_BINARY, registration.wrapperPath);
  assert.equal(env.PI_GUARD_DOWNSTREAM_PI_BINARY, "/custom/pi-wrapper");
  assert.equal(env.PI_GUARD_REQUIRED_EXTENSION, registration.extensionPath);
  assert.equal(childLauncherEnvironmentReady(env), true);
  assert.equal(registration.isOwned(), true);

  await registration.updatePolicy({ ...snapshot, generation: 2, policyDigest: "c".repeat(64) });
  assert.equal(env.PI_GUARD_POLICY_DIGEST, undefined, "session policy must not enter root process env");
  env.PI_GUARD_LAUNCH_REGISTRY_DIR = "/attacker-change";
  assert.equal(registration.isOwned(), false);
  await registration.cleanup();
  assert.equal(env.PI_SUBAGENT_PI_BINARY, "/custom/pi-wrapper");
  assert.equal(env.PI_GUARD_LAUNCH_REGISTRY_DIR, "/attacker-change", "cleanup must not overwrite a later owner");
  assert.equal(env.PI_GUARD_REQUIRED_EXTENSION, undefined);
});

test("shared child router keeps Root routes separate and nested children stick to the original Root", async (t) => {
  const root = await fixture();
  t.after(() => rm(root, { recursive: true, force: true }));
  const wrapper = join(root, "pi-guard-child.mjs");
  const extension = join(root, "pi-guard.ts");
  await Promise.all([
    writeFile(wrapper, "#!/usr/bin/env node\n"),
    writeFile(extension, "export default function guard() {}\n"),
  ]);
  const extensionDigest = await sha256File(extension);
  const identityA = createApprovalSigningIdentity();
  const identityB = createApprovalSigningIdentity();
  const makeSnapshot = (sessionId: string, generation: number, policyDigest: string): GuardPolicySnapshotV1 => ({
    version: 1,
    sessionId,
    generation,
    mode: "safe",
    config: createDefaultConfig(),
    rootWorkspace: root,
    extensionDigest,
    issuedAt: Date.now(),
    policyDigest,
    signature: "test",
  });
  const snapshotA = makeSnapshot("guard-a", 1, "a".repeat(64));
  const snapshotB = makeSnapshot("guard-b", 1, "b".repeat(64));
  const pathA = join(root, "snapshot-a.json");
  const pathB = join(root, "snapshot-b.json");
  await Promise.all([
    writeFile(pathA, `${JSON.stringify(snapshotA)}\n`, { mode: 0o600 }),
    writeFile(pathB, `${JSON.stringify(snapshotB)}\n`, { mode: 0o600 }),
  ]);
  const env: NodeJS.ProcessEnv = { PI_SUBAGENT_PI_BINARY: "/custom/pi" };
  const routeA = await installChildLauncher({
    wrapperPath: wrapper, extensionPath: extension, snapshotPath: pathA, snapshot: snapshotA,
    parentSessionId: "pi-root-a", approvalPublicKey: identityA.publicKey, env,
  });
  const routeB = await installChildLauncher({
    wrapperPath: wrapper, extensionPath: extension, snapshotPath: pathB, snapshot: snapshotB,
    parentSessionId: "pi-root-b", approvalPublicKey: identityB.publicKey, env,
  });
  assert.equal(env.PI_GUARD_POLICY_SNAPSHOT_PATH, undefined);
  assert.equal(env.PI_GUARD_SESSION_ID, undefined);
  assert.equal(env.PI_GUARD_APPROVAL_PUBLIC_KEY, undefined);

  const directA = await resolveLaunch({ ...env, PI_SUBAGENT_CHILD: "1", PI_SUBAGENT_PARENT_SESSION: "pi-root-a" });
  const directB = await resolveLaunch({ ...env, PI_SUBAGENT_CHILD: "1", PI_SUBAGENT_PARENT_SESSION: "pi-root-b" });
  assert.equal(directA.snapshot.sessionId, "guard-a");
  assert.equal(directB.snapshot.sessionId, "guard-b");
  const nestedA = await resolveLaunch({
    ...env,
    PI_SUBAGENT_CHILD: "1",
    PI_SUBAGENT_PARENT_SESSION: "immediate-child-session",
    PI_GUARD_ROOT_ROUTE_ID: "pi-root-a",
  });
  assert.equal(nestedA.snapshot.sessionId, "guard-a");

  const childAEnv: NodeJS.ProcessEnv = {
    ...env,
    PI_SUBAGENT_CHILD: "1",
    PI_GUARD_REQUIRED: "1",
    PI_GUARD_ROOT_ROUTE_ID: "pi-root-a",
    PI_GUARD_SESSION_ID: "guard-a",
    PI_GUARD_APPROVAL_PUBLIC_KEY: identityA.publicKey,
    PI_GUARD_EXTENSION_DIGEST: extensionDigest,
    PI_GUARD_POLICY_DIGEST: snapshotA.policyDigest,
  };
  await assertChildRouteLive(childAEnv);

  const snapshotA2 = makeSnapshot("guard-a", 2, "c".repeat(64));
  const pathA2 = join(root, "snapshot-a-2.json");
  await writeFile(pathA2, `${JSON.stringify(snapshotA2)}\n`, { mode: 0o600 });
  await routeA.updatePolicy(snapshotA2, pathA2);
  await assert.rejects(() => assertChildRouteLive(childAEnv), /revoked or replaced/);
  assert.equal(
    (await resolveLaunch({ ...env, PI_SUBAGENT_CHILD: "1", PI_SUBAGENT_PARENT_SESSION: "pi-root-a" })).snapshot.policyDigest,
    snapshotA2.policyDigest,
  );

  await routeA.cleanup();
  assert.equal(routeB.isOwned(), true);
  await assert.rejects(
    () => resolveLaunch({ ...env, PI_SUBAGENT_CHILD: "1", PI_SUBAGENT_PARENT_SESSION: "pi-root-a" }),
    /ENOENT|invalid or stale/,
  );
  await assert.rejects(() => assertChildRouteLive(childAEnv), /ENOENT|revoked/);
  assert.equal((await resolveLaunch({ ...env, PI_SUBAGENT_CHILD: "1", PI_SUBAGENT_PARENT_SESSION: "pi-root-b" })).snapshot.sessionId, "guard-b");
  await routeB.cleanup();
  assert.equal(env.PI_SUBAGENT_PI_BINARY, "/custom/pi");
});

test("child wrapper injects the mandatory guard after --no-extensions and before the task", () => {
  const extension = "/opt/pi-guard/extensions/pi-guard.ts";
  assert.deepEqual(
    injectGuardExtension(["--no-extensions", "--extension", "/runtime.ts", "Task: inspect"], extension),
    ["--no-extensions", "--extension", "/runtime.ts", "--extension", extension, "Task: inspect"],
  );
  assert.deepEqual(injectGuardExtension(["--", "Task: inspect"], extension), ["--extension", extension, "--", "Task: inspect"]);
  assert.deepEqual(injectGuardExtension([], extension), ["--extension", extension]);
});

test("child wrapper accepts a matching readiness attestation and rejects a missing one", async () => {
  const extension = "/opt/pi-guard/extensions/pi-guard.ts";
  const digest = createHash("sha256").update("guard").digest("hex");
  const snapshot = {
    sessionId: "wrapper-session",
    policyDigest: "d".repeat(64),
  };
  let capturedArgs: string[] = [];
  const successfulSpawn = (_command: string, args: string[], options: { env: NodeJS.ProcessEnv }) => {
    capturedArgs = args;
    const child = new EventEmitter() as EventEmitter & { kill(signal?: NodeJS.Signals): boolean };
    child.kill = (signal) => { queueMicrotask(() => child.emit("exit", null, signal)); return true; };
    setTimeout(async () => {
      await writeFile(options.env.PI_GUARD_READY_PATH!, JSON.stringify({
        version: 1,
        nonce: options.env.PI_GUARD_READY_NONCE,
        sessionId: snapshot.sessionId,
        policyDigest: snapshot.policyDigest,
        extensionDigest: digest,
        pid: 123,
        readyAt: Date.now(),
      }), { mode: 0o600 });
      setTimeout(() => child.emit("exit", 0, null), 30);
    }, 5);
    return child;
  };
  const resolveLaunch = async () => ({ command: "/custom/pi", prefixArgs: [], extension, digest, snapshot });
  assert.equal(await childWrapperMain(["--no-extensions", "Task: inspect"], { resolveLaunch, spawn: successfulSpawn, timeoutMs: 200 }), 0);
  assert.deepEqual(capturedArgs, ["--no-extensions", "--extension", extension, "Task: inspect"]);

  const missingSpawn = () => {
    const child = new EventEmitter() as EventEmitter & { kill(signal?: NodeJS.Signals): boolean };
    child.kill = (signal) => { queueMicrotask(() => child.emit("exit", null, signal)); return true; };
    return child;
  };
  assert.equal(await childWrapperMain(["Task: inspect"], { resolveLaunch, spawn: missingSpawn, timeoutMs: 5 }), 78);
});

test("ready attestation requires an owner-only wrapper channel", async (t) => {
  const root = await fixture();
  t.after(() => rm(root, { recursive: true, force: true }));
  await chmod(root, 0o700);
  const readyPath = join(root, "ready.json");
  const env: NodeJS.ProcessEnv = {
    PI_GUARD_REQUIRED: "1",
    PI_GUARD_READY_PATH: readyPath,
    PI_GUARD_READY_NONCE: "nonce-123",
  };
  await writeReadyAttestation({ sessionId: "session", policyDigest: "a".repeat(64), extensionDigest: "b".repeat(64), env });
  const value = JSON.parse(await readFile(readyPath, "utf8"));
  assert.equal(value.nonce, "nonce-123");
  assert.equal(value.sessionId, "session");
  assert.equal(await access(readyPath).then(() => true, () => false), true);

  const openRoot = await fixture();
  t.after(() => rm(openRoot, { recursive: true, force: true }));
  await chmod(openRoot, 0o755);
  await assert.rejects(() => writeReadyAttestation({
    sessionId: "session",
    policyDigest: "a".repeat(64),
    extensionDigest: "b".repeat(64),
    env: { ...env, PI_GUARD_READY_PATH: join(openRoot, "ready.json") },
  }), /owner-only/);
});
