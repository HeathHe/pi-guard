import assert from "node:assert/strict";
import { createHash, sign } from "node:crypto";
import { EventEmitter } from "node:events";
import { access, chmod, lstat, mkdtemp, mkdir, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import type { BashOperations, ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { homedir, tmpdir } from "node:os";
import { dirname, join, parse } from "node:path";
import test from "node:test";
// The production CLI intentionally stays plain ESM so it can run before a TS loader exists.
// @ts-expect-error no declaration file is shipped for the executable module
import { main, parseCliArgs } from "../bin/pi-guard.mjs";
import { analyzeBash } from "../src/bash-parser.ts";
import { createPiGuardExtension } from "../extensions/pi-guard.ts";
import {
  approvalForwardingPaths,
  createApprovalSigningIdentity,
  createWriteRootApprovalServer,
  requestForwardedApproval,
  requestForwardedWriteRootApproval,
  type ApprovalScope,
  type ApprovalSigningIdentity,
  type ForwardApprovalOptions,
  type ForwardWriteRootApprovalOptions,
  type WriteRootApprovalResult,
} from "../src/approval.ts";
import { createDefaultConfig, loadConfig, saveConfigAtomic, validateConfig, type GuardConfig } from "../src/config.ts";
import { detectExternalGitMetadataRoot } from "../src/git-worktree.ts";
import { resolveMode } from "../src/mode.ts";
import {
  checkPathWithinRoots,
  checkWorkspacePath,
  diagnoseBroadWritableDirectories,
  isSensitivePath,
  prepareGuardPaths,
  resolveWorkspace,
  type GuardPaths,
} from "../src/paths.ts";
import { decideBash, decideTool, type RuntimePolicy } from "../src/policy.ts";
import { createDeniedBashOperations, sandboxConfig, sandboxFilesystemConfig } from "../src/sandbox.ts";
import { startGuardSession } from "../src/session.ts";

const fixture = async () => mkdtemp(join(tmpdir(), "pi-guard-test-"));
const config = (overrides: Partial<GuardConfig> = {}): GuardConfig => ({ ...createDefaultConfig(), ...overrides });

type TestForwardedRequestCommon = {
  version: 4;
  id: string;
  sessionId: string;
  requester: "child";
  requesterId: string;
  toolName: string;
  summary: string;
  canonicalPaths: string[];
  createdAt: number;
};

type TestForwardedRequest = TestForwardedRequestCommon & (
  | { kind: "write-root"; canonicalRoots: string[] }
  | { kind: "exact-target"; grantKey: string; authorizationTargets: string[]; policyReason: string }
);

type TestUnsignedForwardedResponse = {
  version: 4;
  id: string;
  sessionId: string;
  requestHash: string;
  approved: boolean;
  scope?: ApprovalScope;
  reason: string;
  respondedAt: number;
};

function testRequestDigest(request: TestForwardedRequest): string {
  const fields = request.kind === "write-root"
    ? [request.version, request.kind, request.id, request.sessionId, request.requester, request.requesterId,
      request.toolName, request.summary, request.canonicalPaths, request.canonicalRoots, request.createdAt]
    : [request.version, request.kind, request.id, request.sessionId, request.requester, request.requesterId,
      request.toolName, request.summary, request.grantKey, request.canonicalPaths, request.authorizationTargets,
      request.policyReason, request.createdAt];
  return createHash("sha256").update(JSON.stringify(fields)).digest("hex");
}

function testResponsePayload(response: TestUnsignedForwardedResponse): Buffer {
  return Buffer.from(JSON.stringify([
    response.version,
    response.id,
    response.sessionId,
    response.requestHash,
    response.approved,
    response.scope ?? null,
    response.reason,
    response.respondedAt,
  ]), "utf8");
}

function signedTestResponse(
  request: TestForwardedRequest,
  identity: ApprovalSigningIdentity,
  approved = true,
  scope: ApprovalScope = "once",
) {
  const unsigned: TestUnsignedForwardedResponse = {
    version: 4,
    id: request.id,
    sessionId: request.sessionId,
    requestHash: testRequestDigest(request),
    approved,
    ...(approved ? { scope } : {}),
    reason: approved ? "signed approval" : "signed denial",
    respondedAt: Date.now(),
  };
  return { ...unsigned, signature: sign(null, testResponsePayload(unsigned), identity.privateKey).toString("base64") };
}

async function waitForRequest(path: string): Promise<TestForwardedRequest> {
  while (await access(path).then(() => false, () => true)) await new Promise((resolve) => setImmediate(resolve));
  return JSON.parse(await readFile(path, "utf8")) as TestForwardedRequest;
}

async function writeProtocolFile(path: string, value: unknown): Promise<void> {
  await writeFile(path, JSON.stringify(value), { mode: 0o600 });
  await chmod(path, 0o600);
}

async function prepareManualForwarding(tempDirectory: string, sessionId: string, identity: ApprovalSigningIdentity) {
  const location = approvalForwardingPaths(tempDirectory, sessionId);
  await mkdir(location.requests, { recursive: true, mode: 0o700 });
  await mkdir(location.responses, { recursive: true, mode: 0o700 });
  await Promise.all([chmod(location.root, 0o700), chmod(location.requests, 0o700), chmod(location.responses, 0o700)]);
  await writeProtocolFile(location.marker, { version: 4, sessionId, publicKey: identity.publicKey, startedAt: Date.now() });
  return location;
}
async function policy(workspace: string, overrides: Partial<GuardConfig> = {}): Promise<RuntimePolicy> {
  const candidate = config(overrides);
  return {
    allowCommands: candidate.allowCommands,
    denyCommands: candidate.denyCommands,
    paths: await prepareGuardPaths(workspace, candidate.sensitiveDirectories, candidate.writableDirectories),
  };
}

test("root mode priority and mutual exclusion", () => {
  assert.equal(resolveMode({ child: false, envMode: "safe", defaultMode: "full-auto", flags: { yolo: true } }), "yolo");
  assert.equal(resolveMode({ child: false, defaultMode: "full-auto" }), "full-auto");
  assert.throws(() => resolveMode({ child: false, flags: { safe: true, yolo: true } }), /mutually exclusive/);
});

test("child only accepts inherited mode and does not consult flags/default", () => {
  assert.equal(resolveMode({ child: true, envMode: "safe", defaultMode: "yolo", flags: { yolo: true } }), "safe");
  assert.throws(() => resolveMode({ child: true, defaultMode: "full-auto" }), /inherited/);
});

test("root session owns ephemeral approval identity and env cleanup; child inherits only its public key", () => {
  const env: NodeJS.ProcessEnv = { PI_GUARD_MODE: "safe" };
  const root = startGuardSession("full-auto", env, () => "session-1");
  const firstPublicKey = root.approvalPublicKey;
  assert.deepEqual([env.PI_GUARD_MODE, env.PI_GUARD_SESSION_ID], ["full-auto", "session-1"]);
  assert.equal(env.PI_GUARD_APPROVAL_PUBLIC_KEY, firstPublicKey);
  assert.equal(root.approvalSigningKey?.type, "private");
  assert.equal(env.PI_GUARD_APPROVAL_PRIVATE_KEY, undefined, "the private key must never enter the environment");
  root.cleanup();
  assert.equal(env.PI_GUARD_MODE, "safe");
  assert.equal(env.PI_GUARD_SESSION_ID, undefined);
  assert.equal(env.PI_GUARD_APPROVAL_PUBLIC_KEY, undefined);

  const second = startGuardSession("full-auto", env, () => "session-2");
  assert.notEqual(second.approvalPublicKey, firstPublicKey, "each root session must rotate its signing identity");
  second.cleanup();

  const childEnv: NodeJS.ProcessEnv = {
    PI_SUBAGENT_CHILD: "1",
    PI_GUARD_MODE: "safe",
    PI_GUARD_SESSION_ID: "parent",
    PI_GUARD_APPROVAL_PUBLIC_KEY: firstPublicKey,
  };
  const child = startGuardSession("safe", childEnv);
  assert.equal(child.approvalPublicKey, firstPublicKey);
  assert.equal(child.approvalSigningKey, undefined);
  child.cleanup();
  assert.equal(childEnv.PI_GUARD_SESSION_ID, "parent");
  assert.equal(childEnv.PI_GUARD_APPROVAL_PUBLIC_KEY, firstPublicKey);
  assert.throws(() => startGuardSession("safe", { PI_SUBAGENT_CHILD: "1", PI_GUARD_MODE: "safe" }), /SESSION_ID/);
  assert.throws(() => startGuardSession("safe", {
    PI_SUBAGENT_CHILD: "1",
    PI_GUARD_MODE: "safe",
    PI_GUARD_SESSION_ID: "parent",
  }), /APPROVAL_PUBLIC_KEY/);
  assert.throws(() => startGuardSession("safe", {
    PI_SUBAGENT_CHILD: "1",
    PI_GUARD_MODE: "safe",
    PI_GUARD_SESSION_ID: "parent",
    PI_GUARD_APPROVAL_PUBLIC_KEY: "damaged",
  }), /APPROVAL_PUBLIC_KEY/);

  const changedEnv: NodeJS.ProcessEnv = {};
  const changed = startGuardSession("safe", changedEnv, () => "owned");
  changedEnv.PI_GUARD_MODE = "yolo";
  changedEnv.PI_GUARD_APPROVAL_PUBLIC_KEY = "new-owner";
  changed.cleanup();
  assert.equal(changedEnv.PI_GUARD_MODE, "yolo", "cleanup must not overwrite a later owner");
  assert.equal(changedEnv.PI_GUARD_APPROVAL_PUBLIC_KEY, "new-owner", "public key cleanup must respect env ownership");
});

test("workspace and configured root canonicalization block traversal and symlink escapes", async () => {
  const root = await fixture(); const outside = await fixture(); const writable = await fixture();
  await mkdir(join(root, "inside")); await writeFile(join(outside, "secret"), "x");
  await symlink(outside, join(root, "escape")); const workspace = await resolveWorkspace(root);
  const paths = await prepareGuardPaths(workspace, [], [writable]);
  assert.equal((await checkWorkspacePath("inside/new.txt", root, workspace)).allowed, true);
  assert.equal((await checkWorkspacePath("../elsewhere", root, workspace)).allowed, false);
  assert.equal((await checkWorkspacePath("escape/secret", root, workspace)).allowed, false);
  assert.equal((await checkPathWithinRoots(join(writable, "new.txt"), root, paths.allowedWriteRoots)).allowed, true);
  assert.equal((await checkPathWithinRoots(join(tmpdir(), "pi-guard-new.txt"), root, paths.allowedWriteRoots)).allowed, true);
  assert.equal((await checkPathWithinRoots(join(homedir(), `.pi-guard-outside-${process.pid}`), root, paths.allowedWriteRoots)).allowed, false);
});

test("broad writable-root diagnostics identify filesystem root, home ancestors, and home without flagging descendants", () => {
  const home = join(tmpdir(), "pi-guard-diagnostic-home", "alice");
  const filesystemRoot = parse(home).root;
  const homeParent = dirname(home);
  assert.deepEqual(
    diagnoseBroadWritableDirectories([filesystemRoot, homeParent, home, join(home, "scratch")], home),
    [
      { path: filesystemRoot, reason: "filesystem-root" },
      { path: homeParent, reason: "contains-home-directory" },
      { path: home, reason: "contains-home-directory" },
    ],
  );
});

test("broad writable-root diagnostics compare canonical roots with a canonical symlinked home", async () => {
  const root = await resolveWorkspace(await fixture());
  const homeParent = join(root, "real-homes");
  const canonicalHome = join(homeParent, "alice");
  const aliases = join(root, "aliases");
  const linkedHome = join(aliases, "alice");
  await mkdir(canonicalHome, { recursive: true });
  await mkdir(aliases);
  await symlink(canonicalHome, linkedHome);

  const workspace = await fixture();
  const paths = await prepareGuardPaths(workspace, [], [homeParent, linkedHome], linkedHome);
  assert.equal(paths.homeDirectory, canonicalHome);
  assert.deepEqual(
    diagnoseBroadWritableDirectories(paths.writableDirectories, paths.homeDirectory),
    [
      { path: homeParent, reason: "contains-home-directory" },
      { path: canonicalHome, reason: "contains-home-directory" },
    ],
  );
});

test("sensitive read detects direct, configured, and symlink paths", async () => {
  const home = await fixture(); const cwd = await fixture(); await mkdir(join(home, ".ssh"));
  await writeFile(join(home, ".ssh", "id"), "x"); await symlink(join(home, ".ssh"), join(cwd, "keys"));
  assert.equal(await isSensitivePath(join(home, ".ssh", "id"), cwd, home), true);
  assert.equal(await isSensitivePath("keys/id", cwd, home), true);
  const paths = await prepareGuardPaths(cwd, [join(home, ".ssh")], [], home);
  assert.equal(await isSensitivePath("keys/id", cwd, home, paths.sensitiveDirectories), true);
});

test("tree-sitter validates syntax and enumerates nested commands", async () => {
  const analysis = await analyzeBash("echo ok && (git status; rm -rf build)");
  assert.deepEqual(analysis.commands.map((item) => item.name), ["echo", "git", "rm"]);
  await assert.rejects(() => analyzeBash("echo $("), /invalid Bash syntax/);
});

test("hard deny and paths outrank configured allow; yolo alone bypasses", async () => {
  const workspace = await fixture(); const runtime = await policy(workspace, { allowCommands: ["sudo", "rm", "touch", "echo"] });
  for (const command of ["sudo echo x", "env sudo echo x", "command doas true", "exec -a alias sudo", "xargs -n 1 sudo", "shutdown -h now", "reboot", "mount /dev/x /mnt", "umount /mnt", "rm -fr build", "rm --recursive --force build"]) {
    assert.equal((await decideBash(command, "safe", runtime)).action, "deny", command);
  }
  assert.equal((await decideBash(`touch ${join(homedir(), "pi-guard-outside")}`, "safe", runtime)).action, "approve-write-root");
  assert.equal((await decideBash("echo x > ~/.bashrc", "safe", runtime)).action, "approve-write-root");
  const configuredDeny = await policy(workspace, { denyCommands: ["touch"] });
  assert.equal((await decideBash(`touch ${join(homedir(), "pi-guard-outside")}`, "full-auto", configuredDeny)).action, "deny");
  assert.equal((await decideBash(`touch ${join(tmpdir(), "pi-guard-allowed")}`, "full-auto", runtime)).action, "allow");
  assert.equal((await decideBash("sudo rm -rf /", "yolo", runtime)).action, "allow");
});

test("command filters are exact, case-sensitive, wrapper-aware, and all-command", async () => {
  const workspace = await fixture();
  const allowed = await policy(workspace, { allowCommands: ["echo", "git"] });
  assert.equal((await decideBash("echo ok", "safe", allowed)).action, "allow");
  assert.equal((await decideBash("env FOO=1 /usr/bin/git status", "safe", allowed)).action, "allow");
  assert.equal((await decideBash("env -u FOO /usr/bin/git status", "safe", allowed)).action, "allow");
  assert.equal((await decideBash("echo ok && git status", "safe", allowed)).action, "allow");
  assert.equal((await decideBash("echo ok && pwd", "safe", allowed)).action, "confirm");
  assert.equal((await decideBash("Echo ok", "safe", allowed)).action, "confirm");
  assert.equal((await decideBash("echo ok", "full-auto", allowed)).action, "allow");

  const denied = await policy(workspace, { allowCommands: ["echo"], denyCommands: ["echo"] });
  assert.equal((await decideBash("command echo ok", "safe", denied)).action, "deny");
  assert.equal((await decideBash("echo ok", "full-auto", denied)).action, "deny");
});

test("unified write roots apply to Bash, write/edit, and path-bearing tools", async () => {
  const workspace = await resolveWorkspace(await fixture()); const writable = await fixture();
  const outside = join(homedir(), `.pi-guard-outside-${process.pid}`);
  const runtime = await policy(workspace, { writableDirectories: [writable] });
  assert.equal((await decideBash(`touch ${join(writable, "a")}`, "full-auto", runtime)).action, "allow");
  assert.equal((await decideBash(`echo x > ${join(outside, "a")}`, "full-auto", runtime)).action, "approve-write-root");
  assert.equal((await decideTool({ toolName: "write", input: { path: join(tmpdir(), "a") }, mode: "safe", cwd: workspace, policy: runtime })).action, "confirm");
  assert.equal((await decideTool({ toolName: "edit", input: { path: join(writable, "a") }, mode: "full-auto", cwd: workspace, policy: runtime })).action, "allow");
  assert.equal((await decideTool({ toolName: "custom", input: { targetPath: join(writable, "a") }, mode: "full-auto", cwd: workspace, policy: runtime })).action, "allow");
  assert.equal((await decideTool({ toolName: "custom", input: { targetPath: join(outside, "a") }, mode: "full-auto", cwd: workspace, policy: runtime })).action, "approve-write-root");
});

test("sensitive write destinations remain hard-denied when an ancestor is writable", async () => {
  const workspace = await resolveWorkspace(await fixture());
  const ancestor = await fixture();
  const sensitive = join(ancestor, "secrets");
  await mkdir(sensitive);
  const target = join(sensitive, "credential");
  const runtime = await policy(workspace, { sensitiveDirectories: [sensitive], writableDirectories: [ancestor] });

  assert.equal((await decideTool({ toolName: "write", input: { path: target }, mode: "full-auto", cwd: workspace, policy: runtime })).action, "deny");
  assert.equal((await decideTool({ toolName: "edit", input: { path: target }, mode: "safe", cwd: workspace, policy: runtime })).action, "deny");
  assert.equal((await decideTool({ toolName: "custom", input: { targetPath: target }, mode: "full-auto", cwd: workspace, policy: runtime })).action, "deny");
  assert.equal((await decideBash(`touch ${target}`, "full-auto", runtime)).action, "deny");
  assert.equal((await decideBash(`echo secret > ${target}`, "safe", runtime)).action, "deny");
  assert.equal((await decideTool({ toolName: "write", input: { path: target }, mode: "yolo", cwd: workspace, policy: runtime })).action, "allow");
});

test("ordinary Git repository roots do not produce an external write root", async () => {
  const workspace = await fixture();
  await mkdir(join(workspace, ".git"));

  assert.equal(await detectExternalGitMetadataRoot(workspace), undefined);
});

test("Git repository subdirectories produce the canonical ancestor repository root", async () => {
  const container = await fixture();
  const repository = join(container, "repository");
  const workspace = join(repository, "src", "nested");
  await mkdir(workspace, { recursive: true });
  await mkdir(join(repository, ".git"));

  assert.equal(await detectExternalGitMetadataRoot(workspace), await resolveWorkspace(repository));
});

test("nested Git repositories use the nearest ancestor repository root", async () => {
  const container = await fixture();
  const outerRepository = join(container, "outer");
  const innerRepository = join(outerRepository, "packages", "inner");
  const workspace = join(innerRepository, "src");
  await mkdir(workspace, { recursive: true });
  await mkdir(join(outerRepository, ".git"));
  await mkdir(join(innerRepository, ".git"));

  assert.equal(await detectExternalGitMetadataRoot(workspace), await resolveWorkspace(innerRepository));
});

test("linked worktree subdirectories produce the canonical common metadata root", async () => {
  const container = await fixture();
  const worktree = join(container, "linked");
  const workspace = join(worktree, "src", "nested");
  const commonRoot = join(container, "main", ".git");
  const worktreeGitDirectory = join(commonRoot, "worktrees", "linked");
  await mkdir(workspace, { recursive: true });
  await mkdir(worktreeGitDirectory, { recursive: true });
  await writeFile(join(worktree, ".git"), `gitdir: ${worktreeGitDirectory}\n`);
  await writeFile(join(worktreeGitDirectory, "commondir"), "../..\n");

  assert.equal(await detectExternalGitMetadataRoot(workspace), await resolveWorkspace(commonRoot));
});

test("directories without Git metadata through the filesystem root have no external write root", async () => {
  const workspace = join(await fixture(), "not-a-repository", "nested");
  await mkdir(workspace, { recursive: true });

  assert.equal(await detectExternalGitMetadataRoot(workspace), undefined);
});

test("ancestor Git repository mutations request that repository root while reads do not", async () => {
  const container = await fixture();
  const repository = join(container, "repository");
  const workspace = join(repository, "src");
  await mkdir(workspace, { recursive: true });
  await mkdir(join(repository, ".git"));

  const detected = await detectExternalGitMetadataRoot(workspace);
  assert.equal(detected, await resolveWorkspace(repository));
  const paths = await prepareGuardPaths(workspace, [], [], homedir(), join(workspace, ".guard-tmp"));
  const runtime: RuntimePolicy = { allowCommands: [], denyCommands: [], paths, externalGitMetadataRoot: detected };
  for (const command of ["git commit -m x", "git add src/index.ts"]) {
    const decision = await decideBash(command, "full-auto", runtime);
    assert.equal(decision.action, "approve-write-root", command);
    if (decision.action === "approve-write-root") assert.deepEqual(decision.approval.canonicalRoots, [detected]);
  }
  assert.equal((await decideBash("git status --short", "full-auto", runtime)).action, "allow");
  assert.equal((await decideBash("git log -1", "full-auto", runtime)).action, "allow");
});

test("linked worktree Git mutations request the external common metadata root while reads do not", async () => {
  const container = await fixture();
  const workspace = join(container, "linked");
  const commonRoot = join(container, "main", ".git");
  const worktreeGitDirectory = join(commonRoot, "worktrees", "linked");
  await mkdir(workspace, { recursive: true });
  await mkdir(worktreeGitDirectory, { recursive: true });
  await writeFile(join(workspace, ".git"), `gitdir: ${worktreeGitDirectory}\n`);
  await writeFile(join(worktreeGitDirectory, "commondir"), "../..\n");

  const detected = await detectExternalGitMetadataRoot(workspace);
  assert.equal(detected, await resolveWorkspace(commonRoot));
  const paths = await prepareGuardPaths(workspace, [], [], homedir(), join(workspace, ".guard-tmp"));
  const runtime: RuntimePolicy = { allowCommands: [], denyCommands: [], paths, externalGitMetadataRoot: detected };
  assert.equal((await decideBash("git status --short", "full-auto", runtime)).action, "allow");
  assert.equal((await decideBash("git -C . log -1", "full-auto", runtime)).action, "allow");
  for (const command of ["git commit -m x", "git -C . checkout topic", "git branch topic", "git tag v1", "git fetch origin"]) {
    const decision = await decideBash(command, "full-auto", runtime);
    assert.equal(decision.action, "approve-write-root", command);
    if (decision.action === "approve-write-root") assert.deepEqual(decision.approval.canonicalRoots, [detected]);
  }
  assert.equal((await decideBash("git commit -m x", "full-auto", { ...runtime, denyCommands: ["git"] })).action, "deny");
});

test("safe reads confirm outside workspace and configured sensitive reads deny in both modes", async () => {
  const workspace = await resolveWorkspace(await fixture()); const sensitive = await fixture(); const runtime = await policy(workspace, { sensitiveDirectories: [sensitive] });
  assert.equal((await decideTool({ toolName: "read", input: { path: join(sensitive, "secret") }, mode: "safe", cwd: workspace, policy: runtime })).action, "deny");
  assert.equal((await decideTool({ toolName: "read", input: { path: join(sensitive, "secret") }, mode: "full-auto", cwd: workspace, policy: runtime })).action, "deny");
  assert.equal((await decideTool({ toolName: "read", input: { path: "../outside" }, mode: "safe", cwd: workspace, policy: runtime })).action, "confirm");
  assert.equal((await decideTool({ toolName: "custom", input: { query: "ordinary" }, mode: "full-auto", cwd: workspace, policy: runtime })).action, "allow");
});

test("config defaults preserve old files, explicit empty sensitive list, and list validation", async () => {
  const root = await fixture();
  const missing = await loadConfig(join(root, "missing.json"));
  assert.deepEqual(missing, createDefaultConfig());
  const valid = join(root, "valid.json");
  await writeFile(valid, JSON.stringify({ defaultMode: "safe", allowDomains: ["example.com"] }));
  assert.deepEqual(await loadConfig(valid), { ...createDefaultConfig(), defaultMode: "safe", allowDomains: ["example.com"] });
  assert.deepEqual(validateConfig({ sensitiveDirectories: [] }, "test").sensitiveDirectories, []);
  for (const value of [{ allowCommands: "echo" }, { denyCommands: [""] }, { writableDirectories: [1] }, { sensitiveDirectories: null }]) {
    assert.throws(() => validateConfig(value, "test"), /array of non-empty strings/);
  }
  const invalid = join(root, "invalid.json"); await writeFile(invalid, "{");
  await assert.rejects(() => loadConfig(invalid), /invalid JSON/);
});

test("atomic config save replaces a fixture and leaves no temporary file", async () => {
  const root = await fixture(); const path = join(root, "pi-guard.json");
  await writeFile(path, JSON.stringify(config({ allowCommands: ["old"] })));
  await saveConfigAtomic(config({ allowCommands: ["Echo"] }), path);
  assert.deepEqual(JSON.parse(await readFile(path, "utf8")).allowCommands, ["Echo"]);
  assert.deepEqual(await readdir(root), ["pi-guard.json"]);
});

test("sandbox uses the exact canonical sensitive and unified writable roots", async () => {
  const workspace = await fixture(); const writable = await fixture(); const sensitive = await fixture();
  const paths = await prepareGuardPaths(workspace, [sensitive], [writable]);
  const built = sandboxConfig(paths, ["example.com"]);
  assert.deepEqual(built.filesystem?.denyRead, paths.sensitiveDirectories);
  assert.deepEqual(built.filesystem?.allowWrite, paths.allowedWriteRoots);
  assert.deepEqual(built.filesystem?.denyWrite, paths.sensitiveDirectories);
  assert.deepEqual(built.network?.allowedDomains, ["example.com"]);
});

test("denied Bash operations fail closed", async () => {
  await assert.rejects(() => createDeniedBashOperations("not ready").exec("echo unsafe", process.cwd(), { onData() {} }), /not ready/);
});

test("CLI mode parsing and main inject the selected session mode", async () => {
  assert.deepEqual(parseCliArgs(["--safe", "-p", "hello"]), { mode: "safe", piArgs: ["-p", "hello"] });
  assert.deepEqual(parseCliArgs(["--", "--yolo"]), { mode: undefined, piArgs: ["--", "--yolo"] });
  assert.throws(() => parseCliArgs(["--safe", "--yolo"]), /mutually exclusive/);

  let childEnv: NodeJS.ProcessEnv | undefined;
  const fakeSpawn = (_command: string, _args: string[], options: { env: NodeJS.ProcessEnv }) => {
    childEnv = options.env;
    const child = new EventEmitter() as EventEmitter & { kill(signal?: NodeJS.Signals): boolean };
    child.kill = () => true;
    process.nextTick(() => child.emit("exit", 0, null));
    return child;
  };
  assert.equal(await main(["--safe", "-p", "hello"], { spawn: fakeSpawn, piCommand: "pi" }), 0);
  assert.equal(childEnv?.PI_GUARD_MODE, "safe");
});

type AsyncHandler = (...args: any[]) => any;
interface HarnessOptions {
  config?: GuardConfig;
  child?: boolean;
  childMode?: "safe" | "full-auto" | "yolo";
  forwardApproval?: (options: ForwardApprovalOptions) => Promise<WriteRootApprovalResult>;
  initializeSandbox?: (call: number) => Promise<void>;
  resetSandbox?: (call: number) => Promise<void>;
  updateNetwork?: (call: number) => Promise<void>;
  saveConfig?: (candidate: GuardConfig) => Promise<void>;
}

function deferred(): { promise: Promise<void>; resolve(): void; reject(error: Error): void } {
  let resolve!: () => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<void>((resolvePromise, rejectPromise) => { resolve = resolvePromise; reject = rejectPromise; });
  return { promise, resolve, reject };
}

async function createExtensionHarness(options: HarnessOptions = {}) {
  const keys = ["PI_SUBAGENT_CHILD", "PI_GUARD_MODE", "PI_GUARD_SESSION_ID", "PI_GUARD_APPROVAL_DEPTH", "PI_GUARD_APPROVAL_PUBLIC_KEY"] as const;
  const originalEnv = Object.fromEntries(keys.map((key) => [key, process.env[key]])) as Record<(typeof keys)[number], string | undefined>;
  if (options.child) {
    process.env.PI_SUBAGENT_CHILD = "1";
    process.env.PI_GUARD_MODE = options.childMode ?? "full-auto";
    process.env.PI_GUARD_SESSION_ID = "inherited-session";
    process.env.PI_GUARD_APPROVAL_DEPTH = "0";
    process.env.PI_GUARD_APPROVAL_PUBLIC_KEY = createApprovalSigningIdentity().publicKey;
  } else {
    for (const key of keys) delete process.env[key];
  }

  const handlers = new Map<string, AsyncHandler>();
  let commandHandler: AsyncHandler | undefined;
  let shortcutHandler: AsyncHandler | undefined;
  const notifications: Array<{ message: string; level: string }> = [];
  const statuses: string[] = [];
  const selects: Array<string | undefined> = [];
  const selectPrompts: string[] = [];
  const selectOptions: string[][] = [];
  const editors: Array<string | undefined> = [];
  const confirms: boolean[] = [];
  const saved: GuardConfig[] = [];
  const counters = { initialize: 0, reset: 0, updateNetwork: 0, parser: 0 };
  const sandboxOperationCalls: Array<{
    paths?: GuardPaths | (() => GuardPaths);
    extraWriteRoots?: readonly string[];
    executionPaths?: GuardPaths;
  }> = [];
  let registeredTool: { execute(...args: any[]): Promise<unknown> } | undefined;
  let nextToolCallId = 0;
  let hasUI = true;

  const ui = {
    theme: { fg: (_color: string, text: string) => text },
    setStatus: (_key: string, value: string) => { statuses.push(value); },
    notify: (message: string, level: string) => { notifications.push({ message, level }); },
    select: async (title: string, options: string[]) => {
      selectPrompts.push(title);
      selectOptions.push([...options]);
      const selected = selects.shift();
      if (selected === "@once") return options[0];
      if (selected === "@session") return options[1];
      if (selected === "@deny") return options[2];
      return selected;
    },
    editor: async () => editors.shift(),
    confirm: async () => confirms.shift() ?? true,
  };
  const ctx = {
    cwd: await fixture(),
    get hasUI() { return hasUI; },
    ui,
  };
  const fakePi = {
    registerFlag() {},
    getFlag() { return false; },
    registerTool(tool: { execute(...args: any[]): Promise<unknown> }) { registeredTool = tool; },
    on(name: string, handler: AsyncHandler) { handlers.set(name, handler); },
    registerCommand(_name: string, command: { handler: AsyncHandler }) { commandHandler = command.handler; },
    registerShortcut(_key: string, shortcut: { handler: AsyncHandler }) { shortcutHandler = shortcut.handler; },
  };

  const activeConfig = options.config ?? config({ defaultMode: "full-auto", sensitiveDirectories: [] });
  createPiGuardExtension({
    loadConfig: async () => activeConfig,
    saveConfig: async (candidate) => {
      if (options.saveConfig) await options.saveConfig(candidate);
      saved.push(structuredClone(candidate));
    },
    resolveWorkspace,
    preparePaths: (workspace, candidate) => prepareGuardPaths(workspace, candidate.sensitiveDirectories, candidate.writableDirectories),
    requestForwardedApproval: options.forwardApproval ?? requestForwardedApproval,
    initializeParser: async () => { counters.parser += 1; },
    initializeSandbox: async () => {
      counters.initialize += 1;
      if (options.initializeSandbox) await options.initializeSandbox(counters.initialize);
    },
    resetSandbox: async () => {
      counters.reset += 1;
      if (options.resetSandbox) await options.resetSandbox(counters.reset);
    },
    updateSandboxNetwork: async () => {
      counters.updateNetwork += 1;
      if (options.updateNetwork) await options.updateNetwork(counters.updateNetwork);
    },
    createSandboxedBashOperations: (paths, extraWriteRoots) => {
      const call: (typeof sandboxOperationCalls)[number] = {
        paths,
        extraWriteRoots: extraWriteRoots ? [...extraWriteRoots] : undefined,
      };
      sandboxOperationCalls.push(call);
      return {
        async exec() {
          if (paths) call.executionPaths = typeof paths === "function" ? paths() : paths;
          return { exitCode: 0 };
        },
      } as BashOperations;
    },
  })(fakePi as unknown as ExtensionAPI);

  await handlers.get("session_start")?.({}, ctx);
  let closed = false;
  return {
    ctx,
    notifications,
    statuses,
    selects,
    selectPrompts,
    selectOptions,
    editors,
    confirms,
    saved,
    counters,
    sandboxOperationCalls,
    setHasUI(value: boolean) { hasUI = value; },
    command(action: string) {
      assert.ok(commandHandler);
      return commandHandler(action, ctx);
    },
    shortcut() {
      assert.ok(shortcutHandler);
      return shortcutHandler(ctx);
    },
    toolCall(toolName = "write", input: Record<string, unknown> = { path: "a" }, toolCallId = `tool-call-${++nextToolCallId}`) {
      const handler = handlers.get("tool_call");
      assert.ok(handler);
      return handler({ toolCallId, toolName, input }, ctx);
    },
    userBash(command: string) {
      const handler = handlers.get("user_bash");
      assert.ok(handler);
      return handler({ command, cwd: ctx.cwd, excludeFromContext: false }, ctx);
    },
    async executeRegisteredBash(toolCallId: string, command: string) {
      assert.ok(registeredTool);
      return registeredTool.execute(toolCallId, { command }, undefined, undefined, ctx);
    },
    turnEnd() {
      return handlers.get("turn_end")?.({ turnIndex: 0, message: {}, toolResults: [] }, ctx);
    },
    async close() {
      if (closed) return;
      closed = true;
      await handlers.get("session_shutdown")?.({}, ctx);
      for (const key of keys) {
        const value = originalEnv[key];
        if (value === undefined) delete process.env[key]; else process.env[key] = value;
      }
    },
  };
}

test("session updateMode tracks repeated ownership and rejects child changes", () => {
  const env: NodeJS.ProcessEnv = {};
  const session = startGuardSession("full-auto", env, () => "hot-session");
  const alreadyRunningChild = { ...env };
  session.updateMode("safe");
  assert.equal(alreadyRunningChild.PI_GUARD_MODE, "full-auto");
  assert.equal(({ ...env }).PI_GUARD_MODE, "safe", "a subsequently spawned child sees the updated mode");
  session.updateMode("yolo");
  assert.equal(session.mode, "yolo");
  assert.equal(env.PI_GUARD_MODE, "yolo");
  session.cleanup();
  assert.equal(env.PI_GUARD_MODE, undefined);

  const child = startGuardSession("safe", {
    PI_SUBAGENT_CHILD: "1",
    PI_GUARD_MODE: "safe",
    PI_GUARD_SESSION_ID: "parent",
    PI_GUARD_APPROVAL_PUBLIC_KEY: createApprovalSigningIdentity().publicKey,
  });
  assert.throws(() => child.updateMode("yolo"), /child sessions/);
});

test("YOLO confirmation cancellation and non-interactive refusal are no-ops", async (t) => {
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  harness.confirms.push(false);
  await harness.command("yolo");
  assert.equal(process.env.PI_GUARD_MODE, "full-auto");
  assert.equal(harness.counters.reset, 0);
  harness.setHasUI(false);
  await harness.command("yolo");
  assert.equal(process.env.PI_GUARD_MODE, "full-auto");
  assert.match(harness.notifications.at(-1)?.message ?? "", /interactive confirmation/);
});

test("guarded to YOLO stays guarded and blocks tools until reset resolves", async (t) => {
  const pending = deferred();
  const harness = await createExtensionHarness({ resetSandbox: async () => pending.promise }); t.after(() => harness.close());
  harness.confirms.push(true);
  const switching = harness.command("yolo");
  while (harness.counters.reset === 0) await new Promise((resolve) => setImmediate(resolve));
  assert.equal(process.env.PI_GUARD_MODE, "full-auto", "YOLO must not publish before reset");
  const blocked = await harness.toolCall();
  assert.equal(blocked?.block, true);
  assert.match(blocked?.reason ?? "", /fail-closed/);
  pending.resolve();
  await switching;
  assert.equal(process.env.PI_GUARD_MODE, "yolo");
});

test("YOLO to guarded publishes guarded/not-ready and extension gate blocks pending initialization", async (t) => {
  const pending = deferred();
  const harness = await createExtensionHarness({
    config: config({ defaultMode: "yolo", sensitiveDirectories: [] }),
    initializeSandbox: async () => pending.promise,
  });
  t.after(() => harness.close());
  const switching = harness.command("safe");
  while (harness.counters.initialize === 0) await new Promise((resolve) => setImmediate(resolve));
  assert.equal(process.env.PI_GUARD_MODE, "safe", "guarded mode/env must publish before initialization");
  const intercepted = await harness.toolCall("write", { path: "a" });
  assert.equal(intercepted?.block, true);
  assert.match(intercepted?.reason ?? "", /transitioning to safe/);
  pending.resolve();
  await switching;
  assert.match(harness.statuses.at(-1) ?? "", /Guard: safe/);
});

test("transition failures remain fail-closed and transitions serialize", async (t) => {
  const resetFailure = await createExtensionHarness({ resetSandbox: async (call) => { if (call === 1) throw new Error("reset failed"); } });
  t.after(() => resetFailure.close());
  resetFailure.confirms.push(true);
  await resetFailure.command("yolo");
  assert.equal(process.env.PI_GUARD_MODE, "full-auto");
  assert.equal((await resetFailure.toolCall())?.block, true);
  await resetFailure.close();

  const failing = await createExtensionHarness({
    config: config({ defaultMode: "yolo", sensitiveDirectories: [] }),
    initializeSandbox: async () => { throw new Error("sandbox unavailable"); },
  });
  t.after(() => failing.close());
  await failing.command("safe");
  assert.equal(process.env.PI_GUARD_MODE, "safe");
  assert.equal((await failing.toolCall())?.block, true);
  await failing.close();

  const serial = await createExtensionHarness(); t.after(() => serial.close());
  serial.confirms.push(true);
  const enter = serial.command("yolo");
  const leave = serial.command("safe");
  await Promise.all([enter, leave]);
  assert.equal(process.env.PI_GUARD_MODE, "safe");
  assert.equal(serial.counters.reset, 1);
  assert.equal(serial.counters.initialize, 2, "one startup and one return initialization");
});

test("safe/full-auto hot switches avoid sandbox restart and shortcut returns to last guarded mode", async (t) => {
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  await harness.command("safe");
  await harness.command("full-auto");
  assert.equal(harness.counters.initialize, 1);
  assert.equal(harness.counters.reset, 0);
  await harness.command("safe");
  harness.confirms.push(true);
  await harness.shortcut();
  assert.equal(process.env.PI_GUARD_MODE, "yolo");
  await harness.shortcut();
  assert.equal(process.env.PI_GUARD_MODE, "safe");
});

test("child extension refuses hot switches", async (t) => {
  const harness = await createExtensionHarness({ child: true }); t.after(() => harness.close());
  await harness.command("safe");
  assert.equal(process.env.PI_GUARD_MODE, "full-auto");
  assert.match(harness.notifications.at(-1)?.message ?? "", /Child sessions cannot/);
});

test("ordinary safe approvals use exact tool-scoped session grants and leak-limited prompts", async (t) => {
  const harness = await createExtensionHarness({ config: config({ defaultMode: "safe", sensitiveDirectories: [] }) });
  t.after(() => harness.close());
  const target = join(harness.ctx.cwd, "exact.txt");
  const canonicalTarget = join(await resolveWorkspace(harness.ctx.cwd), "exact.txt");
  const secretContent = "TOP_SECRET_VALUE\nsecond line";

  harness.selects.push("@session");
  assert.equal((await harness.toolCall("write", { path: target, content: secretContent }))?.block, undefined);
  assert.deepEqual(harness.selectOptions[0], ["允许一次", "本会话允许相同目标", "拒绝"]);
  const writePrompt = harness.selectPrompts[0] ?? "";
  assert.match(writePrompt, /请求者：root/);
  assert.match(writePrompt, /使用工具：write（写入文件）/);
  assert.match(writePrompt, /2 lines, 28 characters/);
  assert.ok(writePrompt.includes(`exact path: ${canonicalTarget}`));
  assert.doesNotMatch(writePrompt, /TOP_SECRET_VALUE|second line/);

  const writePromptCount = harness.selectPrompts.length;
  assert.equal((await harness.toolCall("write", { path: target, content: "different body" }))?.block, undefined);
  assert.equal(harness.selectPrompts.length, writePromptCount, "write content changes do not change an exact-path grant");

  harness.selects.push("@deny");
  const deniedEdit = await harness.toolCall("edit", { path: target, oldText: "OLD_SECRET", newText: "NEW_SECRET" });
  assert.equal(deniedEdit?.block, true, "the same path for another tool must not reuse the write grant");
  const editPrompt = harness.selectPrompts.at(-1) ?? "";
  assert.match(editPrompt, /使用工具：edit（编辑文件）/);
  assert.match(editPrompt, /old text: 1 line, 10 characters; new text: 1 line, 10 characters/);
  assert.doesNotMatch(editPrompt, /OLD_SECRET|NEW_SECRET/);

  const command = "API_TOKEN=supersecret printf ok";
  harness.selects.push("@session");
  assert.equal((await harness.toolCall("bash", { command }))?.block, undefined);
  const bashPrompt = harness.selectPrompts.at(-1) ?? "";
  assert.match(bashPrompt, /使用工具：bash（执行 Bash 命令）/);
  assert.match(bashPrompt, /API_TOKEN=\[REDACTED\]/);
  assert.doesNotMatch(bashPrompt, /supersecret/);
  const bashPromptCount = harness.selectPrompts.length;
  assert.equal((await harness.toolCall("bash", { command }))?.block, undefined);
  assert.equal(harness.selectPrompts.length, bashPromptCount, "the exact Bash command reuses its bash-only grant");

  harness.selects.push("@deny");
  const deniedUserBash = await harness.userBash(command);
  assert.equal(harness.selectPrompts.length, bashPromptCount + 1, "user_bash must not reuse a bash grant");
  await assert.rejects(
    () => deniedUserBash!.operations!.exec("true", harness.ctx.cwd, { onData() {} }),
    /blocked command/,
  );

  const outside = await fixture();
  const outsideTarget = join(outside, "read.txt");
  harness.selects.push("@session");
  assert.equal((await harness.toolCall("read", { path: outsideTarget }))?.block, undefined);
  const readPromptCount = harness.selectPrompts.length;
  assert.equal((await harness.toolCall("read", { path: outsideTarget }))?.block, undefined);
  assert.equal(harness.selectPrompts.length, readPromptCount, "read grants reuse only the exact canonical path");

  harness.setHasUI(false);
  const nonInteractive = await harness.toolCall("write", { path: join(harness.ctx.cwd, "no-ui.txt"), content: "x" });
  assert.equal(nonInteractive?.block, true);
  assert.match(nonInteractive?.reason ?? "", /interactive UI/);

  await harness.command("status");
  const status = harness.notifications.at(-1)?.message ?? "";
  assert.match(status, /session-approved exact targets by tool:/);
  assert.ok(status.includes(`exact path: ${canonicalTarget}`));
  assert.match(status, /API_TOKEN=\[REDACTED\]/);
  assert.doesNotMatch(status, /command-sha256|supersecret|TOP_SECRET_VALUE/);
});

test("ordinary once approval is not cached and cancellation denies", async (t) => {
  const harness = await createExtensionHarness({ config: config({ defaultMode: "safe", sensitiveDirectories: [] }) });
  t.after(() => harness.close());
  const target = join(harness.ctx.cwd, "once.txt");
  harness.selects.push("@once", undefined);
  assert.equal((await harness.toolCall("write", { path: target, content: "first" }))?.block, undefined);
  const cancelled = await harness.toolCall("write", { path: target, content: "second" });
  assert.equal(cancelled?.block, true);
  assert.match(cancelled?.reason ?? "", /cancelled and denied/);
  assert.equal(harness.selectPrompts.length, 2);
});

test("write-root UI has exactly once/session/deny and discloses requester, tool, summary, paths, and root patterns", async (t) => {
  const directory = join(homedir(), `.pi-guard-approval-${process.pid}-ui`);
  const target = join(directory, "file.txt");
  const harness = await createExtensionHarness(); t.after(() => harness.close());

  harness.selects.push("@once");
  assert.equal((await harness.toolCall("write", { path: target }))?.block, undefined);
  assert.deepEqual(harness.selectOptions[0], ["允许一次", "本会话允许此写入范围", "拒绝"]);
  const prompt = harness.selectPrompts[0] ?? "";
  assert.match(prompt, /请求者：root/);
  assert.match(prompt, /使用工具：write（写入文件）/);
  assert.ok(prompt.includes(`具体操作：write: ${target}`));
  assert.ok(prompt.includes(`涉及路径：\n- ${target}`));
  assert.ok(prompt.includes(`授权范围：\n- ${directory}/**`));

  harness.selects.push("@deny");
  assert.equal((await harness.toolCall("write", { path: join(directory, "denied.txt") }))?.block, true);
  harness.selects.push(undefined);
  const cancelled = await harness.toolCall("write", { path: join(directory, "cancelled.txt") });
  assert.equal(cancelled?.block, true);
  assert.match(cancelled?.reason ?? "", /cancelled and denied/);
  assert.equal(harness.counters.reset, 0);
  assert.equal(harness.counters.initialize, 1);
});

test("once approval applies only to the current call and never mutates shared sandbox or session grants", async (t) => {
  const directory = join(homedir(), `.pi-guard-approval-${process.pid}-once`);
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  harness.selects.push("@once", "@deny");
  assert.equal((await harness.toolCall("write", { path: join(directory, "one.txt") }))?.block, undefined);
  assert.equal((await harness.toolCall("write", { path: join(directory, "two.txt") }))?.block, true);
  assert.equal(harness.selectPrompts.length, 2);
  assert.equal(harness.saved.length, 0);
  assert.equal(harness.counters.reset, 0);
  assert.equal(harness.counters.initialize, 1);
  await harness.command("status");
  assert.match(harness.notifications.at(-1)?.message ?? "", /session-approved write root patterns by tool: none/);
});

test("session grants are tool-scoped and require every requested root to be covered", async (t) => {
  const firstRoot = join(homedir(), `.pi-guard-approval-${process.pid}-session-a`);
  const secondRoot = join(homedir(), `.pi-guard-approval-${process.pid}-session-b`);
  const thirdRoot = join(homedir(), `.pi-guard-approval-${process.pid}-session-c`);
  const harness = await createExtensionHarness(); t.after(() => harness.close());

  harness.selects.push("@session");
  const multiInput = { targetPath: [join(firstRoot, "one"), join(secondRoot, "two")] };
  assert.equal((await harness.toolCall("custom", multiInput))?.block, undefined);
  assert.ok(harness.selectPrompts[0]?.includes(`${firstRoot}/**`));
  assert.ok(harness.selectPrompts[0]?.includes(`${secondRoot}/**`));
  const promptCount = harness.selectPrompts.length;
  assert.equal((await harness.toolCall("custom", { targetPath: [join(firstRoot, "next"), join(secondRoot, "next")] }))?.block, undefined);
  assert.equal(harness.selectPrompts.length, promptCount, "all roots are covered for the same tool");

  harness.selects.push("@deny");
  assert.equal((await harness.toolCall("custom", { targetPath: [join(firstRoot, "covered"), join(thirdRoot, "new")] }))?.block, true);
  assert.equal(harness.selectPrompts.length, promptCount + 1, "one uncovered root requires approval for the whole call");

  harness.selects.push("@deny");
  assert.equal((await harness.toolCall("write", { path: join(firstRoot, "different-tool") }))?.block, true);
  assert.equal(harness.selectPrompts.length, promptCount + 2, "the same root for another tool must prompt");
  assert.equal(harness.counters.reset, 0);
  assert.equal(harness.counters.initialize, 1);

  await harness.command("status");
  const status = harness.notifications.at(-1)?.message ?? "";
  assert.match(status, /session-approved write root patterns by tool:/);
  assert.match(status, /custom:/);
  assert.ok(status.includes(`${firstRoot}/**`));
  assert.ok(status.includes(`${secondRoot}/**`));
});

test("registered bash uses delete-on-read per-call roots with current sensitive baseline and never reinitializes global sandbox", async (t) => {
  const firstRoot = join(homedir(), `.pi-guard-approval-${process.pid}-bash-a`);
  const secondRoot = join(homedir(), `.pi-guard-approval-${process.pid}-bash-b`);
  const sensitive = await fixture();
  const canonicalSensitive = await resolveWorkspace(sensitive);
  const harness = await createExtensionHarness({ config: config({ sensitiveDirectories: [sensitive] }) }); t.after(() => harness.close());

  harness.selects.push("@once", "@session");
  assert.equal((await harness.toolCall("bash", { command: `touch ${join(firstRoot, "one")}` }, "bash-call-a"))?.block, undefined);
  assert.equal((await harness.toolCall("bash", { command: `touch ${join(secondRoot, "two")}` }, "bash-call-b"))?.block, undefined);
  await harness.executeRegisteredBash("bash-call-b", `touch ${join(secondRoot, "two")}`);
  await harness.executeRegisteredBash("bash-call-a", `touch ${join(firstRoot, "one")}`);

  const approvedCalls = harness.sandboxOperationCalls.filter((call) => call.extraWriteRoots?.length);
  assert.deepEqual(approvedCalls.map((call) => call.extraWriteRoots), [[secondRoot], [firstRoot]]);
  for (const call of approvedCalls) {
    assert.ok(call.executionPaths);
    const filesystem = sandboxFilesystemConfig(call.executionPaths!, call.extraWriteRoots);
    assert.deepEqual(filesystem.denyRead, [canonicalSensitive]);
    assert.deepEqual(filesystem.denyWrite, [canonicalSensitive]);
    assert.ok(call.executionPaths!.allowedWriteRoots.every((root) => filesystem.allowWrite?.includes(root)));
    assert.ok(call.extraWriteRoots?.every((root) => filesystem.allowWrite?.includes(root)));
  }

  await harness.executeRegisteredBash("bash-call-a", `touch ${join(firstRoot, "retry")}`);
  assert.equal(harness.sandboxOperationCalls.at(-1)?.extraWriteRoots, undefined, "a retry cannot reuse a consumed grant");
  const promptCount = harness.selectPrompts.length;
  assert.equal((await harness.toolCall("bash", { command: `touch ${join(secondRoot, "again")}` }, "bash-call-session"))?.block, undefined);
  assert.equal(harness.selectPrompts.length, promptCount, "same-tool session grant skips the prompt");
  await harness.executeRegisteredBash("bash-call-session", `touch ${join(secondRoot, "again")}`);
  assert.deepEqual(harness.sandboxOperationCalls.at(-1)?.extraWriteRoots, [secondRoot]);

  harness.selects.push("@once");
  assert.equal((await harness.toolCall("bash", { command: `touch ${join(firstRoot, "stale")}` }, "bash-call-stale"))?.block, undefined);
  await harness.turnEnd();
  await harness.executeRegisteredBash("bash-call-stale", `touch ${join(firstRoot, "stale")}`);
  assert.equal(harness.sandboxOperationCalls.at(-1)?.extraWriteRoots, undefined, "turn_end clears an unconsumed grant");
  assert.equal(harness.counters.reset, 0);
  assert.equal(harness.counters.initialize, 1);
});

test("user_bash captures per-call roots, scopes sessions independently, and resolves the current baseline at execution", async (t) => {
  const root = join(homedir(), `.pi-guard-approval-${process.pid}-user-bash`);
  const onceRoot = join(homedir(), `.pi-guard-approval-${process.pid}-user-bash-once`);
  const newSensitive = await fixture();
  const canonicalNewSensitive = await resolveWorkspace(newSensitive);
  const harness = await createExtensionHarness(); t.after(() => harness.close());

  harness.selects.push("@once", "@deny");
  const approvedOnce = await harness.userBash(`touch ${join(onceRoot, "one")}`);
  assert.deepEqual(harness.sandboxOperationCalls.at(-1)?.extraWriteRoots, [onceRoot]);
  const deniedRepeat = await harness.userBash(`touch ${join(onceRoot, "two")}`);
  await assert.rejects(
    () => deniedRepeat!.operations!.exec("true", harness.ctx.cwd, { onData() {} }),
    /blocked command/,
  );
  assert.equal(harness.selectPrompts.length, 2, "user_bash once approval must prompt again");
  assert.ok(approvedOnce?.operations);

  harness.selects.push("@session");
  const first = await harness.userBash(`touch ${join(root, "one")}`);
  assert.ok(first?.operations);
  const promptCount = harness.selectPrompts.length;
  const second = await harness.userBash(`touch ${join(root, "two")}`);
  assert.equal(harness.selectPrompts.length, promptCount);
  assert.deepEqual(harness.sandboxOperationCalls.at(-1)?.extraWriteRoots, [root]);

  harness.selects.push("Edit sensitiveDirectories");
  harness.editors.push(newSensitive);
  await harness.command("settings");
  await first.operations!.exec("true", harness.ctx.cwd, { onData() {} });
  assert.deepEqual(harness.sandboxOperationCalls.at(-2)?.executionPaths?.sensitiveDirectories, [canonicalNewSensitive]);

  const promptsBeforeRegisteredBash = harness.selectPrompts.length;
  harness.selects.push("@deny");
  assert.equal((await harness.toolCall("bash", { command: `touch ${join(root, "registered")}` }, "registered-different-tool"))?.block, true);
  assert.equal(harness.selectPrompts.length, promptsBeforeRegisteredBash + 1, "registered bash does not inherit user_bash grants");
});

test("hard-deny Bash never reaches write-root approval UI", async (t) => {
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  const result = await harness.toolCall("bash", { command: `sudo touch ${join(homedir(), `.pi-guard-approval-${process.pid}-hard-deny`)}` });
  assert.equal(result?.block, true);
  assert.match(result?.reason ?? "", /hard-deny/);
  assert.equal(harness.selectPrompts.length, 0);
  assert.equal(harness.counters.reset, 0);
});

test("direct child records only forwarded session scope while once and deny remain per-call", async (t) => {
  const forwarded: ForwardApprovalOptions[] = [];
  const decisions: WriteRootApprovalResult[] = [
    { approved: true, scope: "once", reason: "root approved once" },
    { approved: true, scope: "once", reason: "root approved once again" },
    { approved: true, scope: "session", reason: "root approved session" },
    { approved: false, reason: "root denied child request" },
  ];
  const harness = await createExtensionHarness({
    child: true,
    forwardApproval: async (options) => {
      forwarded.push(options);
      return decisions.shift() ?? { approved: false, reason: "unexpected forwarding" };
    },
  });
  t.after(() => harness.close());
  const onceRoot = join(homedir(), `.pi-guard-approval-${process.pid}-child-once`);
  const sessionRoot = join(homedir(), `.pi-guard-approval-${process.pid}-child-session`);
  assert.equal((await harness.toolCall("write", { path: join(onceRoot, "one") }))?.block, undefined);
  assert.equal((await harness.toolCall("write", { path: join(onceRoot, "two") }))?.block, undefined);
  assert.equal((await harness.toolCall("write", { path: join(sessionRoot, "one") }))?.block, undefined);
  assert.equal((await harness.toolCall("write", { path: join(sessionRoot, "two") }))?.block, undefined);
  assert.equal(forwarded.length, 3, "forwarded session grant is cached only in the requester child");
  assert.equal(forwarded[0]?.toolName, "write");
  assert.deepEqual(forwarded[0]?.canonicalPaths, [join(onceRoot, "one")]);
  assert.equal(forwarded[0]?.kind, "write-root");
  assert.deepEqual(forwarded[0]?.kind === "write-root" ? forwarded[0].canonicalRoots : [], [onceRoot]);
  const denied = await harness.toolCall("edit", { path: join(sessionRoot, "different-tool") });
  assert.equal(denied?.block, true);
  assert.match(denied?.reason ?? "", /root denied/);
  assert.equal(harness.selectPrompts.length, 0);
  assert.equal(harness.counters.reset, 0);
  assert.equal(harness.counters.initialize, 1);
});

test("safe child forwards ordinary exact approvals, keeps grants local, and never uses child UI", async (t) => {
  const forwarded: ForwardApprovalOptions[] = [];
  const harness = await createExtensionHarness({
    child: true,
    childMode: "safe",
    config: config({ defaultMode: "safe", sensitiveDirectories: [] }),
    forwardApproval: async (options) => {
      forwarded.push(options);
      if (options.kind !== "exact-target") return { approved: false, reason: "unexpected write-root" };
      if (options.toolName === "user_bash") return { approved: false, reason: "root denied user bash" };
      return {
        approved: true,
        scope: options.toolName === "bash" || options.toolName === "edit" ? "once" : "session",
        reason: "root approved exact target",
      };
    },
  });
  t.after(() => harness.close());

  const writeTarget = join(harness.ctx.cwd, "child-write.txt");
  assert.equal((await harness.toolCall("write", { path: writeTarget, content: "first secret body" }))?.block, undefined);
  assert.equal((await harness.toolCall("write", { path: writeTarget, content: "different body" }))?.block, undefined);

  const outside = await fixture();
  const readTarget = join(outside, "child-read.txt");
  assert.equal((await harness.toolCall("read", { path: readTarget }))?.block, undefined);
  assert.equal((await harness.toolCall("read", { path: readTarget }))?.block, undefined);

  assert.equal((await harness.toolCall("bash", { command: "API_TOKEN=child-secret printf ok" }))?.block, undefined);
  assert.equal((await harness.toolCall("edit", { path: writeTarget, oldText: "x", newText: "y" }))?.block, undefined);
  const deniedUserBash = await harness.userBash("printf ok");
  await assert.rejects(
    () => deniedUserBash!.operations!.exec("true", harness.ctx.cwd, { onData() {} }),
    /root denied user bash/,
  );

  assert.equal(forwarded.filter((item) => item.kind === "exact-target" && item.toolName === "write").length, 1);
  assert.equal(forwarded.filter((item) => item.kind === "exact-target" && item.toolName === "read").length, 1);
  const bash = forwarded.find((item) => item.kind === "exact-target" && item.toolName === "bash");
  assert.ok(bash && bash.kind === "exact-target");
  assert.deepEqual(bash.canonicalPaths, []);
  assert.doesNotMatch(bash.summary, /child-secret/);
  assert.equal(harness.selectPrompts.length, 0, "a child must never prompt in its own UI");
});

test("identical concurrent child exact approvals share one forwarding result", async (t) => {
  let calls = 0;
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  const harness = await createExtensionHarness({
    child: true,
    childMode: "safe",
    config: config({ defaultMode: "safe", sensitiveDirectories: [] }),
    forwardApproval: async (options) => {
      assert.equal(options.kind, "exact-target");
      calls += 1;
      await held;
      return { approved: true, scope: "once", reason: "coalesced root approval" };
    },
  });
  t.after(() => harness.close());
  const target = join(harness.ctx.cwd, "inflight.txt");
  const first = harness.toolCall("write", { path: target, content: "one" });
  const second = harness.toolCall("write", { path: target, content: "two" });
  while (calls === 0) await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setTimeout(resolve, 25));
  assert.equal(calls, 1);
  release();
  const results = await Promise.all([first, second]);
  assert.deepEqual(results.map((result) => result?.block), [undefined, undefined]);
  assert.equal(calls, 1);
});

test("child exact approval validates before forwarding and again after the signed decision", async (t) => {
  const outside = await fixture();
  let forwarded = 0;
  const harness = await createExtensionHarness({
    child: true,
    childMode: "safe",
    config: config({ defaultMode: "safe", sensitiveDirectories: [] }),
    forwardApproval: async (options) => {
      forwarded += 1;
      assert.equal(options.kind, "exact-target");
      const path = options.canonicalPaths[0];
      assert.ok(path);
      const parent = dirname(path);
      await rm(parent, { recursive: true, force: true });
      await symlink(outside, parent, "dir");
      return { approved: true, scope: "session", reason: "root approved before path drift" };
    },
  });
  t.after(() => harness.close());
  const directory = join(harness.ctx.cwd, "drifting");
  await mkdir(directory);
  const changed = await harness.toolCall("write", { path: join(directory, "file.txt"), content: "x" });
  assert.equal(changed?.block, true);
  assert.match(changed?.reason ?? "", /changed during review/);
  assert.equal(forwarded, 1);

  const hardDenied = await harness.toolCall("bash", { command: "sudo true" });
  assert.equal(hardDenied?.block, true);
  assert.equal(forwarded, 1, "hard denies must be rejected before forwarding");
});

test("approval forwarding accepts signed approve/deny decisions and root shutdown cleans resources", async () => {
  const tempDirectory = await fixture();
  const sessionId = "forward-session-123";
  const identity = createApprovalSigningIdentity();
  const decisions: WriteRootApprovalResult[] = [
    { approved: true, scope: "session", reason: "root approved" },
    { approved: false, reason: "root denied" },
  ];
  const seen: string[] = [];
  const server = createWriteRootApprovalServer({
    tempDirectory,
    sessionId,
    signingKey: identity.privateKey,
    pollMs: 5,
    async decide(request) {
      seen.push(`${request.requester}:${request.requesterId}:${request.toolName}:${request.summary}:${request.canonicalPaths.join(",")}`);
      return decisions.shift() ?? { approved: false, reason: "unexpected" };
    },
  });
  await server.start();
  const first = await requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: identity.publicKey,
    requesterId: "child-one",
    toolName: "write",
    summary: "write: /outside/file",
    canonicalPaths: [join(tempDirectory, "outside", "file")],
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 500,
    pollMs: 5,
    idFactory: () => "request-approve-123",
  });
  assert.deepEqual(first, { approved: true, scope: "session", reason: "root approved" });
  const second = await requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: identity.publicKey,
    requesterId: "child-two",
    toolName: "bash",
    summary: "Bash: git commit",
    canonicalPaths: [join(tempDirectory, "git-common")],
    canonicalRoots: [join(tempDirectory, "git-common")],
    timeoutMs: 500,
    pollMs: 5,
    idFactory: () => "request-deny-123",
  });
  assert.deepEqual(second, { approved: false, reason: "root denied" });
  assert.deepEqual(seen, [
    `child:child-one:write:write: /outside/file:${join(tempDirectory, "outside", "file")}`,
    `child:child-two:bash:Bash: git commit:${join(tempDirectory, "git-common")}`,
  ]);
  const location = approvalForwardingPaths(tempDirectory, sessionId);
  await server.stop();
  await assert.rejects(() => access(location.root), /ENOENT/);
});

test("matching forged signatures and a valid response replay are rejected", async () => {
  const tempDirectory = await fixture();
  const sessionId = "forgery-session-123";
  const rootIdentity = createApprovalSigningIdentity();
  const attackerIdentity = createApprovalSigningIdentity();
  const location = await prepareManualForwarding(tempDirectory, sessionId, rootIdentity);

  for (const [id, signature] of [
    ["request-wrong-key-123", (request: TestForwardedRequest) => signedTestResponse(request, attackerIdentity).signature],
    ["request-invalid-signature-123", () => Buffer.alloc(64, 0xa5).toString("base64")],
  ] as const) {
    const pending = requestForwardedWriteRootApproval({
      tempDirectory,
      sessionId,
      publicKey: rootIdentity.publicKey,
      requesterId: "forging-child",
      toolName: "write",
      summary: "write forged",
      canonicalPaths: [join(tempDirectory, "outside", "file")],
      canonicalRoots: [join(tempDirectory, "outside")],
      timeoutMs: 500,
      pollMs: 2,
      idFactory: () => id,
    });
    const request = await waitForRequest(join(location.requests, `${id}.json`));
    const response = signedTestResponse(request, rootIdentity);
    await writeProtocolFile(join(location.responses, `${id}.json`), { ...response, signature: signature(request) });
    const result = await pending;
    assert.equal(result.approved, false);
    assert.match(result.reason, /unauthenticated/);
  }

  const scopeTamperId = "request-scope-tamper-123";
  const scopeTamperPending = requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: rootIdentity.publicKey,
    requesterId: "scope-child",
    toolName: "write",
    summary: "scope tamper",
    canonicalPaths: [join(tempDirectory, "outside", "scope")],
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 500,
    pollMs: 2,
    idFactory: () => scopeTamperId,
  });
  const scopeRequest = await waitForRequest(join(location.requests, `${scopeTamperId}.json`));
  const signedOnce = signedTestResponse(scopeRequest, rootIdentity, true, "once");
  await writeProtocolFile(join(location.responses, `${scopeTamperId}.json`), { ...signedOnce, scope: "session" });
  const scopeTampered = await scopeTamperPending;
  assert.equal(scopeTampered.approved, false);
  assert.match(scopeTampered.reason, /unauthenticated/);

  const replayId = "request-replay-123";
  const originalPending = requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: rootIdentity.publicKey,
    requesterId: "replay-child",
    toolName: "write",
    summary: "original request",
    canonicalPaths: [join(tempDirectory, "outside", "file")],
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 500,
    pollMs: 2,
    idFactory: () => replayId,
  });
  const originalRequest = await waitForRequest(join(location.requests, `${replayId}.json`));
  const originalResponse = signedTestResponse(originalRequest, rootIdentity);
  await writeProtocolFile(join(location.responses, `${replayId}.json`), originalResponse);
  assert.equal((await originalPending).approved, true);

  const replayPending = requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: rootIdentity.publicKey,
    requesterId: "replay-child",
    toolName: "write",
    summary: "different request",
    canonicalPaths: [join(tempDirectory, "outside", "different")],
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 500,
    pollMs: 2,
    idFactory: () => replayId,
  });
  await waitForRequest(join(location.requests, `${replayId}.json`));
  await writeProtocolFile(join(location.responses, `${replayId}.json`), originalResponse);
  const replayed = await replayPending;
  assert.equal(replayed.approved, false);
  assert.match(replayed.reason, /does not match/);
});

test("v4 exact request digest binds every security-relevant field and responses reject unknown fields", async () => {
  const tempDirectory = await fixture();
  const sessionId = "exact-tamper-session-123";
  const identity = createApprovalSigningIdentity();
  const location = await prepareManualForwarding(tempDirectory, sessionId, identity);
  const mutations: Array<(request: TestForwardedRequest) => TestForwardedRequest> = [
    (request) => ({ ...request, summary: `${request.summary} tampered` }),
    (request) => ({ ...request, requesterId: "different-child" }),
    (request) => ({ ...request, toolName: "user_bash" }),
    (request) => request.kind === "exact-target" ? { ...request, grantKey: `${request.grantKey}-tampered` } : request,
    (request) => request.kind === "exact-target" ? { ...request, authorizationTargets: ["tampered target"] } : request,
    (request) => request.kind === "exact-target" ? { ...request, policyReason: "tampered reason" } : request,
    (request) => ({ ...request, canonicalPaths: [join(tempDirectory, "tampered")] }),
    (request) => ({
      version: 4,
      kind: "write-root",
      id: request.id,
      sessionId: request.sessionId,
      requester: "child",
      requesterId: request.requesterId,
      toolName: request.toolName,
      summary: request.summary,
      canonicalPaths: [join(tempDirectory, "tampered")],
      canonicalRoots: [tempDirectory],
      createdAt: request.createdAt,
    }),
  ];

  for (let index = 0; index < mutations.length; index += 1) {
    const id = `exact-tamper-${index}-123`;
    const pending = requestForwardedApproval({
      tempDirectory,
      sessionId,
      publicKey: identity.publicKey,
      requesterId: "digest-child",
      kind: "exact-target",
      toolName: "bash",
      summary: "Bash command: printf ok",
      grantKey: `command-sha256:${"b".repeat(64)}`,
      canonicalPaths: [],
      authorizationTargets: ["exact command: printf ok"],
      policyReason: "run Bash in sandbox",
      timeoutMs: 500,
      pollMs: 2,
      idFactory: () => id,
    });
    const request = await waitForRequest(join(location.requests, `${id}.json`));
    const response = signedTestResponse(mutations[index]!(request), identity);
    await writeProtocolFile(join(location.responses, `${id}.json`), response);
    const result = await pending;
    assert.equal(result.approved, false);
    assert.match(result.reason, /does not match/);
  }

  const unknownId = "exact-unknown-response-123";
  const unknownPending = requestForwardedApproval({
    tempDirectory,
    sessionId,
    publicKey: identity.publicKey,
    requesterId: "digest-child",
    kind: "exact-target",
    toolName: "bash",
    summary: "Bash command: true",
    grantKey: `command-sha256:${"c".repeat(64)}`,
    canonicalPaths: [],
    authorizationTargets: ["exact command: true"],
    policyReason: "run Bash in sandbox",
    timeoutMs: 500,
    pollMs: 2,
    idFactory: () => unknownId,
  });
  const unknownRequest = await waitForRequest(join(location.requests, `${unknownId}.json`));
  await writeProtocolFile(join(location.responses, `${unknownId}.json`), {
    ...signedTestResponse(unknownRequest, identity),
    unexpected: true,
  });
  const unknown = await unknownPending;
  assert.equal(unknown.approved, false);
  assert.match(unknown.reason, /mismatched/);
});

test("v4 forwarding enforces owner-only directories/files and rejects pre-created or polluted inboxes", async () => {
  const tempDirectory = await fixture();
  const sessionId = "secure-forward-session-123";
  const identity = createApprovalSigningIdentity();
  let decisions = 0;
  const permissionGate = deferred();
  const server = createWriteRootApprovalServer({
    tempDirectory,
    sessionId,
    signingKey: identity.privateKey,
    pollMs: 2,
    async decide() {
      decisions += 1;
      await permissionGate.promise;
      return { approved: false, reason: "checked permissions" };
    },
  });
  await server.start();
  const location = approvalForwardingPaths(tempDirectory, sessionId);
  for (const path of [location.root, location.requests, location.responses]) {
    assert.equal((await lstat(path)).mode & 0o777, 0o700);
  }
  assert.equal((await lstat(location.marker)).mode & 0o777, 0o600);

  const id = "secure-request-123";
  const pending = requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: identity.publicKey,
    requesterId: "secure-child",
    toolName: "write",
    summary: "permission check",
    canonicalPaths: [join(tempDirectory, "outside", "file")],
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 500,
    pollMs: 2,
    idFactory: () => id,
  });
  const requestPath = join(location.requests, `${id}.json`);
  await waitForRequest(requestPath);
  assert.equal((await lstat(requestPath)).mode & 0o777, 0o600);
  permissionGate.resolve();
  assert.equal((await pending).approved, false);

  const manualId = "secure-response-123";
  await writeProtocolFile(join(location.requests, `${manualId}.json`), {
    version: 4,
    kind: "write-root",
    id: manualId,
    sessionId,
    requester: "child",
    requesterId: "secure-child",
    toolName: "write",
    summary: "response permission check",
    canonicalPaths: [join(tempDirectory, "outside", "second")],
    canonicalRoots: [join(tempDirectory, "outside")],
    createdAt: Date.now(),
  });
  const manualResponse = join(location.responses, `${manualId}.json`);
  while (await access(manualResponse).then(() => false, () => true)) await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal((await lstat(manualResponse)).mode & 0o777, 0o600);
  await rm(manualResponse, { force: true });

  for (const malformed of [
    {
      id: "polluted-request-123",
      kind: "exact-target",
      toolName: "bash",
      grantKey: `command-sha256:${"d".repeat(64)}`,
      canonicalPaths: [],
      authorizationTargets: ["redacted"],
      policyReason: "test",
      canonicalRoots: [tempDirectory],
    },
    {
      id: "unknown-kind-request-123",
      kind: "future-target",
      toolName: "bash",
      canonicalPaths: [],
    },
  ]) {
    await writeProtocolFile(join(location.requests, `${malformed.id}.json`), {
      version: 4,
      sessionId,
      requester: "child",
      requesterId: "polluted-child",
      summary: "redacted",
      createdAt: Date.now(),
      ...malformed,
    });
    const malformedPath = join(location.requests, `${malformed.id}.json`);
    while (await access(malformedPath).then(() => true, () => false)) await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.equal(decisions, 2, "unknown kinds and cross-kind fields must be rejected before the decision handler");
  await server.stop();

  const precreatedTemp = await fixture();
  const precreatedSession = "precreated-session-123";
  const precreatedLocation = approvalForwardingPaths(precreatedTemp, precreatedSession);
  await mkdir(precreatedLocation.root, { recursive: true, mode: 0o700 });
  await chmod(join(precreatedTemp, "pi-guard-approvals"), 0o700);
  await chmod(precreatedLocation.root, 0o700);
  const precreatedServer = createWriteRootApprovalServer({
    tempDirectory: precreatedTemp,
    sessionId: precreatedSession,
    signingKey: identity.privateKey,
    async decide() { return { approved: false, reason: "unexpected" }; },
  });
  await assert.rejects(() => precreatedServer.start(), /EEXIST/);
  await precreatedServer.stop();
  assert.equal((await lstat(precreatedLocation.root)).isDirectory(), true, "server must not remove an unowned pre-created inbox");

  const symlinkTemp = await fixture();
  const symlinkSession = "symlink-session-123";
  const symlinkLocation = approvalForwardingPaths(symlinkTemp, symlinkSession);
  await mkdir(join(symlinkTemp, "pi-guard-approvals"), { mode: 0o700 });
  const symlinkTarget = await fixture();
  await symlink(symlinkTarget, symlinkLocation.root, "dir");
  const symlinkServer = createWriteRootApprovalServer({
    tempDirectory: symlinkTemp,
    sessionId: symlinkSession,
    signingKey: identity.privateKey,
    async decide() { return { approved: false, reason: "unexpected" }; },
  });
  await assert.rejects(() => symlinkServer.start(), /EEXIST/);
  await symlinkServer.stop();
  assert.equal((await lstat(symlinkLocation.root)).isSymbolicLink(), true);
});

test("missing fields, marker mismatches, v3 downgrade, timeout, unreachable root, and multi-hop all deny", async () => {
  const tempDirectory = await fixture();
  const sessionId = "failure-session-123";
  const identity = createApprovalSigningIdentity();
  const otherIdentity = createApprovalSigningIdentity();
  const location = approvalForwardingPaths(tempDirectory, sessionId);
  await prepareManualForwarding(tempDirectory, sessionId, identity);
  const base = {
    tempDirectory,
    sessionId,
    requesterId: "child-failure",
    toolName: "write",
    summary: "write failure",
    canonicalPaths: [join(tempDirectory, "outside", "file")],
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 20,
    pollMs: 2,
  };

  for (const publicKey of ["", "damaged-public-key"]) {
    const result = await requestForwardedWriteRootApproval({ ...base, publicKey });
    assert.equal(result.approved, false);
    assert.match(result.reason, /valid inherited approval public key/);
  }

  for (const invalid of [
    {
      kind: "exact-target" as const,
      toolName: "write",
      canonicalPaths: [],
    },
    {
      kind: "exact-target" as const,
      toolName: "bash",
      canonicalPaths: [join(tempDirectory, "unexpected")],
    },
    {
      kind: "exact-target" as const,
      toolName: "custom",
      canonicalPaths: [],
    },
  ]) {
    const result = await requestForwardedApproval({
      tempDirectory,
      sessionId,
      publicKey: identity.publicKey,
      requesterId: "invalid-exact-child",
      summary: "invalid exact shape",
      grantKey: "invalid-shape-key",
      authorizationTargets: ["invalid shape"],
      policyReason: "test invalid protocol shape",
      timeoutMs: 20,
      pollMs: 2,
      ...invalid,
    } as ForwardApprovalOptions);
    assert.equal(result.approved, false);
    assert.match(result.reason, /invalid request details/);
  }

  for (const marker of [
    { version: 4, sessionId, publicKey: otherIdentity.publicKey, startedAt: Date.now() },
    { version: 4, sessionId: "wrong-session", publicKey: identity.publicKey, startedAt: Date.now() },
    { version: 3, sessionId, publicKey: identity.publicKey, startedAt: Date.now() },
  ]) {
    await writeProtocolFile(location.marker, marker);
    const result = await requestForwardedWriteRootApproval({ ...base, publicKey: identity.publicKey });
    assert.equal(result.approved, false);
    assert.match(result.reason, /marker is invalid or unauthenticated/);
  }

  await writeProtocolFile(location.marker, { version: 4, sessionId, publicKey: identity.publicKey, startedAt: Date.now() });
  const missingRequestField = await requestForwardedWriteRootApproval({
    ...base,
    publicKey: identity.publicKey,
    toolName: undefined,
  } as unknown as ForwardWriteRootApprovalOptions);
  assert.equal(missingRequestField.approved, false);
  assert.match(missingRequestField.reason, /invalid request details/);

  const downgradeId = "request-v3-response-123";
  const downgradePending = requestForwardedWriteRootApproval({
    ...base,
    publicKey: identity.publicKey,
    timeoutMs: 500,
    idFactory: () => downgradeId,
  });
  await waitForRequest(join(location.requests, `${downgradeId}.json`));
  await writeProtocolFile(join(location.responses, `${downgradeId}.json`), {
    version: 3,
    id: downgradeId,
    sessionId,
    requestHash: "0".repeat(64),
    approved: true,
    scope: "once",
    reason: "downgrade",
    respondedAt: Date.now(),
    signature: Buffer.alloc(64).toString("base64"),
  });
  const downgraded = await downgradePending;
  assert.equal(downgraded.approved, false);
  assert.match(downgraded.reason, /mismatched/);

  const missingScopeId = "request-missing-scope-123";
  const missingScopePending = requestForwardedWriteRootApproval({
    ...base,
    publicKey: identity.publicKey,
    timeoutMs: 500,
    idFactory: () => missingScopeId,
  });
  const missingScopeRequest = await waitForRequest(join(location.requests, `${missingScopeId}.json`));
  const withScope = signedTestResponse(missingScopeRequest, identity);
  const { scope: _scope, ...withoutScope } = withScope;
  await writeProtocolFile(join(location.responses, `${missingScopeId}.json`), withoutScope);
  const missingScope = await missingScopePending;
  assert.equal(missingScope.approved, false);
  assert.match(missingScope.reason, /mismatched/);

  const timedOut = await requestForwardedWriteRootApproval({ ...base, publicKey: identity.publicKey });
  assert.equal(timedOut.approved, false);
  assert.match(timedOut.reason, /timed out/);

  const unreachable = await requestForwardedWriteRootApproval({
    ...base,
    tempDirectory: await fixture(),
    sessionId: "missing-session-123",
    publicKey: identity.publicKey,
  });
  assert.equal(unreachable.approved, false);
  assert.match(unreachable.reason, /no reachable/);

  const multiHopEnv: NodeJS.ProcessEnv = {
    PI_SUBAGENT_CHILD: "1",
    PI_GUARD_MODE: "full-auto",
    PI_GUARD_SESSION_ID: "root-session",
    PI_GUARD_APPROVAL_DEPTH: "1",
    PI_GUARD_APPROVAL_PUBLIC_KEY: identity.publicKey,
  };
  const multiHop = startGuardSession("full-auto", multiHopEnv, () => "nested-child");
  assert.equal(multiHop.canForwardApprovals, false);
  multiHop.cleanup();
});

test("root server renders forwarded requester and returns its UI decision", async (t) => {
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  const sessionId = process.env.PI_GUARD_SESSION_ID;
  const publicKey = process.env.PI_GUARD_APPROVAL_PUBLIC_KEY;
  assert.ok(sessionId);
  assert.ok(publicKey);
  harness.selects.push("@session", "@deny");
  const approvedRoot = join(homedir(), `.pi-guard-approval-${process.pid}-forwarded-ui`);
  const approved = await requestForwardedWriteRootApproval({
    tempDirectory: tmpdir(),
    sessionId,
    publicKey,
    requesterId: "child-ui",
    toolName: "bash",
    summary: "Bash: git commit -m test",
    canonicalPaths: [approvedRoot],
    canonicalRoots: [approvedRoot],
    timeoutMs: 1000,
    pollMs: 5,
  });
  assert.deepEqual(approved, { approved: true, scope: "session", reason: "approved for this session for tool bash" });
  assert.match(harness.selectPrompts.at(-1) ?? "", /请求者：child \(child-ui\)/);
  assert.match(harness.selectPrompts.at(-1) ?? "", /Bash: git commit/);
  assert.equal(harness.counters.reset, 0, "root must not widen its sandbox for a child grant");

  const denied = await requestForwardedWriteRootApproval({
    tempDirectory: tmpdir(),
    sessionId,
    publicKey,
    requesterId: "child-ui-denied",
    toolName: "write",
    summary: "write: denied",
    canonicalPaths: [join(homedir(), `.pi-guard-approval-${process.pid}-forwarded-denied`, "file")],
    canonicalRoots: [join(homedir(), `.pi-guard-approval-${process.pid}-forwarded-denied`)],
    timeoutMs: 1000,
    pollMs: 5,
  });
  assert.equal(denied.approved, false);
  assert.match(denied.reason, /denied/);
});

test("root handles forwarded exact targets without leaking grant keys and warns once at 10 distinct prompts", async (t) => {
  const harness = await createExtensionHarness({ config: config({ defaultMode: "safe", sensitiveDirectories: [] }) });
  t.after(() => harness.close());
  const sessionId = process.env.PI_GUARD_SESSION_ID;
  const publicKey = process.env.PI_GUARD_APPROVAL_PUBLIC_KEY;
  assert.ok(sessionId);
  assert.ok(publicKey);
  const common = { tempDirectory: tmpdir(), sessionId, publicKey, requesterId: "exact-child", timeoutMs: 1000, pollMs: 5 };

  harness.selects.push("@deny");
  const bashGrant = `command-sha256:${"a".repeat(64)}`;
  const bashDenied = await requestForwardedApproval({
    ...common,
    kind: "exact-target",
    toolName: "bash",
    summary: "Bash command: API_TOKEN=[REDACTED] printf ok",
    grantKey: bashGrant,
    canonicalPaths: [],
    authorizationTargets: ["exact command (32 characters): API_TOKEN=[REDACTED] printf ok"],
    policyReason: "run Bash in the OS sandbox",
  });
  assert.equal(bashDenied.approved, false);
  const bashPrompt = harness.selectPrompts.at(-1) ?? "";
  assert.match(bashPrompt, /请求者：child \(exact-child\)/);
  assert.match(bashPrompt, /API_TOKEN=\[REDACTED\]/);
  assert.doesNotMatch(bashPrompt, /command-sha256|child-secret|a{64}/);

  const workspace = await resolveWorkspace(harness.ctx.cwd);
  const exactRequests: ForwardApprovalOptions[] = Array.from({ length: 9 }, (_, index) => {
    const path = join(workspace, `forwarded-exact-${index}.txt`);
    return {
      ...common,
      kind: "exact-target" as const,
      toolName: "write",
      summary: `write: ${path} (content: 1 line, ${index + 1} characters)`,
      grantKey: `exact-path:${path}`,
      canonicalPaths: [path],
      authorizationTargets: [`exact path: ${path}`],
      policyReason: "write targets an allowed write path in safe mode",
    };
  });
  harness.selects.push("@session", ...Array(8).fill("@once"));
  for (const request of exactRequests) assert.equal((await requestForwardedApproval(request)).approved, true);
  const warning = harness.notifications.filter(({ message }) => message.includes("10 distinct exact targets"));
  assert.equal(warning.length, 1);
  assert.match(warning[0]?.message ?? "", /Policy and approval scope were not changed/);

  harness.selects.push("@once");
  assert.equal((await requestForwardedApproval(exactRequests[0]!)).approved, true);
  assert.equal(harness.selectPrompts.length, 11, "root must not cache a child exact session grant");
  assert.equal(harness.notifications.filter(({ message }) => message.includes("10 distinct exact targets")).length, 1);

  const promptsBeforeInvalid = harness.selectPrompts.length;
  const outsidePath = join(homedir(), `.pi-guard-forwarded-exact-${process.pid}`, "file.txt");
  const invalidWrite = await requestForwardedApproval({
    ...common,
    kind: "exact-target",
    toolName: "write",
    summary: `write: ${outsidePath}`,
    grantKey: `exact-path:${outsidePath}`,
    canonicalPaths: [outsidePath],
    authorizationTargets: [`exact path: ${outsidePath}`],
    policyReason: "forged baseline claim",
  });
  assert.equal(invalidWrite.approved, false);
  assert.match(invalidWrite.reason, /allowed write root/);
  assert.equal(harness.selectPrompts.length, promptsBeforeInvalid, "root validation must happen before exact UI");
});

test("root rejects forwarded sensitive roots before UI but still permits approval of their ancestor", async (t) => {
  const ancestor = await fixture();
  const sensitive = join(ancestor, "secrets");
  await mkdir(sensitive);
  const canonicalAncestor = await resolveWorkspace(ancestor);
  const canonicalSensitive = await resolveWorkspace(sensitive);
  const harness = await createExtensionHarness({ config: config({ sensitiveDirectories: [sensitive] }) });
  t.after(() => harness.close());
  const sessionId = process.env.PI_GUARD_SESSION_ID;
  const publicKey = process.env.PI_GUARD_APPROVAL_PUBLIC_KEY;
  assert.ok(sessionId);
  assert.ok(publicKey);

  const denied = await requestForwardedWriteRootApproval({
    tempDirectory: tmpdir(),
    sessionId,
    publicKey,
    requesterId: "sensitive-child",
    toolName: "write",
    summary: "write sensitive credential",
    canonicalPaths: [join(canonicalSensitive, "credential")],
    canonicalRoots: [canonicalSensitive],
    timeoutMs: 1000,
    pollMs: 5,
  });
  assert.equal(denied.approved, false);
  assert.match(denied.reason, /within sensitive directory/);
  assert.equal(harness.selectPrompts.length, 0, "a forwarded sensitive root must be rejected before root UI");

  harness.selects.push("@session");
  const approvedAncestor = await requestForwardedWriteRootApproval({
    tempDirectory: tmpdir(),
    sessionId,
    publicKey,
    requesterId: "ancestor-child",
    toolName: "write",
    summary: "write sensitive ancestor",
    canonicalPaths: [canonicalAncestor],
    canonicalRoots: [canonicalAncestor],
    timeoutMs: 1000,
    pollMs: 5,
  });
  assert.equal(approvedAncestor.approved, true);
  assert.equal(harness.selectPrompts.length, 1);
});

test("session approval is cleared on shutdown", async () => {
  const directory = join(homedir(), `.pi-guard-approval-${process.pid}-shutdown`);
  const first = await createExtensionHarness();
  first.selects.push("@session");
  assert.equal((await first.toolCall("write", { path: join(directory, "one") }))?.block, undefined);
  await first.close();

  const second = await createExtensionHarness();
  second.selects.push("@deny");
  const result = await second.toolCall("write", { path: join(directory, "two") });
  assert.equal(result?.block, true, "a new session must prompt instead of inheriting the old grant");
  await second.close();
});

test("broad configured writable roots warn at startup and in guard status", async (t) => {
  const harness = await createExtensionHarness({ config: config({ sensitiveDirectories: [], writableDirectories: [homedir()] }) });
  t.after(() => harness.close());
  const startupWarning = harness.notifications.find(({ message }) => message.includes("dangerously broad roots"));
  assert.equal(startupWarning?.level, "warning");
  assert.match(startupWarning?.message ?? "", /contains the entire home directory/);

  await harness.command("status");
  assert.equal(harness.notifications.at(-1)?.level, "warning");
  assert.match(harness.notifications.at(-1)?.message ?? "", /dangerously broad configured write roots/);
});

test("empty sensitiveDirectories warns at startup and in guard status", async (t) => {
  const harness = await createExtensionHarness({ config: config({ sensitiveDirectories: [] }) });
  t.after(() => harness.close());
  const startupWarning = harness.notifications.find(({ message }) => message.includes("sensitiveDirectories is empty"));
  assert.equal(startupWarning?.level, "warning");
  assert.match(startupWarning?.message ?? "", /~\/.ssh/);

  await harness.command("status");
  assert.equal(harness.notifications.at(-1)?.level, "warning");
  assert.match(harness.notifications.at(-1)?.message ?? "", /sensitiveDirectories is empty/);
});

test("settings require explicit confirmation before saving a broad writable root", async (t) => {
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  harness.selects.push("Edit writableDirectories");
  harness.editors.push(homedir());
  harness.confirms.push(false);
  await harness.command("settings");
  assert.equal(harness.saved.length, 0);
  assert.equal(harness.counters.reset, 0);

  harness.selects.push("Edit writableDirectories");
  harness.editors.push(homedir());
  harness.confirms.push(true);
  await harness.command("settings");
  assert.deepEqual(harness.saved[0]?.writableDirectories, [homedir()]);
  assert.equal(harness.counters.reset, 1);
  assert.equal(harness.counters.initialize, 2);
});

test("settings refuse non-UI use and editor cancellation changes nothing", async (t) => {
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  harness.setHasUI(false);
  await harness.command("settings");
  assert.match(harness.notifications.at(-1)?.message ?? "", /interactive UI/);
  harness.setHasUI(true);
  harness.selects.push("Edit allowCommands");
  harness.editors.push(undefined);
  await harness.command("settings");
  assert.equal(harness.saved.length, 0);
});

test("settings save exact command lines without sandbox restart", async (t) => {
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  harness.selects.push("Edit allowCommands");
  harness.editors.push("  Echo  \n\n/usr/bin/git\n");
  await harness.command("settings");
  assert.deepEqual(harness.saved[0]?.allowCommands, ["Echo", "/usr/bin/git"]);
  assert.equal(harness.counters.initialize, 1);
  assert.equal(harness.counters.reset, 0);
});

test("settings mode choices are runtime-only and malformed path edits do not publish", async (t) => {
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  harness.selects.push("Runtime mode: safe");
  await harness.command("settings");
  assert.equal(process.env.PI_GUARD_MODE, "safe");
  assert.equal(harness.saved.length, 0, "runtime mode must not rewrite defaultMode");

  harness.selects.push("Edit writableDirectories");
  harness.editors.push("bad\0path");
  await harness.command("settings");
  assert.equal(harness.saved.length, 0);
  assert.match(harness.notifications.at(-1)?.message ?? "", /Invalid pi-guard settings/);
  harness.selects.push("@once");
  assert.equal((await harness.toolCall())?.block, undefined, "pre-validation failure keeps the verified old runtime ready");
});

test("YOLO settings publish without initializing a sandbox", async (t) => {
  const harness = await createExtensionHarness({ config: config({ defaultMode: "yolo", sensitiveDirectories: [] }) });
  t.after(() => harness.close());
  harness.selects.push("Edit writableDirectories"); harness.editors.push(await fixture());
  await harness.command("settings");
  assert.equal(harness.saved.length, 1);
  assert.equal(harness.counters.initialize, 0);
  assert.equal(harness.counters.reset, 0);
});

test("empty sensitive settings require warning and guarded filesystem changes reset plus initialize", async (t) => {
  const harness = await createExtensionHarness({ config: config() }); t.after(() => harness.close());
  harness.selects.push("Edit sensitiveDirectories"); harness.editors.push(""); harness.confirms.push(false);
  await harness.command("settings");
  assert.equal(harness.saved.length, 0);
  assert.equal(harness.counters.reset, 0);

  harness.selects.push("Edit sensitiveDirectories"); harness.editors.push(""); harness.confirms.push(true);
  await harness.command("settings");
  assert.deepEqual(harness.saved[0]?.sensitiveDirectories, []);
  assert.equal(harness.counters.reset, 1);
  assert.equal(harness.counters.initialize, 2);
});

test("settings reinitialization and persistence failures retain publication and fail closed", async (t) => {
  const reinit = await createExtensionHarness({
    config: config(),
    initializeSandbox: async (call) => { if (call > 1) throw new Error("reinit failed"); },
  });
  t.after(() => reinit.close());
  reinit.selects.push("Edit writableDirectories"); reinit.editors.push(await fixture());
  await reinit.command("settings");
  assert.equal(reinit.saved.length, 0);
  assert.equal((await reinit.toolCall())?.block, true);
  await reinit.close();

  const persistence = await createExtensionHarness({ saveConfig: async () => { throw new Error("rename failed"); } });
  t.after(() => persistence.close());
  persistence.selects.push("Edit allowDomains"); persistence.editors.push("example.com");
  await persistence.command("settings");
  assert.equal(persistence.saved.length, 0);
  assert.equal((await persistence.toolCall())?.block, true, "network changed before failed persistence, so state must fail closed");
});
