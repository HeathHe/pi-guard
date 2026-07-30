import assert from "node:assert/strict";
import { createHash, sign } from "node:crypto";
import { EventEmitter } from "node:events";
import { access, mkdtemp, mkdir, readFile, readdir, symlink, writeFile } from "node:fs/promises";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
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
  requestForwardedWriteRootApproval,
  type ApprovalSigningIdentity,
  type ForwardApprovalOptions,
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
} from "../src/paths.ts";
import { decideBash, decideTool, type RuntimePolicy } from "../src/policy.ts";
import { createDeniedBashOperations, sandboxConfig } from "../src/sandbox.ts";
import { startGuardSession } from "../src/session.ts";

const fixture = async () => mkdtemp(join(tmpdir(), "pi-guard-test-"));
const config = (overrides: Partial<GuardConfig> = {}): GuardConfig => ({ ...createDefaultConfig(), ...overrides });

type TestForwardedRequest = {
  version: 2;
  id: string;
  sessionId: string;
  requester: "child";
  requesterId: string;
  summary: string;
  canonicalRoots: string[];
  createdAt: number;
};

type TestUnsignedForwardedResponse = {
  version: 2;
  id: string;
  sessionId: string;
  requestHash: string;
  approved: boolean;
  reason: string;
  respondedAt: number;
};

function testRequestDigest(request: TestForwardedRequest): string {
  return createHash("sha256").update(JSON.stringify([
    request.version,
    request.id,
    request.sessionId,
    request.requester,
    request.requesterId,
    request.summary,
    request.canonicalRoots,
    request.createdAt,
  ])).digest("hex");
}

function testResponsePayload(response: TestUnsignedForwardedResponse): Buffer {
  return Buffer.from(JSON.stringify([
    response.version,
    response.id,
    response.sessionId,
    response.requestHash,
    response.approved,
    response.reason,
    response.respondedAt,
  ]), "utf8");
}

function signedTestResponse(request: TestForwardedRequest, identity: ApprovalSigningIdentity, approved = true) {
  const unsigned: TestUnsignedForwardedResponse = {
    version: 2,
    id: request.id,
    sessionId: request.sessionId,
    requestHash: testRequestDigest(request),
    approved,
    reason: approved ? "signed approval" : "signed denial",
    respondedAt: Date.now(),
  };
  return { ...unsigned, signature: sign(null, testResponsePayload(unsigned), identity.privateKey).toString("base64") };
}

async function waitForRequest(path: string): Promise<TestForwardedRequest> {
  while (await access(path).then(() => false, () => true)) await new Promise((resolve) => setImmediate(resolve));
  return JSON.parse(await readFile(path, "utf8")) as TestForwardedRequest;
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
    process.env.PI_GUARD_MODE = "full-auto";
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
  const editors: Array<string | undefined> = [];
  const confirms: boolean[] = [];
  const saved: GuardConfig[] = [];
  const counters = { initialize: 0, reset: 0, updateNetwork: 0, parser: 0 };
  let hasUI = true;

  const ui = {
    theme: { fg: (_color: string, text: string) => text },
    setStatus: (_key: string, value: string) => { statuses.push(value); },
    notify: (message: string, level: string) => { notifications.push({ message, level }); },
    select: async (title: string) => { selectPrompts.push(title); return selects.shift(); },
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
    registerTool() {},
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
    requestForwardedApproval: options.forwardApproval ?? requestForwardedWriteRootApproval,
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
  })(fakePi as unknown as ExtensionAPI);

  await handlers.get("session_start")?.({}, ctx);
  let closed = false;
  return {
    ctx,
    notifications,
    statuses,
    selects,
    selectPrompts,
    editors,
    confirms,
    saved,
    counters,
    setHasUI(value: boolean) { hasUI = value; },
    command(action: string) {
      assert.ok(commandHandler);
      return commandHandler(action, ctx);
    },
    shortcut() {
      assert.ok(shortcutHandler);
      return shortcutHandler(ctx);
    },
    toolCall(toolName = "write", input: Record<string, unknown> = { path: "a" }) {
      const handler = handlers.get("tool_call");
      assert.ok(handler);
      return handler({ toolName, input }, ctx);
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

test("guard status reports the current session-approved write roots", async (t) => {
  const directory = join(homedir(), `.pi-guard-approval-${process.pid}-status`);
  const harness = await createExtensionHarness(); t.after(() => harness.close());

  await harness.command("status");
  assert.match(harness.notifications.at(-1)?.message ?? "", /session-approved write roots: none/);

  harness.selects.push("允许该目录在本 session 使用");
  assert.equal((await harness.toolCall("write", { path: join(directory, "file") }))?.block, undefined);
  await harness.command("status");
  const status = harness.notifications.at(-1)?.message ?? "";
  assert.match(status, /session-approved write roots:/);
  assert.ok(status.includes(`- ${JSON.stringify(directory)}`));
});

test("root approves a canonical write directory once, reinitializes sandbox, and never persists the grant", async (t) => {
  const directory = join(homedir(), `.pi-guard-approval-${process.pid}-approve`);
  const sensitive = join(directory, "sensitive");
  const harness = await createExtensionHarness({ config: config({ sensitiveDirectories: [sensitive] }) }); t.after(() => harness.close());
  harness.selects.push("允许该目录在本 session 使用");
  const first = await harness.toolCall("write", { path: join(directory, "one.txt") });
  assert.equal(first?.block, undefined);
  assert.equal(harness.counters.reset, 1);
  assert.equal(harness.counters.initialize, 2);
  assert.equal(harness.saved.length, 0, "session approval must not be persisted");
  assert.match(harness.selectPrompts.at(-1) ?? "", /Requester: root/);
  assert.match(harness.selectPrompts.at(-1) ?? "", new RegExp(directory.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(harness.selectPrompts.at(-1) ?? "", /only to this pi-guard session/);

  const promptCount = harness.selectPrompts.length;
  const second = await harness.toolCall("edit", { path: join(directory, "two.txt") });
  assert.equal(second?.block, undefined);
  assert.equal(harness.selectPrompts.length, promptCount, "an approved root must not prompt again");
  assert.equal(harness.counters.reset, 1, "a duplicate session grant must not restart the sandbox");

  const sensitiveWrite = await harness.toolCall("write", { path: join(sensitive, "credential") });
  assert.equal(sensitiveWrite?.block, true, "an approved ancestor must not override a sensitive write denial");
  assert.match(sensitiveWrite?.reason ?? "", /sensitive write path/);
  assert.equal(harness.selectPrompts.length, promptCount, "sensitive writes must not be approval candidates");
  assert.equal(harness.counters.reset, 1);
});

test("root denial and missing UI reject write-root approval without touching sandbox", async (t) => {
  const denied = await createExtensionHarness(); t.after(() => denied.close());
  denied.selects.push("拒绝");
  const deniedResult = await denied.toolCall("write", { path: join(homedir(), `.pi-guard-approval-${process.pid}-deny`, "file") });
  assert.equal(deniedResult?.block, true);
  assert.match(deniedResult?.reason ?? "", /denied/);
  assert.equal(denied.counters.reset, 0);
  await denied.close();

  const headless = await createExtensionHarness(); t.after(() => headless.close());
  headless.setHasUI(false);
  const headlessResult = await headless.toolCall("write", { path: join(homedir(), `.pi-guard-approval-${process.pid}-headless`, "file") });
  assert.equal(headlessResult?.block, true);
  assert.match(headlessResult?.reason ?? "", /interactive root UI/);
  assert.equal(headless.counters.reset, 0);
});

test("approved-root sandbox reinitialization is serialized and any failure remains fail-closed", async (t) => {
  const pending = deferred();
  const serial = await createExtensionHarness({ initializeSandbox: async (call) => { if (call === 2) await pending.promise; } });
  t.after(() => serial.close());
  serial.selects.push("允许该目录在本 session 使用");
  const granting = serial.toolCall("write", { path: join(homedir(), `.pi-guard-approval-${process.pid}-serial`, "file") });
  while (serial.counters.initialize < 2) await new Promise((resolve) => setImmediate(resolve));
  const concurrent = await serial.toolCall("write", { path: "inside.txt" });
  assert.equal(concurrent?.block, true);
  assert.match(concurrent?.reason ?? "", /fail-closed/);
  pending.resolve();
  assert.equal((await granting)?.block, undefined);
  await serial.close();

  const failing = await createExtensionHarness({ initializeSandbox: async (call) => { if (call === 2) throw new Error("approval reinit failed"); } });
  t.after(() => failing.close());
  failing.selects.push("允许该目录在本 session 使用");
  const result = await failing.toolCall("write", { path: join(homedir(), `.pi-guard-approval-${process.pid}-failure`, "file") });
  assert.equal(result?.block, true);
  assert.match(result?.reason ?? "", /reinitialization failed closed/);
  assert.equal((await failing.toolCall("write", { path: "inside.txt" }))?.block, true);
});

test("hard-deny Bash never reaches write-root approval UI", async (t) => {
  const harness = await createExtensionHarness(); t.after(() => harness.close());
  const result = await harness.toolCall("bash", { command: `sudo touch ${join(homedir(), `.pi-guard-approval-${process.pid}-hard-deny`)}` });
  assert.equal(result?.block, true);
  assert.match(result?.reason ?? "", /hard-deny/);
  assert.equal(harness.selectPrompts.length, 0);
  assert.equal(harness.counters.reset, 0);
});

test("direct child approval uses root forwarding result and only reinitializes the child sandbox", async (t) => {
  let forwarded: ForwardApprovalOptions | undefined;
  const approved = await createExtensionHarness({
    child: true,
    forwardApproval: async (options) => {
      forwarded = options;
      return { approved: true, reason: "approved by root" };
    },
  });
  t.after(() => approved.close());
  const directory = join(homedir(), `.pi-guard-approval-${process.pid}-child`);
  assert.equal((await approved.toolCall("write", { path: join(directory, "file") }))?.block, undefined);
  assert.equal(forwarded?.sessionId, "inherited-session");
  assert.equal(forwarded?.publicKey, process.env.PI_GUARD_APPROVAL_PUBLIC_KEY);
  assert.deepEqual(forwarded?.canonicalRoots, [directory]);
  assert.equal(approved.selectPrompts.length, 0, "a child must not decide its own approval");
  assert.equal(approved.counters.reset, 1);
  assert.equal(approved.counters.initialize, 2);
  await approved.close();

  const denied = await createExtensionHarness({ child: true, forwardApproval: async () => ({ approved: false, reason: "root denied child request" }) });
  t.after(() => denied.close());
  const deniedResult = await denied.toolCall("write", { path: join(homedir(), `.pi-guard-approval-${process.pid}-child-deny`, "file") });
  assert.equal(deniedResult?.block, true);
  assert.match(deniedResult?.reason ?? "", /root denied/);
  assert.equal(denied.counters.reset, 0);
});

test("approval forwarding accepts signed approve/deny decisions and root shutdown cleans resources", async () => {
  const tempDirectory = await fixture();
  const sessionId = "forward-session-123";
  const identity = createApprovalSigningIdentity();
  const decisions = [
    { approved: true, reason: "root approved" },
    { approved: false, reason: "root denied" },
  ];
  const seen: string[] = [];
  const server = createWriteRootApprovalServer({
    tempDirectory,
    sessionId,
    signingKey: identity.privateKey,
    pollMs: 5,
    async decide(request) {
      seen.push(`${request.requester}:${request.requesterId}:${request.summary}`);
      return decisions.shift() ?? { approved: false, reason: "unexpected" };
    },
  });
  await server.start();
  const first = await requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: identity.publicKey,
    requesterId: "child-one",
    summary: "write: /outside/file",
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 500,
    pollMs: 5,
    idFactory: () => "request-approve-123",
  });
  assert.deepEqual(first, { approved: true, reason: "root approved" });
  const second = await requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: identity.publicKey,
    requesterId: "child-two",
    summary: "Bash: git commit",
    canonicalRoots: [join(tempDirectory, "git-common")],
    timeoutMs: 500,
    pollMs: 5,
    idFactory: () => "request-deny-123",
  });
  assert.deepEqual(second, { approved: false, reason: "root denied" });
  assert.deepEqual(seen, ["child:child-one:write: /outside/file", "child:child-two:Bash: git commit"]);
  const location = approvalForwardingPaths(tempDirectory, sessionId);
  await server.stop();
  await assert.rejects(() => access(location.root), /ENOENT/);
});

test("matching forged signatures and a valid response replay are rejected", async () => {
  const tempDirectory = await fixture();
  const sessionId = "forgery-session-123";
  const rootIdentity = createApprovalSigningIdentity();
  const attackerIdentity = createApprovalSigningIdentity();
  const location = approvalForwardingPaths(tempDirectory, sessionId);
  await mkdir(location.requests, { recursive: true });
  await mkdir(location.responses, { recursive: true });
  await writeFile(location.marker, JSON.stringify({ version: 2, sessionId, publicKey: rootIdentity.publicKey }));

  for (const [id, signature] of [
    ["request-wrong-key-123", (request: TestForwardedRequest) => signedTestResponse(request, attackerIdentity).signature],
    ["request-invalid-signature-123", () => Buffer.alloc(64, 0xa5).toString("base64")],
  ] as const) {
    const pending = requestForwardedWriteRootApproval({
      tempDirectory,
      sessionId,
      publicKey: rootIdentity.publicKey,
      requesterId: "forging-child",
      summary: "write forged",
      canonicalRoots: [join(tempDirectory, "outside")],
      timeoutMs: 500,
      pollMs: 2,
      idFactory: () => id,
    });
    const request = await waitForRequest(join(location.requests, `${id}.json`));
    const response = signedTestResponse(request, rootIdentity);
    await writeFile(join(location.responses, `${id}.json`), JSON.stringify({ ...response, signature: signature(request) }));
    const result = await pending;
    assert.equal(result.approved, false);
    assert.match(result.reason, /unauthenticated/);
  }

  const replayId = "request-replay-123";
  const originalPending = requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: rootIdentity.publicKey,
    requesterId: "replay-child",
    summary: "original request",
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 500,
    pollMs: 2,
    idFactory: () => replayId,
  });
  const originalRequest = await waitForRequest(join(location.requests, `${replayId}.json`));
  const originalResponse = signedTestResponse(originalRequest, rootIdentity);
  await writeFile(join(location.responses, `${replayId}.json`), JSON.stringify(originalResponse));
  assert.equal((await originalPending).approved, true);

  const replayPending = requestForwardedWriteRootApproval({
    tempDirectory,
    sessionId,
    publicKey: rootIdentity.publicKey,
    requesterId: "replay-child",
    summary: "different request",
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 500,
    pollMs: 2,
    idFactory: () => replayId,
  });
  await waitForRequest(join(location.requests, `${replayId}.json`));
  await writeFile(join(location.responses, `${replayId}.json`), JSON.stringify(originalResponse));
  const replayed = await replayPending;
  assert.equal(replayed.approved, false);
  assert.match(replayed.reason, /does not match/);
});

test("missing keys, marker mismatches, v1 downgrade, timeout, unreachable root, and multi-hop all deny", async () => {
  const tempDirectory = await fixture();
  const sessionId = "failure-session-123";
  const identity = createApprovalSigningIdentity();
  const otherIdentity = createApprovalSigningIdentity();
  const location = approvalForwardingPaths(tempDirectory, sessionId);
  await mkdir(location.requests, { recursive: true });
  await mkdir(location.responses, { recursive: true });
  const base = {
    tempDirectory,
    sessionId,
    requesterId: "child-failure",
    summary: "write failure",
    canonicalRoots: [join(tempDirectory, "outside")],
    timeoutMs: 20,
    pollMs: 2,
  };

  for (const publicKey of ["", "damaged-public-key"]) {
    const result = await requestForwardedWriteRootApproval({ ...base, publicKey });
    assert.equal(result.approved, false);
    assert.match(result.reason, /valid inherited approval public key/);
  }

  for (const marker of [
    { version: 2, sessionId, publicKey: otherIdentity.publicKey },
    { version: 2, sessionId: "wrong-session", publicKey: identity.publicKey },
    { version: 1, sessionId, publicKey: identity.publicKey },
  ]) {
    await writeFile(location.marker, JSON.stringify(marker));
    const result = await requestForwardedWriteRootApproval({ ...base, publicKey: identity.publicKey });
    assert.equal(result.approved, false);
    assert.match(result.reason, /marker is invalid or unauthenticated/);
  }

  await writeFile(location.marker, JSON.stringify({ version: 2, sessionId, publicKey: identity.publicKey }));
  const downgradeId = "request-v1-response-123";
  const downgradePending = requestForwardedWriteRootApproval({
    ...base,
    publicKey: identity.publicKey,
    timeoutMs: 500,
    idFactory: () => downgradeId,
  });
  await waitForRequest(join(location.requests, `${downgradeId}.json`));
  await writeFile(join(location.responses, `${downgradeId}.json`), JSON.stringify({
    version: 1,
    id: downgradeId,
    sessionId,
    requestHash: "0".repeat(64),
    approved: true,
    reason: "downgrade",
    respondedAt: Date.now(),
    signature: Buffer.alloc(64).toString("base64"),
  }));
  const downgraded = await downgradePending;
  assert.equal(downgraded.approved, false);
  assert.match(downgraded.reason, /mismatched/);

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
  harness.selects.push("允许该目录在本 session 使用", "拒绝");
  const approved = await requestForwardedWriteRootApproval({
    tempDirectory: tmpdir(),
    sessionId,
    publicKey,
    requesterId: "child-ui",
    summary: "Bash: git commit -m test",
    canonicalRoots: [join(homedir(), `.pi-guard-approval-${process.pid}-forwarded-ui`)],
    timeoutMs: 1000,
    pollMs: 5,
  });
  assert.equal(approved.approved, true);
  assert.match(harness.selectPrompts.at(-1) ?? "", /Requester: child \(child-ui\)/);
  assert.match(harness.selectPrompts.at(-1) ?? "", /Bash: git commit/);
  assert.equal(harness.counters.reset, 0, "root must not widen its sandbox for a child grant");

  const denied = await requestForwardedWriteRootApproval({
    tempDirectory: tmpdir(),
    sessionId,
    publicKey,
    requesterId: "child-ui-denied",
    summary: "write: denied",
    canonicalRoots: [join(homedir(), `.pi-guard-approval-${process.pid}-forwarded-denied`)],
    timeoutMs: 1000,
    pollMs: 5,
  });
  assert.equal(denied.approved, false);
  assert.match(denied.reason, /denied/);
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
    summary: "write sensitive credential",
    canonicalRoots: [join(canonicalSensitive, "credential")],
    timeoutMs: 1000,
    pollMs: 5,
  });
  assert.equal(denied.approved, false);
  assert.match(denied.reason, /within sensitive directory/);
  assert.equal(harness.selectPrompts.length, 0, "a forwarded sensitive root must be rejected before root UI");

  harness.selects.push("允许该目录在本 session 使用");
  const approvedAncestor = await requestForwardedWriteRootApproval({
    tempDirectory: tmpdir(),
    sessionId,
    publicKey,
    requesterId: "ancestor-child",
    summary: "write sensitive ancestor",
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
  first.selects.push("允许该目录在本 session 使用");
  assert.equal((await first.toolCall("write", { path: join(directory, "one") }))?.block, undefined);
  await first.close();

  const second = await createExtensionHarness();
  second.selects.push("拒绝");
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
