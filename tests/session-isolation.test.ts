import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { createPiGuardExtension } from "../extensions/pi-guard.ts";
import { createDefaultConfig } from "../src/config.ts";
import { prepareGuardPaths, resolveWorkspace } from "../src/paths.ts";
import { createEmptySubagentCoverageReport } from "../src/subagent-audit.ts";

type Handler = (...args: any[]) => any;

test("two Root sessions in one extension instance keep mode, tool routing, and sandbox lifecycle isolated", async (t) => {
  const previousChild = process.env.PI_SUBAGENT_CHILD;
  const previousRequired = process.env.PI_GUARD_REQUIRED;
  delete process.env.PI_SUBAGENT_CHILD;
  delete process.env.PI_GUARD_REQUIRED;
  t.after(() => {
    if (previousChild === undefined) delete process.env.PI_SUBAGENT_CHILD; else process.env.PI_SUBAGENT_CHILD = previousChild;
    if (previousRequired === undefined) delete process.env.PI_GUARD_REQUIRED; else process.env.PI_GUARD_REQUIRED = previousRequired;
  });

  const workspaceA = await mkdtemp(join(tmpdir(), "pi-guard-session-a-"));
  const workspaceB = await mkdtemp(join(tmpdir(), "pi-guard-session-b-"));
  t.after(() => Promise.all([rm(workspaceA, { recursive: true, force: true }), rm(workspaceB, { recursive: true, force: true })]));

  const handlers = new Map<string, Handler>();
  let guardCommand: Handler | undefined;
  const initialized: string[] = [];
  const reset: string[] = [];
  const routes = new Set<string>();
  const config = { ...createDefaultConfig(), defaultMode: "full-auto" as const, sensitiveDirectories: [] };
  const extensionDigest = "a".repeat(64);

  const pi = {
    registerFlag() {},
    getFlag() { return false; },
    registerTool() {},
    registerShortcut() {},
    on(name: string, handler: Handler) { handlers.set(name, handler); },
    registerCommand(_name: string, command: { handler: Handler }) { guardCommand = command.handler; },
  };

  createPiGuardExtension({
    loadConfig: async () => structuredClone(config),
    saveConfig: async () => {},
    resolveWorkspace,
    preparePaths: (workspace, candidate) => prepareGuardPaths(
      workspace,
      candidate.sensitiveDirectories,
      candidate.writableDirectories,
      undefined,
      undefined,
      candidate.readOnlyDirectories,
      candidate.protectWorkspaceMetadata,
    ),
    detectExternalGitMetadataRoot: async () => undefined,
    initializeParser: async () => {},
    initializeSandbox: async (_paths, _network, sessionId) => { assert.ok(sessionId); initialized.push(sessionId); },
    updateSandboxNetwork: async () => {},
    resetSandbox: async (sessionId) => { assert.ok(sessionId); reset.push(sessionId); },
    createSandboxedBashOperations: () => ({ async exec() { return { exitCode: 0 }; } }),
    createDeniedBashOperations: (reason) => ({ async exec() { throw new Error(reason); } }),
    createApprovalServer: () => ({ async start() {}, async stop() {} }) as any,
    requestForwardedApproval: async () => ({ approved: false, reason: "not used" }),
    auditSubagents: async () => createEmptySubagentCoverageReport(),
    hashFile: async () => extensionDigest,
    loadPolicySnapshot: async () => { throw new Error("not a child"); },
    createPolicyPublisher: async (input) => {
      let currentPath = join(input.tempDirectory, "pi-guard-session-isolation-policy", `${input.sessionId}.json`);
      return {
        get path() { return currentPath; },
        async publish({ generation, mode, config: publishedConfig }) {
          const policyDigest = createHash("sha256").update(`${input.sessionId}:${generation}:${mode}`).digest("hex");
          currentPath = join(input.tempDirectory, "pi-guard-session-isolation-policy", `${input.sessionId}-${generation}-${policyDigest}.json`);
          return {
            version: 1 as const,
            sessionId: input.sessionId,
            generation,
            mode,
            config: publishedConfig,
            rootWorkspace: input.rootWorkspace,
            extensionDigest,
            issuedAt: Date.now(),
            policyDigest,
            signature: "test",
          };
        },
        async cleanup() {},
      };
    },
    installChildLauncher: async (input) => {
      assert.ok(input.parentSessionId);
      routes.add(input.parentSessionId);
      return {
        wrapperPath: "/test/pi-guard-child.mjs",
        extensionPath: "/test/pi-guard.ts",
        extensionDigest,
        parentSessionId: input.parentSessionId,
        updatePolicy() {},
        isOwned: () => routes.has(input.parentSessionId!),
        cleanup() { routes.delete(input.parentSessionId!); },
      };
    },
    writeReadyAttestation: async () => {},
  })(pi as unknown as ExtensionAPI);

  const noticesA: string[] = [];
  const noticesB: string[] = [];
  const context = (id: string, cwd: string, notices: string[]): ExtensionContext => ({
    cwd,
    hasUI: true,
    sessionManager: { getSessionId: () => id },
    ui: {
      theme: { fg: (_color: string, value: string) => value },
      setStatus() {},
      notify(message: string) { notices.push(message); },
      confirm: async () => true,
      select: async () => undefined,
      editor: async () => undefined,
    },
    shutdown() {},
  } as unknown as ExtensionContext);
  const ctxA = context("pi-root-a", workspaceA, noticesA);
  const ctxB = context("pi-root-b", workspaceB, noticesB);

  await Promise.all([
    handlers.get("session_start")!({}, ctxA),
    handlers.get("session_start")!({}, ctxB),
  ]);
  assert.equal(initialized.length, 2);
  assert.equal(new Set(initialized).size, 2, "each Root must own a distinct sandbox worker id");
  assert.deepEqual(routes, new Set(["pi-root-a", "pi-root-b"]));

  assert.ok(guardCommand);
  await guardCommand!("yolo", ctxA);
  assert.equal(reset.length, 1);
  const aSandboxId = reset[0]!;
  assert.ok(initialized.includes(aSandboxId));

  await guardCommand!("status", ctxB);
  assert.match(noticesB.at(-1) ?? "", /pi-guard mode: full-auto/);
  const decisionB = await handlers.get("tool_call")!({ toolCallId: "b-write", toolName: "write", input: { path: "inside.txt" } }, ctxB);
  assert.equal(decisionB?.block, undefined, "B remains usable while A is YOLO");

  await handlers.get("session_shutdown")!({}, ctxA);
  assert.deepEqual(routes, new Set(["pi-root-b"]));
  assert.equal(reset.length, 1, "YOLO A shutdown must not reset B's sandbox");

  const afterShutdownB = await handlers.get("tool_call")!({ toolCallId: "b-write-2", toolName: "write", input: { path: "still-inside.txt" } }, ctxB);
  assert.equal(afterShutdownB?.block, undefined);
  await handlers.get("session_shutdown")!({}, ctxB);
  assert.equal(reset.length, 2);
  assert.equal(reset[1], initialized.find((id) => id !== aSandboxId));
});
