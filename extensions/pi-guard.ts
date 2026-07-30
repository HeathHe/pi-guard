import { createBashTool, type BashOperations, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
  createWriteRootApprovalServer,
  requestForwardedWriteRootApproval,
  type ApprovalServer,
  type ApprovalServerOptions,
  type ForwardApprovalOptions,
  type WriteRootApprovalRequest,
  type WriteRootApprovalResult,
} from "../src/approval.ts";
import { createDefaultConfig, loadConfig, saveConfigAtomic, validateConfig, type GuardConfig } from "../src/config.ts";
import { detectExternalGitMetadataRoot } from "../src/git-worktree.ts";
import { resolveMode, type GuardMode } from "../src/mode.ts";
import { decideBash, decideTool, type PolicyDecision, type RuntimePolicy } from "../src/policy.ts";
import { isSubagentChild, startGuardSession, type GuardSession } from "../src/session.ts";
import {
  canonicalizePath,
  diagnoseBroadWritableDirectories,
  isWithin,
  prepareGuardPaths,
  resolveWorkspace,
  type GuardPaths,
} from "../src/paths.ts";
import {
  createDeniedBashOperations,
  createSandboxedBashOperations,
  initializeSandbox,
  resetSandbox,
  updateSandboxNetwork,
} from "../src/sandbox.ts";
import { initializeBashParser } from "../src/bash-parser.ts";

interface State {
  mode: GuardMode;
  lastGuardedMode: Exclude<GuardMode, "yolo">;
  workspace: string;
  config: GuardConfig;
  paths?: GuardPaths;
  externalGitMetadataRoot?: string;
  approvedWriteRoots: Set<string>;
  approvalServer?: ApprovalServer;
  session?: GuardSession;
  ready: boolean;
  error?: string;
}

const initialState = (): State => ({
  mode: "full-auto",
  lastGuardedMode: "full-auto",
  workspace: process.cwd(),
  config: createDefaultConfig(),
  approvedWriteRoots: new Set(),
  ready: false,
});

interface GuardDependencies {
  loadConfig(): Promise<GuardConfig>;
  saveConfig(config: GuardConfig): Promise<void>;
  resolveWorkspace(cwd: string): Promise<string>;
  preparePaths(workspace: string, config: GuardConfig): Promise<GuardPaths>;
  detectExternalGitMetadataRoot(workspace: string): Promise<string | undefined>;
  createApprovalServer(options: ApprovalServerOptions): ApprovalServer;
  requestForwardedApproval(options: ForwardApprovalOptions): Promise<WriteRootApprovalResult>;
  initializeParser(): Promise<unknown>;
  initializeSandbox(paths: GuardPaths, allowDomains: string[]): Promise<void>;
  updateSandboxNetwork(paths: GuardPaths, allowDomains: string[]): Promise<void>;
  resetSandbox(): Promise<void>;
  createSandboxedBashOperations(): BashOperations;
  createDeniedBashOperations(reason: string): BashOperations;
}

const defaultDependencies: GuardDependencies = {
  loadConfig: () => loadConfig(),
  saveConfig: (config) => saveConfigAtomic(config),
  resolveWorkspace,
  preparePaths: (workspace, config) => prepareGuardPaths(workspace, config.sensitiveDirectories, config.writableDirectories),
  detectExternalGitMetadataRoot,
  createApprovalServer: createWriteRootApprovalServer,
  requestForwardedApproval: requestForwardedWriteRootApproval,
  initializeParser: initializeBashParser,
  initializeSandbox,
  updateSandboxNetwork,
  resetSandbox,
  createSandboxedBashOperations,
  createDeniedBashOperations,
};

async function approveOrdinary(decision: PolicyDecision, ctx: ExtensionContext): Promise<boolean> {
  if (decision.action === "allow") return true;
  if (decision.action !== "confirm" || !ctx.hasUI) return false;
  return ctx.ui.confirm("pi-guard safe mode", decision.reason);
}

function arraysEqual(left: string[], right: string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function describeBroadWritableDirectories(paths: GuardPaths): string[] {
  return diagnoseBroadWritableDirectories(paths.writableDirectories, paths.homeDirectory).map(({ path, reason }) =>
    `- ${JSON.stringify(path)} (${reason === "filesystem-root" ? "filesystem root" : "contains the entire home directory"})`,
  );
}

function broadWritableDirectoryWarning(paths: GuardPaths): string {
  return [
    "⚠ pi-guard configuration warning: writableDirectories contains dangerously broad roots:",
    ...describeBroadWritableDirectories(paths),
    "These roots greatly expand the sandbox write boundary and full-auto auto-approval scope. Hard-deny and sensitive-directory rules still apply.",
  ].join("\n");
}

function emptySensitiveDirectoriesWarning(): string {
  return "⚠ pi-guard configuration warning: sensitiveDirectories is empty. This removes the default read denials for ~/.ssh, ~/.aws, and ~/.gnupg; the sandbox write allowlist still applies but these directories are no longer marked sensitive.";
}

function extendGuardPaths(paths: GuardPaths, roots: Iterable<string>): GuardPaths {
  return { ...paths, allowedWriteRoots: [...new Set([...paths.allowedWriteRoots, ...roots])] };
}

function runtimePolicy(state: State): RuntimePolicy {
  if (!state.paths) throw new Error("policy paths are not initialized");
  return {
    allowCommands: state.config.allowCommands,
    denyCommands: state.config.denyCommands,
    paths: state.paths,
    externalGitMetadataRoot: state.externalGitMetadataRoot,
  };
}

export function createPiGuardExtension(overrides: Partial<GuardDependencies> = {}): (pi: ExtensionAPI) => void {
  const dependencies: GuardDependencies = { ...defaultDependencies, ...overrides };

  return function piGuard(pi: ExtensionAPI): void {
    for (const [name, description] of [
      ["safe", "Require UI approval for Bash/write/edit"],
      ["full-auto", "Auto-approve within policy and sandbox Bash"],
      ["yolo", "Disable all pi-guard controls for this process tree"],
    ] as const) {
      pi.registerFlag(name, { type: "boolean", default: false, description });
    }

    let state = initialState();
    let lifecycleQueue: Promise<void> = Promise.resolve();
    const toolShape = createBashTool(process.cwd());

    function serialize<T>(operation: () => Promise<T>): Promise<T> {
      const result = lifecycleQueue.then(operation);
      lifecycleQueue = result.then(() => undefined, () => undefined);
      return result;
    }

    function setStatus(ctx: ExtensionContext): void {
      let label: string;
      let color: "error" | "accent" | "warning";
      if (!state.ready) {
        label = state.error?.startsWith("transitioning") ? `Guard: ${state.error}` : "Guard: FAIL-CLOSED";
        color = state.error?.startsWith("transitioning") ? "warning" : "error";
      } else if (state.mode === "yolo") {
        label = "⚠ YOLO (unguarded)";
        color = "error";
      } else {
        label = `Guard: ${state.mode}`;
        color = "accent";
      }
      ctx.ui.setStatus("pi-guard", ctx.ui.theme.fg(color, label));
    }

    function failClosed(ctx: ExtensionContext, error: unknown, prefix: string): void {
      state.ready = false;
      state.error = error instanceof Error ? error.message : String(error);
      setStatus(ctx);
      ctx.ui.notify(`${prefix}: ${state.error}`, "error");
    }

    function beginApprovalTransition(ctx: ExtensionContext): boolean {
      if (!state.ready || state.mode === "yolo") return false;
      state.ready = false;
      state.error = "transitioning write-root approval";
      setStatus(ctx);
      return true;
    }

    function finishApprovalTransition(ctx: ExtensionContext): void {
      state.ready = true;
      state.error = undefined;
      setStatus(ctx);
    }

    async function validateApprovalRoots(roots: string[]): Promise<string[]> {
      if (!state.paths) throw new Error("approval paths are not initialized");
      if (roots.length === 0) throw new Error("approval request contains no canonical roots");
      const canonical = await Promise.all(roots.map((root) => canonicalizePath(root, state.workspace)));
      for (let index = 0; index < roots.length; index += 1) {
        if (canonical[index] !== roots[index]) throw new Error(`approval path changed during review: ${roots[index]} -> ${canonical[index]}`);
        const sensitiveRoot = state.paths.sensitiveDirectories.find((sensitive) => isWithin(canonical[index], sensitive));
        if (sensitiveRoot) throw new Error(`approval root is within sensitive directory ${sensitiveRoot}: ${canonical[index]}`);
      }
      return [...new Set(canonical)];
    }

    async function promptWriteRootApproval(request: WriteRootApprovalRequest, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (!ctx.hasUI) return { approved: false, reason: "write-root approval requires an interactive root UI" };
      let roots: string[];
      try {
        roots = await validateApprovalRoots(request.canonicalRoots);
      } catch (error) {
        return { approved: false, reason: `write-root approval failed canonical validation: ${error instanceof Error ? error.message : String(error)}` };
      }
      const requester = request.requester === "root" ? "root" : `child (${request.requesterId})`;
      const message = [
        `Requester: ${requester}`,
        `Operation: ${request.summary}`,
        "Canonical path(s):",
        ...roots.map((root) => `- ${root}`),
        "Authorization is in-memory and applies only to this pi-guard session.",
      ].join("\n");
      const allowOption = "允许该目录在本 session 使用";
      const denyOption = "拒绝";
      const selected = await ctx.ui.select(`pi-guard 越界写入审批 (${request.requester})\n${message}`, [allowOption, denyOption]);
      return selected === allowOption
        ? { approved: true, reason: `approved for this session by root user: ${roots.join(", ")}` }
        : { approved: false, reason: selected === denyOption ? "root user denied write-root approval" : "write-root approval was cancelled" };
    }

    async function authorizeForwardedRequest(request: WriteRootApprovalRequest, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (!beginApprovalTransition(ctx)) return { approved: false, reason: `root pi-guard is unavailable: ${state.error ?? state.mode}` };
      return serialize(async () => {
        try {
          return await promptWriteRootApproval(request, ctx);
        } finally {
          if (state.error === "transitioning write-root approval") finishApprovalTransition(ctx);
        }
      });
    }

    async function processWriteRootApproval(decision: Extract<PolicyDecision, { action: "approve-write-root" }>, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (!state.paths || !state.session) return { approved: false, reason: "pi-guard approval state is not initialized" };
      const alreadyAllowed = decision.approval.canonicalRoots.every((candidate) =>
        state.paths!.allowedWriteRoots.some((root) => isWithin(candidate, root)));
      if (alreadyAllowed) {
        finishApprovalTransition(ctx);
        return { approved: true, reason: "write root was already approved for this session" };
      }

      let approval: WriteRootApprovalResult;
      try {
        if (state.session.child) {
          if (!state.session.canForwardApprovals) {
            finishApprovalTransition(ctx);
            return { approved: false, reason: "child approval forwarding is limited to one direct child-to-root hop" };
          }
          approval = await dependencies.requestForwardedApproval({
            tempDirectory: state.paths.tempDirectory,
            sessionId: state.session.sessionId,
            publicKey: state.session.approvalPublicKey,
            requesterId: state.session.requesterId,
            summary: decision.approval.summary,
            canonicalRoots: decision.approval.canonicalRoots,
          });
        } else {
          approval = await promptWriteRootApproval({
            requester: "root",
            requesterId: state.session.requesterId,
            summary: decision.approval.summary,
            canonicalRoots: decision.approval.canonicalRoots,
          }, ctx);
        }
      } catch (error) {
        finishApprovalTransition(ctx);
        return { approved: false, reason: `write-root approval failed closed: ${error instanceof Error ? error.message : String(error)}` };
      }
      if (!approval.approved) {
        finishApprovalTransition(ctx);
        return approval;
      }

      try {
        const canonicalRoots = await validateApprovalRoots(decision.approval.canonicalRoots);
        const newRoots = canonicalRoots.filter((candidate) =>
          !state.paths!.allowedWriteRoots.some((root) => isWithin(candidate, root)));
        if (newRoots.length === 0) {
          finishApprovalTransition(ctx);
          return approval;
        }
        const candidatePaths = extendGuardPaths(state.paths, newRoots);
        state.error = "transitioning sandbox for approved write root";
        setStatus(ctx);
        await dependencies.resetSandbox();
        await dependencies.initializeSandbox(candidatePaths, state.config.allowDomains);
        state.paths = candidatePaths;
        for (const root of newRoots) state.approvedWriteRoots.add(root);
        finishApprovalTransition(ctx);
        return approval;
      } catch (error) {
        failClosed(ctx, error, "approved write root was not published; sandbox reinitialization failed closed");
        return { approved: false, reason: `sandbox reinitialization failed closed: ${error instanceof Error ? error.message : String(error)}` };
      }
    }

    async function resolveDecision(decision: PolicyDecision, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (decision.action === "allow") return { approved: true, reason: decision.reason };
      if (decision.action === "deny") return { approved: false, reason: decision.reason };
      if (decision.action === "confirm") {
        const approved = await approveOrdinary(decision, ctx);
        return {
          approved,
          reason: approved ? "approved by user" : ctx.hasUI ? "user denied pi-guard approval" : "safe mode requires an interactive UI",
        };
      }
      if (!beginApprovalTransition(ctx)) return { approved: false, reason: `pi-guard fail-closed: ${state.error ?? "not ready"}` };
      return serialize(() => processWriteRootApproval(decision, ctx));
    }

    async function transitionMode(target: GuardMode, ctx: ExtensionContext): Promise<boolean> {
      if (!state.session) {
        ctx.ui.notify("pi-guard is not initialized", "error");
        return false;
      }
      if (state.session.child) {
        ctx.ui.notify("Child sessions cannot change pi-guard mode; switch from the root session", "warning");
        return false;
      }
      if (target === state.mode) return true;

      if (target === "yolo") {
        if (!ctx.hasUI) {
          ctx.ui.notify("Switching to YOLO requires an interactive confirmation", "warning");
          return false;
        }
        const confirmed = await ctx.ui.confirm(
          "Disable pi-guard for this process tree?",
          "YOLO disables approvals, hard denies, path checks, and the Bash OS sandbox until you switch back.",
        );
        if (!confirmed) return false;

        state.ready = false;
        state.error = "transitioning to YOLO";
        setStatus(ctx);
        try {
          await dependencies.resetSandbox();
          state.session.updateMode("yolo");
          state.mode = "yolo";
          state.ready = true;
          state.error = undefined;
          setStatus(ctx);
          ctx.ui.notify("⚠ PI-GUARD YOLO: approvals, policy, and sandbox are disabled for this root process tree", "warning");
          return true;
        } catch (error) {
          failClosed(ctx, error, "pi-guard could not enter YOLO and remains guarded/fail-closed");
          return false;
        }
      }

      state.lastGuardedMode = target;
      if (state.mode === "yolo") {
        state.mode = target;
        state.ready = false;
        state.error = `transitioning to ${target}`;
        setStatus(ctx);
        try {
          state.session.updateMode(target);
          if (!state.paths) throw new Error("policy paths are not initialized");
          await dependencies.initializeParser();
          await dependencies.initializeSandbox(state.paths, state.config.allowDomains);
          state.ready = true;
          state.error = undefined;
          setStatus(ctx);
          ctx.ui.notify(`pi-guard ${target} is active; Bash sandbox initialized`, "info");
          return true;
        } catch (error) {
          failClosed(ctx, error, `pi-guard ${target} initialization failed; protected operations remain blocked`);
          return false;
        }
      }

      try {
        state.session.updateMode(target);
        state.mode = target;
        state.ready = true;
        state.error = undefined;
        setStatus(ctx);
        ctx.ui.notify(`pi-guard mode changed to ${target}`, "info");
        return true;
      } catch (error) {
        failClosed(ctx, error, "pi-guard mode change failed closed");
        return false;
      }
    }

    async function applyCandidate(
      candidateValue: unknown,
      ctx: ExtensionContext,
      confirmBroadWritableDirectories = false,
    ): Promise<boolean> {
      let candidate: GuardConfig;
      let candidatePaths: GuardPaths;
      try {
        candidate = validateConfig(candidateValue, "pi-guard settings");
        candidatePaths = extendGuardPaths(await dependencies.preparePaths(state.workspace, candidate), state.approvedWriteRoots);
      } catch (error) {
        ctx.ui.notify(`Invalid pi-guard settings: ${error instanceof Error ? error.message : String(error)}`, "error");
        return false;
      }

      const broadWritableDirectories = describeBroadWritableDirectories(candidatePaths);
      if (confirmBroadWritableDirectories && broadWritableDirectories.length > 0) {
        const confirmed = await ctx.ui.confirm(
          "Save dangerously broad writableDirectories?",
          [
            "These roots greatly expand the sandbox write boundary and full-auto auto-approval scope:",
            ...broadWritableDirectories,
            "Hard-deny and sensitive-directory rules still apply.",
          ].join("\n"),
        );
        if (!confirmed) return false;
      }

      const filesystemChanged = !state.paths
        || !arraysEqual(state.paths.sensitiveDirectories, candidatePaths.sensitiveDirectories)
        || !arraysEqual(state.paths.allowedWriteRoots, candidatePaths.allowedWriteRoots);
      const networkChanged = !arraysEqual(state.config.allowDomains, candidate.allowDomains);
      let sandboxTouched = false;

      try {
        if (state.mode !== "yolo" && (filesystemChanged || networkChanged)) {
          sandboxTouched = true;
          state.ready = false;
          state.error = "transitioning sandbox policy";
          setStatus(ctx);
          if (filesystemChanged) {
            await dependencies.resetSandbox();
            await dependencies.initializeSandbox(candidatePaths, candidate.allowDomains);
          } else {
            await dependencies.updateSandboxNetwork(candidatePaths, candidate.allowDomains);
          }
        }

        await dependencies.saveConfig(candidate);
        state.config = candidate;
        state.paths = candidatePaths;
        if (state.mode !== "yolo" && sandboxTouched) {
          state.ready = true;
          state.error = undefined;
        }
        setStatus(ctx);
        ctx.ui.notify("pi-guard settings saved atomically", "info");
        return true;
      } catch (error) {
        if (sandboxTouched) failClosed(ctx, error, "pi-guard settings were not published; sandbox state is fail-closed");
        else ctx.ui.notify(`pi-guard settings were not saved: ${error instanceof Error ? error.message : String(error)}`, "error");
        return false;
      }
    }

    async function openSettings(ctx: ExtensionContext): Promise<void> {
      if (!ctx.hasUI) {
        ctx.ui.notify("/guard settings requires an interactive UI", "warning");
        return;
      }
      if (state.session?.child) {
        ctx.ui.notify("Child sessions cannot change pi-guard settings or runtime mode", "warning");
        return;
      }

      const choices = [
        "Runtime mode: safe",
        "Runtime mode: full-auto",
        "Runtime mode: yolo",
        "Edit allowDomains",
        "Edit allowCommands",
        "Edit denyCommands",
        "Edit sensitiveDirectories",
        "Edit writableDirectories",
      ];
      const choice = await ctx.ui.select("pi-guard settings", choices);
      if (choice === undefined) return;
      if (choice.startsWith("Runtime mode: ")) {
        await transitionMode(choice.slice("Runtime mode: ".length) as GuardMode, ctx);
        return;
      }

      const field = choice.slice("Edit ".length) as keyof Pick<GuardConfig,
        "allowDomains" | "allowCommands" | "denyCommands" | "sensitiveDirectories" | "writableDirectories">;
      const edited = await ctx.ui.editor(`pi-guard ${field} (one value per line)`, state.config[field].join("\n"));
      if (edited === undefined) return;
      const values = edited.split(/\r?\n/).map((line) => line.trim()).filter((line) => line.length > 0);
      const candidate = { ...state.config, [field]: values };
      if (field === "sensitiveDirectories" && values.length === 0) {
        const confirmed = await ctx.ui.confirm(
          "Save an empty sensitive-directory list?",
          "This removes the default read denials for ~/.ssh, ~/.aws, and ~/.gnupg.",
        );
        if (!confirmed) return;
      }
      await applyCandidate(candidate, ctx, field === "writableDirectories");
    }

    pi.registerTool({
      ...toolShape,
      label: "bash (pi-guard)",
      async execute(id, params, signal, onUpdate) {
        if (!state.ready) throw new Error(`pi-guard fail-closed: ${state.error ?? "sandbox is not initialized"}`);
        if (state.mode === "yolo") return createBashTool(state.workspace).execute(id, params, signal, onUpdate);
        return createBashTool(state.workspace, { operations: dependencies.createSandboxedBashOperations() }).execute(id, params, signal, onUpdate);
      },
    });

    pi.on("session_start", async (_event, ctx) => {
      await serialize(async () => {
        state = initialState();
        try {
          state.config = await dependencies.loadConfig();
          const child = isSubagentChild();
          state.mode = resolveMode({
            child,
            envMode: process.env.PI_GUARD_MODE,
            defaultMode: state.config.defaultMode,
            flags: child ? {} : {
              safe: pi.getFlag("safe") === true,
              "full-auto": pi.getFlag("full-auto") === true,
              yolo: pi.getFlag("yolo") === true,
            },
          });
          state.lastGuardedMode = state.mode === "yolo"
            ? state.config.defaultMode === "yolo" ? "full-auto" : state.config.defaultMode
            : state.mode;
          state.workspace = await dependencies.resolveWorkspace(ctx.cwd);
          state.paths = await dependencies.preparePaths(state.workspace, state.config);
          state.externalGitMetadataRoot = await dependencies.detectExternalGitMetadataRoot(state.workspace);
          state.session = startGuardSession(state.mode);
          if (state.mode !== "yolo") {
            await dependencies.initializeParser();
            await dependencies.initializeSandbox(state.paths, state.config.allowDomains);
          }
          state.ready = true;
          state.error = undefined;
          setStatus(ctx);
          if (!state.session.child && ctx.hasUI) {
            if (!state.session.approvalSigningKey) throw new Error("root session is missing its approval signing key");
            state.approvalServer = dependencies.createApprovalServer({
              tempDirectory: state.paths.tempDirectory,
              sessionId: state.session.sessionId,
              signingKey: state.session.approvalSigningKey,
              decide: (request) => authorizeForwardedRequest(request, ctx),
            });
            await state.approvalServer.start();
          }
          const broadWritableDirectories = describeBroadWritableDirectories(state.paths);
          if (!state.session.child && ctx.hasUI && broadWritableDirectories.length > 0) {
            ctx.ui.notify(broadWritableDirectoryWarning(state.paths), "warning");
          }
          if (!state.session.child && ctx.hasUI && state.paths.sensitiveDirectories.length === 0) {
            ctx.ui.notify(emptySensitiveDirectoriesWarning(), "warning");
          }
          if (state.mode === "yolo") {
            ctx.ui.notify("⚠ PI-GUARD YOLO: approvals, policy, and sandbox are disabled for this root process tree", "warning");
          }
        } catch (error) {
          await state.approvalServer?.stop().catch(() => undefined);
          state.approvalServer = undefined;
          failClosed(ctx, error, "pi-guard initialization failed; protected operations are blocked");
        }
      });
    });

    pi.on("tool_call", async (event, ctx) => {
      if (!state.ready) return { block: true, reason: `pi-guard fail-closed: ${state.error ?? "not initialized"}` };
      let decision: PolicyDecision;
      try {
        decision = await decideTool({
          toolName: event.toolName,
          input: event.input as Record<string, unknown>,
          mode: state.mode,
          cwd: ctx.cwd,
          policy: runtimePolicy(state),
        });
      } catch (error) {
        return { block: true, reason: `pi-guard policy failed closed: ${error instanceof Error ? error.message : String(error)}` };
      }
      const approval = await resolveDecision(decision, ctx);
      if (!approval.approved) return { block: true, reason: approval.reason };
    });

    pi.on("user_bash", async (event, ctx) => {
      if (!state.ready) return { operations: dependencies.createDeniedBashOperations(state.error ?? "sandbox is not initialized") };
      if (state.mode === "yolo") return;
      try {
        const decision = await decideBash(event.command, state.mode, runtimePolicy(state));
        const approval = await resolveDecision(decision, ctx);
        if (!approval.approved) return { operations: dependencies.createDeniedBashOperations(approval.reason) };
        return { operations: dependencies.createSandboxedBashOperations() };
      } catch (error) {
        return { operations: dependencies.createDeniedBashOperations(`policy failed closed: ${error instanceof Error ? error.message : String(error)}`) };
      }
    });

    pi.on("session_shutdown", async () => {
      await serialize(async () => {
        try {
          await state.approvalServer?.stop();
          if (state.mode !== "yolo") await dependencies.resetSandbox();
        } finally {
          state.session?.cleanup();
          state = initialState();
        }
      });
    });

    pi.registerCommand("guard", {
      description: "Show status, edit settings, or switch pi-guard runtime mode",
      handler: async (args, ctx) => {
        const action = args.trim() || "status";
        if (action === "settings") {
          await serialize(() => openSettings(ctx));
          return;
        }
        if (action === "safe" || action === "full-auto" || action === "yolo") {
          await serialize(() => transitionMode(action, ctx));
          return;
        }
        if (action !== "status" && action !== "explain") {
          ctx.ui.notify("Usage: /guard [status|explain|settings|safe|full-auto|yolo]", "warning");
          return;
        }
        const lineage = state.session?.lineage ?? {};
        const sandbox = !state.ready ? `failed closed (${state.error ?? "not ready"})` : state.mode === "yolo" ? "disabled" : "enabled for bash/user_bash";
        const approvedWriteRoots = [...state.approvedWriteRoots].sort();
        const approvedWriteRootsStatus = approvedWriteRoots.length
          ? `session-approved write roots:\n${approvedWriteRoots.map((root) => `- ${JSON.stringify(root)}`).join("\n")}`
          : "session-approved write roots: none";
        const broadWritableDirectories = state.paths ? describeBroadWritableDirectories(state.paths) : [];
        const lines = [
          `pi-guard mode: ${state.mode}${state.ready ? "" : " (not ready)"}`,
          `session id: ${state.session?.sessionId ?? "unavailable"}`,
          `workspace: ${state.workspace}`,
          `sandbox: ${sandbox}`,
          approvedWriteRootsStatus,
          `lineage: ${Object.keys(lineage).length ? Object.entries(lineage).map(([key, value]) => `${key}=${value}`).join(", ") : "root"}`,
        ];
        if (broadWritableDirectories.length > 0) {
          lines.push(`dangerously broad configured write roots:\n${broadWritableDirectories.join("\n")}`);
        }
        const emptySensitiveDirectories = state.paths ? state.paths.sensitiveDirectories.length === 0 : false;
        if (emptySensitiveDirectories) {
          lines.push("⚠ sensitiveDirectories is empty: default read denials for ~/.ssh, ~/.aws, ~/.gnupg are removed");
        }
        if (action === "explain") {
          lines.push("safe confirms ordinary operations unless every effective Bash command is allowlisted; full-auto auto-approves inside policy; yolo disables every pi-guard control. Root mode changes are runtime-only.");
        }
        ctx.ui.notify(lines.join("\n"), state.mode === "yolo" || broadWritableDirectories.length > 0 || emptySensitiveDirectories ? "warning" : "info");
      },
    });

    pi.registerShortcut("ctrl+shift+y", {
      description: "Toggle pi-guard YOLO mode",
      handler: async (ctx) => {
        await serialize(() => transitionMode(state.mode === "yolo" ? state.lastGuardedMode : "yolo", ctx));
      },
    });
  };
}

export default createPiGuardExtension();
