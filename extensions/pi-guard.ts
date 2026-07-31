import { sep } from "node:path";
import { createBashTool, type BashOperations, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
  createApprovalServer,
  requestForwardedApproval,
  type ApprovalRequest,
  type ApprovalServer,
  type ApprovalServerOptions,
  type ForwardApprovalOptions,
  type WriteRootApprovalRequest,
  type WriteRootApprovalResult,
} from "../src/approval.ts";
import { createDefaultConfig, loadConfig, saveConfigAtomic, validateConfig, type GuardConfig } from "../src/config.ts";
import { detectExternalGitMetadataRoot } from "../src/git-worktree.ts";
import { resolveMode, type GuardMode } from "../src/mode.ts";
import { decideBash, decideTool, type ExactApproval, type PolicyDecision, type RuntimePolicy } from "../src/policy.ts";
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
  sessionExactGrants: Map<string, Map<string, string[]>>;
  sessionWriteRootGrants: Map<string, Set<string>>;
  pendingBashWriteRoots: Map<string, string[]>;
  inflightExactApprovals: Map<string, Promise<WriteRootApprovalResult>>;
  forwardedExactTargets: Map<string, Set<string>>;
  forwardedExactWarnings: Set<string>;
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
  sessionExactGrants: new Map(),
  sessionWriteRootGrants: new Map(),
  pendingBashWriteRoots: new Map(),
  inflightExactApprovals: new Map(),
  forwardedExactTargets: new Map(),
  forwardedExactWarnings: new Set(),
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
  createSandboxedBashOperations(paths?: GuardPaths | (() => GuardPaths), extraWriteRoots?: readonly string[]): BashOperations;
  createDeniedBashOperations(reason: string): BashOperations;
}

const defaultDependencies: GuardDependencies = {
  loadConfig: () => loadConfig(),
  saveConfig: (config) => saveConfigAtomic(config),
  resolveWorkspace,
  preparePaths: (workspace, config) => prepareGuardPaths(workspace, config.sensitiveDirectories, config.writableDirectories),
  detectExternalGitMetadataRoot,
  createApprovalServer,
  requestForwardedApproval,
  initializeParser: initializeBashParser,
  initializeSandbox,
  updateSandboxNetwork,
  resetSandbox,
  createSandboxedBashOperations,
  createDeniedBashOperations,
};

function truncateForUi(value: string, limit = 4096): string {
  return value.length <= limit ? value : `${value.slice(0, Math.max(0, limit - 20))}… [${value.length} chars]`;
}

function describeToolUse(toolName: string): string {
  switch (toolName) {
    case "bash": return "执行 Bash 命令";
    case "user_bash": return "执行用户输入的 Bash 命令";
    case "read": return "读取文件";
    case "write": return "写入文件";
    case "edit": return "编辑文件";
    default: return "执行需要额外写入权限的操作";
  }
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

function authorizationRootPattern(root: string): string {
  return `${root}${root.endsWith(sep) ? "" : sep}**`;
}

function rootsCoveredBySessionGrant(state: State, toolName: string, roots: readonly string[]): boolean {
  const grants = state.sessionWriteRootGrants.get(toolName);
  return grants !== undefined && roots.every((candidate) => [...grants].some((grant) => isWithin(candidate, grant)));
}

function exactGrantFor(state: State, approval: ExactApproval): string[] | undefined {
  return state.sessionExactGrants.get(approval.toolName)?.get(approval.grantKey);
}

function rememberExactGrant(state: State, approval: ExactApproval): void {
  let grants = state.sessionExactGrants.get(approval.toolName);
  if (!grants) {
    grants = new Map();
    state.sessionExactGrants.set(approval.toolName, grants);
  }
  grants.set(approval.grantKey, [...approval.authorizationTargets]);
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
      state.error = "transitioning approval";
      setStatus(ctx);
      return true;
    }

    function finishApprovalTransition(ctx: ExtensionContext): void {
      state.ready = true;
      state.error = undefined;
      setStatus(ctx);
    }

    async function validateApprovalRequest(request: Pick<WriteRootApprovalRequest, "toolName" | "canonicalPaths" | "canonicalRoots">): Promise<{ paths: string[]; roots: string[] }> {
      if (!state.paths) throw new Error("approval paths are not initialized");
      if (!request.toolName || request.toolName.length > 256) throw new Error("approval request contains an invalid tool name");
      if (request.canonicalPaths.length === 0) throw new Error("approval request contains no canonical paths");
      if (request.canonicalRoots.length === 0) throw new Error("approval request contains no canonical roots");
      if (request.canonicalPaths.length > 16 || request.canonicalRoots.length > 16) {
        throw new Error("approval request exceeds the 16-item disclosure limit");
      }
      const [canonicalPaths, canonicalRoots] = await Promise.all([
        Promise.all(request.canonicalPaths.map((path) => canonicalizePath(path, state.workspace))),
        Promise.all(request.canonicalRoots.map((root) => canonicalizePath(root, state.workspace))),
      ]);
      for (let index = 0; index < request.canonicalPaths.length; index += 1) {
        if (canonicalPaths[index] !== request.canonicalPaths[index]) {
          throw new Error(`approval path changed during review: ${request.canonicalPaths[index]} -> ${canonicalPaths[index]}`);
        }
        const sensitiveRoot = state.paths.sensitiveDirectories.find((sensitive) => isWithin(canonicalPaths[index], sensitive));
        if (sensitiveRoot) throw new Error(`approval path is within sensitive directory ${sensitiveRoot}: ${canonicalPaths[index]}`);
      }
      for (let index = 0; index < request.canonicalRoots.length; index += 1) {
        if (canonicalRoots[index] !== request.canonicalRoots[index]) {
          throw new Error(`approval root changed during review: ${request.canonicalRoots[index]} -> ${canonicalRoots[index]}`);
        }
        const sensitiveRoot = state.paths.sensitiveDirectories.find((sensitive) => isWithin(canonicalRoots[index], sensitive));
        if (sensitiveRoot) throw new Error(`approval root is within sensitive directory ${sensitiveRoot}: ${canonicalRoots[index]}`);
      }
      const paths = [...new Set(canonicalPaths)];
      const roots = [...new Set(canonicalRoots)];
      for (const path of paths) {
        if (!roots.some((root) => isWithin(path, root))) throw new Error(`canonical path is not covered by an authorization root: ${path}`);
      }
      return { paths, roots };
    }

    async function validateExactApproval(approval: ExactApproval): Promise<void> {
      if (!state.paths) throw new Error("approval paths are not initialized");
      if (!approval.toolName || approval.toolName.length > 256 || !approval.grantKey || approval.grantKey.length > 256
        || !approval.summary || approval.summary.length > 4096 || !approval.policyReason || approval.policyReason.length > 4096) {
        throw new Error("tool approval metadata is incomplete or out of bounds");
      }
      if (approval.authorizationTargets.length === 0 || approval.authorizationTargets.length > 16
        || approval.authorizationTargets.some((target) => !target || target.length > 2048)) {
        throw new Error("tool approval exceeds the 16-target disclosure limit");
      }
      if (approval.toolName === "bash" || approval.toolName === "user_bash") {
        if (approval.canonicalPaths.length !== 0) throw new Error("Bash exact approval must not contain canonical paths");
      } else if (approval.toolName === "read" || approval.toolName === "write" || approval.toolName === "edit") {
        if (approval.canonicalPaths.length !== 1) throw new Error(`${approval.toolName} exact approval requires exactly one canonical path`);
      } else {
        throw new Error(`unsupported exact approval tool: ${approval.toolName}`);
      }
      for (const path of approval.canonicalPaths) {
        const canonical = await canonicalizePath(path, state.workspace);
        if (canonical !== path) throw new Error(`approval path changed during review: ${path} -> ${canonical}`);
        const sensitiveRoot = state.paths.sensitiveDirectories.find((sensitive) => isWithin(canonical, sensitive));
        if (sensitiveRoot) throw new Error(`approval path is within sensitive directory ${sensitiveRoot}: ${canonical}`);
        if ((approval.toolName === "write" || approval.toolName === "edit")
          && !state.paths.allowedWriteRoots.some((root) => isWithin(canonical, root))) {
          throw new Error(`approval path is no longer within an allowed write root: ${canonical}`);
        }
      }
    }

    async function promptExactApproval(approval: ExactApproval, requester: string, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (!ctx.hasUI) return { approved: false, reason: "tool approval requires an interactive UI" };
      const summary = truncateForUi(approval.summary);
      const targets = approval.authorizationTargets.map((target) => truncateForUi(target, 2048));
      const targetBlock = targets.map((target) => `- ${target}`).join("\n");
      const message = [
        "pi-guard 需要确认工具授权",
        `请求者：${requester}`,
        `使用工具：${approval.toolName}（${describeToolUse(approval.toolName)}）`,
        `具体操作：${summary}`,
        `触发原因：${truncateForUi(approval.policyReason, 4096)}`,
        "授权目标：",
        targetBlock,
        "说明：允许一次只用于当前调用；本会话允许相同目标只复用同一工具的上述目标，不会放开其他操作。",
      ].join("\n");
      const onceOption = "允许一次";
      const sessionOption = "本会话允许相同目标";
      const denyOption = "拒绝";
      try {
        const selected = await ctx.ui.select(
          message,
          [onceOption, sessionOption, denyOption],
        );
        if (selected === onceOption) return { approved: true, scope: "once", reason: "approved once for the current tool call by root user" };
        if (selected === sessionOption) return { approved: true, scope: "session", reason: `approved exact target for this session for tool ${approval.toolName}` };
        return { approved: false, reason: selected === denyOption ? "root user denied tool approval" : "tool approval was cancelled and denied" };
      } catch (error) {
        return { approved: false, reason: `tool approval failed closed: ${error instanceof Error ? error.message : String(error)}` };
      }
    }

    async function promptWriteRootApproval(request: WriteRootApprovalRequest, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (!ctx.hasUI) return { approved: false, reason: "write-root approval requires an interactive root UI" };
      let details: { paths: string[]; roots: string[] };
      try {
        details = await validateApprovalRequest(request);
      } catch (error) {
        return { approved: false, reason: `write-root approval failed canonical validation: ${error instanceof Error ? error.message : String(error)}` };
      }
      const requester = request.requester === "root" ? "root" : `child (${request.requesterId})`;
      const rootPatterns = details.roots.map(authorizationRootPattern);
      const message = [
        "pi-guard 需要确认越界写入授权",
        `请求者：${requester}`,
        `使用工具：${request.toolName}（${describeToolUse(request.toolName)}）`,
        `具体操作：${truncateForUi(request.summary)}`,
        "涉及路径：",
        ...details.paths.map((path) => `- ${path}`),
        "授权范围：",
        ...rootPatterns.map((pattern) => `- ${pattern}`),
        "说明：允许一次只用于当前调用；本会话允许此写入范围会按工具和上述范围保存在内存中。",
      ].join("\n");
      const onceOption = "允许一次";
      const sessionOption = "本会话允许此写入范围";
      const denyOption = "拒绝";
      const selected = await ctx.ui.select(
        message,
        [onceOption, sessionOption, denyOption],
      );
      if (selected === onceOption) return { approved: true, scope: "once", reason: "approved once for the current tool call by root user" };
      if (selected === sessionOption) return { approved: true, scope: "session", reason: `approved for this session for tool ${request.toolName}` };
      return { approved: false, reason: selected === denyOption ? "root user denied write-root approval" : "write-root approval was cancelled and denied" };
    }

    async function authorizeForwardedRequest(request: ApprovalRequest, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (!beginApprovalTransition(ctx)) return { approved: false, reason: `root pi-guard is unavailable: ${state.error ?? state.mode}` };
      return serialize(async () => {
        try {
          if (request.kind === "write-root") return await promptWriteRootApproval(request, ctx);
          const approval: ExactApproval = {
            toolName: request.toolName,
            grantKey: request.grantKey,
            canonicalPaths: [...request.canonicalPaths],
            summary: request.summary,
            authorizationTargets: [...request.authorizationTargets],
            policyReason: request.policyReason,
          };
          try {
            await validateExactApproval(approval);
          } catch (error) {
            return { approved: false, reason: `forwarded exact approval failed canonical validation: ${error instanceof Error ? error.message : String(error)}` };
          }
          let targets = state.forwardedExactTargets.get(request.requesterId);
          if (!targets) {
            targets = new Set();
            state.forwardedExactTargets.set(request.requesterId, targets);
          }
          const targetKey = JSON.stringify([request.toolName, request.grantKey]);
          if (!targets.has(targetKey)) {
            targets.add(targetKey);
            if (targets.size === 10 && !state.forwardedExactWarnings.has(request.requesterId)) {
              state.forwardedExactWarnings.add(request.requesterId);
              ctx.ui.notify(
                `pi-guard approval volume warning: child (${request.requesterId}) has requested 10 distinct exact targets. Prefer configuring allowCommands for routine safe commands, or reassess whether this child is suitable for full-auto. Policy and approval scope were not changed.`,
                "warning",
              );
            }
          }
          return await promptExactApproval(approval, `child (${request.requesterId})`, ctx);
        } finally {
          if (state.error === "transitioning approval") finishApprovalTransition(ctx);
        }
      });
    }

    async function processWriteRootApproval(decision: Extract<PolicyDecision, { action: "approve-write-root" }>, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (!state.paths || !state.session) return { approved: false, reason: "pi-guard approval state is not initialized" };
      let validated: { paths: string[]; roots: string[] };
      try {
        validated = await validateApprovalRequest(decision.approval);
      } catch (error) {
        finishApprovalTransition(ctx);
        return { approved: false, reason: `write-root approval failed canonical validation: ${error instanceof Error ? error.message : String(error)}` };
      }
      if (rootsCoveredBySessionGrant(state, decision.approval.toolName, validated.roots)) {
        finishApprovalTransition(ctx);
        return { approved: true, scope: "session", reason: `covered by the in-memory session grant for tool ${decision.approval.toolName}` };
      }

      let approval: WriteRootApprovalResult;
      try {
        if (state.session.child) {
          if (!state.session.canForwardApprovals) {
            finishApprovalTransition(ctx);
            return { approved: false, reason: "child approval forwarding is limited to one direct child-to-root hop" };
          }
          approval = await dependencies.requestForwardedApproval({
            kind: "write-root",
            tempDirectory: state.paths.tempDirectory,
            sessionId: state.session.sessionId,
            publicKey: state.session.approvalPublicKey,
            requesterId: state.session.requesterId,
            toolName: decision.approval.toolName,
            summary: decision.approval.summary,
            canonicalPaths: decision.approval.canonicalPaths,
            canonicalRoots: decision.approval.canonicalRoots,
          });
        } else {
          approval = await promptWriteRootApproval({
            kind: "write-root",
            requester: "root",
            requesterId: state.session.requesterId,
            toolName: decision.approval.toolName,
            summary: decision.approval.summary,
            canonicalPaths: decision.approval.canonicalPaths,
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
        validated = await validateApprovalRequest(decision.approval);
        if (approval.scope === "session") {
          let grants = state.sessionWriteRootGrants.get(decision.approval.toolName);
          if (!grants) {
            grants = new Set();
            state.sessionWriteRootGrants.set(decision.approval.toolName, grants);
          }
          for (const root of validated.roots) grants.add(root);
        }
        finishApprovalTransition(ctx);
        return approval;
      } catch (error) {
        finishApprovalTransition(ctx);
        return { approved: false, reason: `approved write root was not applied: ${error instanceof Error ? error.message : String(error)}` };
      }
    }

    async function resolveDecision(decision: PolicyDecision, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (decision.action === "allow") return { approved: true, scope: "once", reason: decision.reason };
      if (decision.action === "deny") return { approved: false, reason: decision.reason };
      if (decision.action === "confirm") {
        try {
          await validateExactApproval(decision.approval);
        } catch (error) {
          return { approved: false, reason: `tool approval failed canonical validation: ${error instanceof Error ? error.message : String(error)}` };
        }
        if (exactGrantFor(state, decision.approval)) {
          return { approved: true, scope: "session", reason: `covered by the in-memory exact session grant for tool ${decision.approval.toolName}` };
        }
        let result: WriteRootApprovalResult;
        if (state.session?.child) {
          if (!state.session.canForwardApprovals || !state.paths) {
            return { approved: false, reason: "child exact approval forwarding is limited to one direct child-to-root hop" };
          }
          const inflightKey = JSON.stringify([state.session.requesterId, decision.approval.toolName, decision.approval.grantKey]);
          let inflight = state.inflightExactApprovals.get(inflightKey);
          if (!inflight) {
            const request: ForwardApprovalOptions = {
              kind: "exact-target",
              tempDirectory: state.paths.tempDirectory,
              sessionId: state.session.sessionId,
              publicKey: state.session.approvalPublicKey,
              requesterId: state.session.requesterId,
              toolName: decision.approval.toolName,
              summary: decision.approval.summary,
              grantKey: decision.approval.grantKey,
              canonicalPaths: [...decision.approval.canonicalPaths],
              authorizationTargets: [...decision.approval.authorizationTargets],
              policyReason: decision.approval.policyReason,
            };
            inflight = dependencies.requestForwardedApproval(request);
            state.inflightExactApprovals.set(inflightKey, inflight);
            void inflight.finally(() => {
              if (state.inflightExactApprovals.get(inflightKey) === inflight) state.inflightExactApprovals.delete(inflightKey);
            }).catch(() => undefined);
          }
          try {
            result = await inflight;
          } catch (error) {
            return { approved: false, reason: `forwarded exact approval failed closed: ${error instanceof Error ? error.message : String(error)}` };
          }
        } else {
          result = await promptExactApproval(decision.approval, "root", ctx);
        }
        if (!result.approved) return result;
        try {
          await validateExactApproval(decision.approval);
        } catch (error) {
          return { approved: false, reason: `tool approval changed during review and was denied: ${error instanceof Error ? error.message : String(error)}` };
        }
        if (result.scope === "session") rememberExactGrant(state, decision.approval);
        return result;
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
        candidatePaths = await dependencies.preparePaths(state.workspace, candidate);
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
        const extraWriteRoots = state.pendingBashWriteRoots.get(id);
        state.pendingBashWriteRoots.delete(id);
        if (!state.ready) throw new Error(`pi-guard fail-closed: ${state.error ?? "sandbox is not initialized"}`);
        if (state.mode === "yolo") return createBashTool(state.workspace).execute(id, params, signal, onUpdate);
        let operations: BashOperations;
        if (extraWriteRoots?.length) {
          if (!state.paths) throw new Error("pi-guard fail-closed: baseline paths are unavailable");
          operations = dependencies.createSandboxedBashOperations(state.paths, extraWriteRoots);
        } else {
          operations = dependencies.createSandboxedBashOperations();
        }
        return createBashTool(state.workspace, { operations }).execute(id, params, signal, onUpdate);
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
      if (decision.action === "approve-write-root" && event.toolName === "bash") {
        if (typeof event.toolCallId !== "string" || event.toolCallId.length === 0) {
          return { block: true, reason: "pi-guard fail-closed: approved Bash call is missing its toolCallId" };
        }
        state.pendingBashWriteRoots.set(event.toolCallId, [...decision.approval.canonicalRoots]);
      }
    });

    pi.on("user_bash", async (event, ctx) => {
      if (!state.ready) return { operations: dependencies.createDeniedBashOperations(state.error ?? "sandbox is not initialized") };
      if (state.mode === "yolo") return;
      try {
        const decision = await decideBash(event.command, state.mode, runtimePolicy(state), "user_bash");
        const approval = await resolveDecision(decision, ctx);
        if (!approval.approved) return { operations: dependencies.createDeniedBashOperations(approval.reason) };
        if (decision.action !== "approve-write-root") return { operations: dependencies.createSandboxedBashOperations() };
        const extraWriteRoots = [...decision.approval.canonicalRoots];
        return {
          operations: dependencies.createSandboxedBashOperations(() => {
            if (!state.ready || state.mode === "yolo" || !state.paths) {
              throw new Error("pi-guard fail-closed: current baseline paths are unavailable for approved user_bash");
            }
            return state.paths;
          }, extraWriteRoots),
        };
      } catch (error) {
        return { operations: dependencies.createDeniedBashOperations(`policy failed closed: ${error instanceof Error ? error.message : String(error)}`) };
      }
    });

    pi.on("tool_execution_end", (event) => {
      state.pendingBashWriteRoots.delete(event.toolCallId);
    });

    pi.on("turn_end", () => {
      state.pendingBashWriteRoots.clear();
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
        const exactSessionGrantEntries = [...state.sessionExactGrants.entries()]
          .sort(([left], [right]) => left.localeCompare(right))
          .map(([toolName, grants]) => {
            const allTargets = [...grants.values()].flat();
            const targets = allTargets.slice(0, 64).map((target) => truncateForUi(target, 2048));
            const omitted = allTargets.length - targets.length;
            return `${toolName}:\n${targets.map((target) => `- ${target}`).join("\n")}${omitted > 0 ? `\n- … ${omitted} additional exact target(s) omitted` : ""}`;
          });
        const approvedExactTargetsStatus = exactSessionGrantEntries.length
          ? `session-approved exact targets by tool:\n${exactSessionGrantEntries.join("\n")}`
          : "session-approved exact targets by tool: none";
        const sessionGrantEntries = [...state.sessionWriteRootGrants.entries()]
          .sort(([left], [right]) => left.localeCompare(right))
          .map(([toolName, roots]) => {
            const allRoots = [...roots].sort();
            const displayedRoots = allRoots.slice(0, 64);
            const omitted = allRoots.length - displayedRoots.length;
            return `${toolName}:\n${displayedRoots.map((root) => `- ${authorizationRootPattern(root)}`).join("\n")}${omitted > 0 ? `\n- … ${omitted} additional root pattern(s) omitted` : ""}`;
          });
        const approvedWriteRootsStatus = sessionGrantEntries.length
          ? `session-approved write root patterns by tool:\n${sessionGrantEntries.join("\n")}`
          : "session-approved write root patterns by tool: none";
        const broadWritableDirectories = state.paths ? describeBroadWritableDirectories(state.paths) : [];
        const lines = [
          `pi-guard mode: ${state.mode}${state.ready ? "" : " (not ready)"}`,
          `session id: ${state.session?.sessionId ?? "unavailable"}`,
          `workspace: ${state.workspace}`,
          `sandbox: ${sandbox}`,
          approvedExactTargetsStatus,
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
          lines.push("safe offers once/session/deny for ordinary operations unless every effective Bash command is allowlisted; exact session grants are isolated by tool and target. Out-of-root writes use separate tool-scoped root-pattern grants. full-auto auto-approves inside policy; yolo disables every pi-guard control. Root mode changes and all session grants are runtime-only.");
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
