import { dirname, sep } from "node:path";
import { AsyncLocalStorage } from "node:async_hooks";
import { fileURLToPath } from "node:url";
import { createBashTool, type BashOperations, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
  createApprovalServer,
  requestForwardedApproval,
  type ApprovalRequest,
  type ApprovalServer,
  type ApprovalServerOptions,
  type ForwardApprovalOptions,
  type NetworkApprovalRequest,
  type WriteRootApprovalRequest,
  type WriteRootApprovalResult,
} from "../src/approval.ts";
import { createDefaultConfig, loadConfig, saveConfigAtomic, validateConfig, type GuardConfig } from "../src/config.ts";
import { detectExternalGitMetadataRoot } from "../src/git-worktree.ts";
import { resolveMode, type GuardMode } from "../src/mode.ts";
import { decideBash, decideTool, type ExactApproval, type NetworkApproval, type PolicyDecision, type RuntimePolicy } from "../src/policy.ts";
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
  createEphemeralNetworkBashOperations,
  createSandboxedBashOperations,
  initializeSandbox,
  resetSandbox,
  updateSandboxNetwork,
  type NetworkDenialKind,
  type SandboxNetworkPolicy,
} from "../src/sandbox.ts";
import {
  canonicalNetworkHost,
  commandDigest,
  domainPatternMatches,
  isLocalServiceHost,
  isPrivateOrSpecialAddress,
  type ApprovedNetworkProfile,
} from "../src/network.ts";
import { initializeBashParser } from "../src/bash-parser.ts";
import {
  auditSubagentCoverage,
  type SubagentCoverageReport,
} from "../src/subagent-audit.ts";
import {
  childLauncherEnvironmentReady,
  assertChildRouteLive,
  installChildLauncher,
  sha256File,
  writeReadyAttestation,
  type ChildLauncherRegistration,
} from "../src/child-launcher.ts";
import {
  createPolicySnapshotPublisher,
  loadPolicySnapshotFromEnv,
  type GuardPolicySnapshotV1,
  type PolicySnapshotPublisher,
} from "../src/policy-snapshot.ts";

interface PolicyBinding {
  policyGeneration: number;
  policyDigest?: string;
}

interface SessionNetworkGrant extends PolicyBinding {
  profile: ApprovedNetworkProfile;
}

interface PendingNetworkExecution extends PolicyBinding {
  profile: ApprovedNetworkProfile;
  callDigest: string;
}

interface PendingWriteExecution extends PolicyBinding {
  roots: string[];
  callDigest: string;
}

interface State {
  piSessionId: string;
  lifecycleQueue: Promise<void>;
  mode: GuardMode;
  lastGuardedMode: Exclude<GuardMode, "yolo">;
  workspace: string;
  config: GuardConfig;
  paths?: GuardPaths;
  externalGitMetadataRoot?: string;
  runtimeSensitiveDirectories: string[];
  sessionExactGrants: Map<string, Map<string, string[]>>;
  sessionWriteRootGrants: Map<string, Set<string>>;
  sessionNetworkGrants: Map<string, Map<string, SessionNetworkGrant>>;
  pendingBashCalls: Map<string, PolicyBinding & { callDigest: string }>;
  pendingBashWriteRoots: Map<string, PendingWriteExecution>;
  pendingBashNetwork: Map<string, PendingNetworkExecution>;
  suspectedNetworkDenials: Map<string, Map<string, NetworkDenialKind>>;
  inflightExactApprovals: Map<string, Promise<WriteRootApprovalResult>>;
  forwardedExactTargets: Map<string, Set<string>>;
  forwardedExactWarnings: Set<string>;
  approvalServer?: ApprovalServer;
  session?: GuardSession;
  policyPublisher?: PolicySnapshotPublisher;
  policyGeneration: number;
  policyDigest?: string;
  extensionDigest?: string;
  childLauncher?: ChildLauncherRegistration;
  subagentCoverage?: SubagentCoverageReport;
  subagentAuditError?: string;
  ready: boolean;
  error?: string;
}

const initialState = (piSessionId = "unbound"): State => ({
  piSessionId,
  lifecycleQueue: Promise.resolve(),
  mode: "full-auto",
  lastGuardedMode: "full-auto",
  workspace: process.cwd(),
  config: createDefaultConfig(),
  runtimeSensitiveDirectories: [],
  sessionExactGrants: new Map(),
  sessionWriteRootGrants: new Map(),
  sessionNetworkGrants: new Map(),
  pendingBashCalls: new Map(),
  pendingBashWriteRoots: new Map(),
  pendingBashNetwork: new Map(),
  suspectedNetworkDenials: new Map(),
  inflightExactApprovals: new Map(),
  forwardedExactTargets: new Map(),
  forwardedExactWarnings: new Set(),
  policyGeneration: 0,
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
  initializeSandbox(paths: GuardPaths, network: SandboxNetworkPolicy, sessionId?: string): Promise<void>;
  updateSandboxNetwork(paths: GuardPaths, network: SandboxNetworkPolicy, sessionId?: string): Promise<void>;
  resetSandbox(sessionId?: string): Promise<void>;
  createSandboxedBashOperations(paths?: GuardPaths | (() => GuardPaths), extraWriteRoots?: readonly string[], sessionId?: string, onNetworkDenial?: (command: string, kind: NetworkDenialKind) => void): BashOperations;
  createEphemeralNetworkBashOperations(paths: GuardPaths | (() => GuardPaths), baselineNetwork: SandboxNetworkPolicy, profile: ApprovedNetworkProfile, extraWriteRoots?: readonly string[]): BashOperations;
  createDeniedBashOperations(reason: string): BashOperations;
  auditSubagents(workspace: string): Promise<SubagentCoverageReport>;
  hashFile(path: string): Promise<string>;
  createPolicyPublisher(input: Parameters<typeof createPolicySnapshotPublisher>[0]): Promise<PolicySnapshotPublisher>;
  loadPolicySnapshot(): Promise<GuardPolicySnapshotV1>;
  installChildLauncher(input: Parameters<typeof installChildLauncher>[0]): Promise<ChildLauncherRegistration>;
  writeReadyAttestation(input: Parameters<typeof writeReadyAttestation>[0]): Promise<void>;
  assertChildRouteLive(): Promise<void>;
}

const defaultDependencies: GuardDependencies = {
  loadConfig: () => loadConfig(),
  saveConfig: (config) => saveConfigAtomic(config),
  resolveWorkspace,
  preparePaths: (workspace, config) => prepareGuardPaths(
    workspace,
    config.sensitiveDirectories,
    config.writableDirectories,
    undefined,
    undefined,
    config.readOnlyDirectories,
    config.protectWorkspaceMetadata,
  ),
  detectExternalGitMetadataRoot,
  createApprovalServer,
  requestForwardedApproval,
  initializeParser: initializeBashParser,
  initializeSandbox,
  updateSandboxNetwork,
  resetSandbox,
  createSandboxedBashOperations,
  createEphemeralNetworkBashOperations,
  createDeniedBashOperations,
  hashFile: sha256File,
  createPolicyPublisher: createPolicySnapshotPublisher,
  loadPolicySnapshot: () => loadPolicySnapshotFromEnv(),
  installChildLauncher,
  writeReadyAttestation,
  assertChildRouteLive: () => assertChildRouteLive(),
  auditSubagents: (workspace) => auditSubagentCoverage({
    workspace,
    guardExtensionPath: fileURLToPath(import.meta.url),
  }),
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
    default: return "执行自定义工具调用";
  }
}

function arraysEqual(left: string[], right: string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function withExternalGitProtection(paths: GuardPaths, externalGitMetadataRoot?: string): GuardPaths {
  if (!externalGitMetadataRoot || paths.gitProtectionRoots.includes(externalGitMetadataRoot)) return paths;
  return { ...paths, gitProtectionRoots: [...paths.gitProtectionRoots, externalGitMetadataRoot] };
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

function disabledWorkspaceMetadataWarning(): string {
  return "⚠ pi-guard configuration warning: protectWorkspaceMetadata is disabled. Workspace .git, .agents, and .codex paths no longer receive implicit read-only protection.";
}

function subagentCoverageSummary(report: SubagentCoverageReport): string {
  return `child extension coverage: ${report.covered} covered / ${report.uncovered} explicitly uncovered / ${report.ambientDependent} ambient-dependent; ${report.scanErrors.length} scan error(s)`;
}

function subagentCoverageDetails(report: SubagentCoverageReport, limit = 24, includeSummary = true, runtimeEnforced = false): string {
  const risky = report.definitions.filter(({ status }) => status !== "covered");
  const displayed = risky.slice(0, limit);
  const lines = includeSummary ? [
    runtimeEnforced
      ? `declarative ${subagentCoverageSummary(report)}; effective runtime coverage: ${report.definitions.length - report.scanErrors.length}/${report.definitions.length} launcher-enforced`
      : subagentCoverageSummary(report),
  ] : [];
  if (displayed.length > 0) {
    lines.push(...displayed.map((entry) => `- ${entry.name}: ${entry.status} (${entry.file})`));
  }
  if (risky.length > displayed.length) lines.push(`- … ${risky.length - displayed.length} additional definition(s) omitted`);
  if (report.scanErrors.length > 0) {
    lines.push(...report.scanErrors.slice(0, 8).map((error) => `- scan error: ${error}`));
    if (report.scanErrors.length > 8) lines.push(`- … ${report.scanErrors.length - 8} additional scan error(s) omitted`);
  }
  if (report.uncovered > 0 && runtimeEnforced) {
    lines.push(
      "Runtime enforcement is active: PI_SUBAGENT_PI_BINARY forces pi-guard into standard child launches.",
      "The explicitly uncovered definitions above only lack a redundant declarative fallback; no agent file edit is required.",
    );
  } else if (report.uncovered > 0) {
    lines.push(
      "Ensure each explicitly uncovered agent's existing subagentOnlyExtensions list includes this path (keep existing entries; do not add a duplicate YAML key):",
      report.guardExtensionPath,
      "Example: subagentOnlyExtensions: /path/to/existing-extension.ts, " + report.guardExtensionPath,
      "pi-guard will not edit agent definitions automatically.",
    );
  }
  if (report.ambientDependent > 0) {
    lines.push("Ambient-dependent entries are not proof of runtime coverage; subagents.defaultExtensions and launch-time capability ceilings can still remove extensions.");
  }
  return lines.join("\n");
}

function subagentCoverageWarning(report: SubagentCoverageReport): string {
  return [
    "⚠ pi-guard child coverage warning: some custom agent definitions explicitly disable ambient extensions without loading pi-guard.",
    subagentCoverageDetails(report, 12),
  ].join("\n");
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

function policyBindingMatches(state: State, binding: PolicyBinding): boolean {
  return state.policyGeneration === binding.policyGeneration && state.policyDigest === binding.policyDigest;
}

function networkGrantFor(state: State, approval: NetworkApproval): boolean {
  const grant = state.sessionNetworkGrants.get(approval.toolName)?.get(approval.grantKey);
  return Boolean(grant && policyBindingMatches(state, grant));
}

function rememberNetworkGrant(state: State, approval: NetworkApproval, profile: ApprovedNetworkProfile): void {
  let grants = state.sessionNetworkGrants.get(approval.toolName);
  if (!grants) {
    grants = new Map();
    state.sessionNetworkGrants.set(approval.toolName, grants);
  }
  grants.set(approval.grantKey, {
    policyGeneration: state.policyGeneration,
    policyDigest: state.policyDigest,
    profile: {
      protocolClass: profile.protocolClass,
      hosts: [...profile.hosts],
      rawTargets: [...profile.rawTargets],
      commandDigest: profile.commandDigest,
    },
  });
}

function runtimePolicy(state: State): RuntimePolicy {
  if (!state.paths) throw new Error("policy paths are not initialized");
  return {
    allowCommands: state.config.allowCommands,
    denyCommands: state.config.denyCommands,
    commandRules: state.config.commandRules,
    allowTools: state.config.allowTools,
    confirmTools: state.config.confirmTools,
    denyTools: state.config.denyTools,
    unknownToolPolicy: state.config.unknownToolPolicy,
    networkMode: state.config.networkMode,
    allowDomains: state.config.allowDomains,
    denyDomains: state.config.denyDomains,
    allowLocalBinding: state.config.allowLocalBinding,
    paths: state.paths,
    gitMetadataWriteRoot: state.paths.workspaceMetadataDirectories[0],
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

    const states = new Map<string, State>();
    const toolOwners = new Map<string, string>();
    const sessionScope = new AsyncLocalStorage<State>();
    const currentState = (): State => {
      const value = sessionScope.getStore();
      if (!value) throw new Error("pi-guard event is missing its session scope");
      return value;
    };
    const state = new Proxy({} as State, {
      get(_target, property) { return Reflect.get(currentState(), property); },
      set(_target, property, value) { return Reflect.set(currentState(), property, value); },
    });
    const toolShape = createBashTool(process.cwd());

    function piSessionId(ctx: ExtensionContext): string {
      const id = ctx.sessionManager.getSessionId();
      if (!id || id.length > 512) throw new Error("pi-guard received an invalid Pi session id");
      return id;
    }

    function withSession<T>(ctx: ExtensionContext, operation: () => T): T {
      const id = piSessionId(ctx);
      const owner = states.get(id);
      if (!owner) throw new Error(`pi-guard session is not initialized: ${id}`);
      return sessionScope.run(owner, operation);
    }

    function serialize<T>(operation: () => Promise<T>): Promise<T> {
      const owner = currentState();
      const result = owner.lifecycleQueue.then(() => sessionScope.run(owner, operation));
      owner.lifecycleQueue = result.then(() => undefined, () => undefined);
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

    function runtimeChildEnforcementActive(): boolean {
      return state.session?.child
        ? childLauncherEnvironmentReady()
        : state.childLauncher?.isOwned() === true;
    }

    async function assertSessionLive(owner: State = currentState()): Promise<void> {
      if (owner.session?.child) await dependencies.assertChildRouteLive();
    }

    function withSessionLiveness(
      owner: State,
      operations: BashOperations,
      expected?: PolicyBinding & { callDigest: string },
    ): BashOperations {
      return {
        async exec(command, cwd, options) {
          await sessionScope.run(owner, async () => {
            await assertSessionLive(owner);
            if (expected && commandDigest(command) !== expected.callDigest) {
              throw new Error("pi-guard fail-closed: approved Bash command changed before execution");
            }
            if (expected && !policyBindingMatches(owner, expected)) {
              throw new Error("pi-guard fail-closed: policy changed after Bash approval");
            }
          });
          return operations.exec(command, cwd, options);
        },
      };
    }

    function rememberSuspectedNetworkDenial(
      owner: State,
      toolName: string,
      command: string,
      kind: NetworkDenialKind = "signature",
    ): void {
      let commands = owner.suspectedNetworkDenials.get(toolName);
      if (!commands) {
        commands = new Map();
        owner.suspectedNetworkDenials.set(toolName, commands);
      }
      commands.set(commandDigest(command), kind);
    }

    function addRetryNetworkApproval(decision: PolicyDecision, command: string, toolName: string): PolicyDecision {
      if (decision.action === "deny" || decision.network || state.config.networkMode === "direct") return decision;
      const digest = commandDigest(command);
      const denialKind = state.suspectedNetworkDenials.get(toolName)?.get(digest);
      if (!denialKind) return decision;
      if (/[;&|\n]/.test(command) || /\b(?:nohup|setsid|daemon)\b/.test(command)) {
        return { action: "deny", reason: "dynamic raw-network retry refuses compound, background, or daemon-style commands; use one foreground command" };
      }
      const network: NetworkApproval = {
        toolName,
        grantKey: `raw-direct:${digest}`,
        protocolClass: "raw-direct",
        hosts: [],
        rawTargets: ["dynamic or configuration-derived destination (not statically known)"],
        commandDigest: digest,
        summary: denialKind === "dynamic-package-manager"
          ? "retry an exact package-manager command that failed while sandbox networking was restricted"
          : "retry an exact command whose prior DNS/socket failure was consistent with sandbox network denial",
        authorizationTargets: [
          "detected target: dynamic or configuration-derived destination",
          "enforced capability: unrestricted raw outbound network for this exact command",
        ],
        policyReason: denialKind === "dynamic-package-manager"
          ? `a recognized dynamic package-manager operation failed under networkMode=${state.config.networkMode}; the cause may also be package metadata, authentication, or registry configuration; the command was not automatically replayed`
          : `previous execution under networkMode=${state.config.networkMode} produced a sandbox-consistent DNS/socket denial; the command was not automatically replayed`,
      };
      return { ...decision, network };
    }

    function clearAuthorizationState(): void {
      state.sessionExactGrants.clear();
      state.sessionWriteRootGrants.clear();
      state.sessionNetworkGrants.clear();
      state.pendingBashCalls.clear();
      state.pendingBashWriteRoots.clear();
      state.pendingBashNetwork.clear();
      state.suspectedNetworkDenials.clear();
      state.inflightExactApprovals.clear();
    }

    async function publishRootPolicy(): Promise<GuardPolicySnapshotV1> {
      if (!state.policyPublisher || state.session?.child) throw new Error("root policy publisher is not initialized");
      const snapshot = await state.policyPublisher.publish({
        generation: state.policyGeneration + 1,
        mode: state.mode,
        config: state.config,
      });
      if (state.policyGeneration > 0) clearAuthorizationState();
      state.policyGeneration = snapshot.generation;
      state.policyDigest = snapshot.policyDigest;
      if (state.childLauncher) await state.childLauncher.updatePolicy(snapshot, state.policyPublisher.path);
      return snapshot;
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
      } else if (approval.toolName === "write" || approval.toolName === "edit") {
        if (approval.canonicalPaths.length !== 1) throw new Error(`${approval.toolName} exact approval requires exactly one canonical path`);
      } else if (["read", "grep", "find", "ls"].includes(approval.toolName)) {
        if (approval.canonicalPaths.length > 16) throw new Error(`${approval.toolName} exact approval exceeds 16 canonical paths`);
      } else if (approval.canonicalPaths.length !== 0) {
        throw new Error(`custom tool exact approval must not contain canonical paths: ${approval.toolName}`);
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

    function validateNetworkApproval(approval: NetworkApproval): ApprovedNetworkProfile {
      if (!approval.toolName || approval.toolName.length > 256 || !approval.grantKey || approval.grantKey.length > 256
        || !/^[a-f0-9]{64}$/.test(approval.commandDigest)
        || !approval.summary || approval.summary.length > 4096
        || !approval.policyReason || approval.policyReason.length > 4096
        || approval.authorizationTargets.length === 0 || approval.authorizationTargets.length > 32) {
        throw new Error("network approval metadata is incomplete or out of bounds");
      }
      if (!new Set(["proxy-http", "local-service", "raw-direct"]).has(approval.protocolClass)) {
        throw new Error("network approval has an unsupported protocol class");
      }
      const hosts = approval.hosts.map((host) => canonicalNetworkHost(host));
      if (hosts.some((host) => !host) || new Set(hosts).size !== hosts.length) throw new Error("network approval contains invalid or duplicate hosts");
      const canonicalHosts = (hosts as string[]).sort();
      if (approval.protocolClass === "raw-direct") {
        if (hosts.length !== 0 || approval.rawTargets.length === 0 || approval.rawTargets.length > 32) {
          throw new Error("raw network approval must contain only disclosed raw targets");
        }
        if (approval.rawTargets.some((target) => !target || target.length > 512)) throw new Error("raw network approval contains an invalid detected target");
      } else if (hosts.length === 0 || approval.rawTargets.length !== 0) {
        throw new Error("proxy network approval must contain only canonical hosts");
      }
      if (approval.protocolClass === "local-service" && canonicalHosts.some((host) => !isLocalServiceHost(host))) {
        throw new Error("local-service approval contains a non-local destination");
      }
      if (approval.protocolClass === "proxy-http" && canonicalHosts.some((host) => isLocalServiceHost(host) || isPrivateOrSpecialAddress(host))) {
        throw new Error("proxy-http approval contains a local, private, or special literal destination");
      }
      const expectedGrantKey = approval.protocolClass === "raw-direct"
        ? `raw-direct:${approval.commandDigest}`
        : `${approval.protocolClass}:${commandDigest(JSON.stringify(canonicalHosts))}`;
      if (approval.grantKey !== expectedGrantKey) throw new Error("network approval grant key does not match its canonical capability");
      for (const host of canonicalHosts) {
        if (state.config.denyDomains.some((pattern) => domainPatternMatches(host, pattern))) {
          throw new Error(`network destination is denied by current policy: ${host}`);
        }
      }
      return {
        protocolClass: approval.protocolClass,
        hosts: canonicalHosts,
        rawTargets: [...approval.rawTargets],
        commandDigest: approval.commandDigest,
      };
    }

    async function promptNetworkApproval(approval: NetworkApproval, requester: string, ctx: ExtensionContext): Promise<WriteRootApprovalResult> {
      if (!ctx.hasUI) return { approved: false, reason: "network approval requires an interactive root UI" };
      let profile: ApprovedNetworkProfile;
      try { profile = validateNetworkApproval(approval); }
      catch (error) { return { approved: false, reason: `network approval failed validation: ${error instanceof Error ? error.message : String(error)}` }; }
      const raw = profile.protocolClass === "raw-direct";
      const derivedSummary = raw
        ? `exact ${approval.toolName} command SHA-256 ${profile.commandDigest}`
        : `${profile.protocolClass === "local-service" ? "local HTTP service" : "HTTP(S)"} destinations: ${profile.hosts.join(", ")}`;
      const derivedTargets = raw
        ? [
          ...profile.rawTargets.map((target) => `detected target (reference only): ${target}`),
          "enforced capability: unrestricted raw outbound network for this exact command",
        ]
        : profile.hosts.map((host) => `${profile.protocolClass}: ${host}`);
      const message = [
        raw ? "pi-guard 需要确认高风险原始网络授权" : "pi-guard 需要确认网络授权",
        `请求者：${requester}`,
        `使用工具：${approval.toolName}`,
        `具体操作：${truncateForUi(derivedSummary)}`,
        `策略上下文（补充信息）：${truncateForUi(approval.policyReason)}`,
        "授权目标：",
        ...derivedTargets.map((target) => `- ${truncateForUi(target, 2048)}`),
        raw
          ? "重要：当前执行能力无法只限制到上述 host/port；批准后，本次 exact command 的受管前台进程组临时获得不限目标的 raw outbound network，包括公网、内网和 localhost，最长 300 秒。结束时会尽力回收该进程组，但无法保证回收通过 setsid/double-fork 脱离进程组的 daemon。文件系统 Sandbox 仍保持。"
          : profile.protocolClass === "local-service"
            ? "说明：这是独立的本地服务 HTTP 授权，不会放开其他 localhost、Unix socket 或 raw TCP。文件系统 Sandbox 仍保持。"
            : "说明：流量通过域名过滤代理；文件系统 Sandbox 仍保持。",
        raw
          ? "本会话选项只跳过相同 exact command 的后续提示；每次仍使用新的临时 Worker，不会扩大 baseline worker。"
          : "本会话选项只复用相同工具和相同域名集合；URL path/query 变化不会重复提示，也不会放开其他域名。",
      ].join("\n");
      const onceOption = raw ? "允许本次命令临时使用 unrestricted network" : "允许一次";
      const sessionOption = raw ? "本会话允许相同 exact command" : "本会话允许相同域名";
      const denyOption = "拒绝";
      try {
        const selected = await ctx.ui.select(message, [onceOption, sessionOption, denyOption]);
        if (selected === onceOption) return { approved: true, scope: "once", reason: "network approved once by root user" };
        if (selected === sessionOption) return { approved: true, scope: "session", reason: "network capability approved for matching calls in this requester session" };
        return { approved: false, reason: selected === denyOption ? "root user denied network approval" : "network approval was cancelled and denied" };
      } catch (error) {
        return { approved: false, reason: `network approval failed closed: ${error instanceof Error ? error.message : String(error)}` };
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
          if (request.kind === "network") {
            const reviewedGeneration = state.policyGeneration;
            const reviewedPolicyDigest = state.policyDigest;
            if (request.policyGeneration !== reviewedGeneration) {
              return { approved: false, reason: "forwarded network approval uses a stale or mismatched policy generation" };
            }
            const approval: NetworkApproval = {
              toolName: request.toolName,
              grantKey: request.grantKey,
              protocolClass: request.protocolClass,
              hosts: [...request.hosts],
              rawTargets: [...request.rawTargets],
              commandDigest: request.commandDigest,
              summary: request.summary,
              authorizationTargets: [...request.authorizationTargets],
              policyReason: request.policyReason,
            };
            try { validateNetworkApproval(approval); }
            catch (error) {
              return { approved: false, reason: `forwarded network approval failed validation: ${error instanceof Error ? error.message : String(error)}` };
            }
            const result = await promptNetworkApproval(approval, `child (${request.requesterId})`, ctx);
            if (state.policyGeneration !== reviewedGeneration || state.policyDigest !== reviewedPolicyDigest) {
              return { approved: false, reason: "root network policy changed while the forwarded approval was being reviewed" };
            }
            return result;
          }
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
            return { approved: false, reason: "descendant approval forwarding is not initialized" };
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

    async function resolveNetworkApproval(
      approval: NetworkApproval | undefined,
      ctx: ExtensionContext,
    ): Promise<{ result: WriteRootApprovalResult; profile?: ApprovedNetworkProfile; binding?: PolicyBinding }> {
      if (!approval) return { result: { approved: true, scope: "once", reason: "no additional network capability required" } };
      const reviewedGeneration = state.policyGeneration;
      const reviewedPolicyDigest = state.policyDigest;
      let profile: ApprovedNetworkProfile;
      try { profile = validateNetworkApproval(approval); }
      catch (error) {
        return { result: { approved: false, reason: `network approval failed validation: ${error instanceof Error ? error.message : String(error)}` } };
      }
      const cached = networkGrantFor(state, approval);
      if (cached) return {
        result: { approved: true, scope: "session", reason: "covered by requester-local network session grant" },
        profile,
        binding: { policyGeneration: reviewedGeneration, policyDigest: reviewedPolicyDigest },
      };

      const inflightKey = JSON.stringify([
        "network",
        state.session?.requesterId,
        approval.toolName,
        approval.grantKey,
        reviewedGeneration,
        reviewedPolicyDigest,
      ]);
      let inflight = state.inflightExactApprovals.get(inflightKey);
      if (!inflight) {
        if (state.session?.child) {
          if (!state.session.canForwardApprovals || !state.paths) {
            return { result: { approved: false, reason: "descendant network approval forwarding is not initialized" } };
          }
          const request: ForwardApprovalOptions = {
            kind: "network",
            tempDirectory: state.paths.tempDirectory,
            sessionId: state.session.sessionId,
            publicKey: state.session.approvalPublicKey,
            requesterId: state.session.requesterId,
            toolName: approval.toolName,
            summary: approval.summary,
            canonicalPaths: [],
            grantKey: approval.grantKey,
            protocolClass: approval.protocolClass,
            hosts: [...approval.hosts],
            rawTargets: [...approval.rawTargets],
            commandDigest: approval.commandDigest,
            policyGeneration: reviewedGeneration,
            authorizationTargets: [...approval.authorizationTargets],
            policyReason: approval.policyReason,
          };
          inflight = dependencies.requestForwardedApproval(request);
        } else {
          inflight = promptNetworkApproval(approval, "root", ctx);
        }
        state.inflightExactApprovals.set(inflightKey, inflight);
        void inflight.finally(() => {
          if (state.inflightExactApprovals.get(inflightKey) === inflight) state.inflightExactApprovals.delete(inflightKey);
        }).catch(() => undefined);
      }
      let result: WriteRootApprovalResult;
      try { result = await inflight; }
      catch (error) {
        return { result: { approved: false, reason: `network approval failed closed: ${error instanceof Error ? error.message : String(error)}` } };
      }
      if (!result.approved) return { result };
      if (state.policyGeneration !== reviewedGeneration || state.policyDigest !== reviewedPolicyDigest) {
        return { result: { approved: false, reason: "network policy changed while approval was being reviewed" } };
      }
      try { profile = validateNetworkApproval(approval); }
      catch (error) {
        return { result: { approved: false, reason: `network policy changed during review and was denied: ${error instanceof Error ? error.message : String(error)}` } };
      }
      if (result.scope === "session") rememberNetworkGrant(state, approval, profile);
      return {
        result,
        profile,
        binding: { policyGeneration: reviewedGeneration, policyDigest: reviewedPolicyDigest },
      };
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
          await dependencies.resetSandbox(state.session?.sessionId);
          state.session.updateMode("yolo");
          state.mode = "yolo";
          await publishRootPolicy();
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
          await dependencies.initializeSandbox(state.paths, state.config, state.session.sessionId);
          await publishRootPolicy();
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
        await publishRootPolicy();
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
        candidatePaths = withExternalGitProtection(
          await dependencies.preparePaths(state.workspace, candidate),
          state.externalGitMetadataRoot,
        );
        candidatePaths.sensitiveDirectories = [...new Set([
          ...candidatePaths.sensitiveDirectories,
          ...state.runtimeSensitiveDirectories,
        ])];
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
        || !arraysEqual(state.paths.readOnlyDirectories, candidatePaths.readOnlyDirectories)
        || !arraysEqual(state.paths.allowedWriteRoots, candidatePaths.allowedWriteRoots);
      const networkChanged = state.config.networkMode !== candidate.networkMode
        || state.config.allowLocalBinding !== candidate.allowLocalBinding
        || !arraysEqual(state.config.allowDomains, candidate.allowDomains)
        || !arraysEqual(state.config.denyDomains, candidate.denyDomains);
      const authorizationChanged = filesystemChanged
        || !arraysEqual(state.config.allowCommands, candidate.allowCommands)
        || !arraysEqual(state.config.denyCommands, candidate.denyCommands)
        || JSON.stringify(state.config.commandRules) !== JSON.stringify(candidate.commandRules)
        || !arraysEqual(state.config.allowTools, candidate.allowTools)
        || !arraysEqual(state.config.confirmTools, candidate.confirmTools)
        || !arraysEqual(state.config.denyTools, candidate.denyTools)
        || state.config.unknownToolPolicy !== candidate.unknownToolPolicy;
      const networkBoundaryChanged = (state.config.networkMode === "direct") !== (candidate.networkMode === "direct");
      let sandboxTouched = false;
      let configPublished = false;

      try {
        if (state.mode !== "yolo" && (filesystemChanged || networkChanged)) {
          sandboxTouched = true;
          state.ready = false;
          state.error = "transitioning sandbox policy";
          setStatus(ctx);
          if (filesystemChanged || networkBoundaryChanged) {
            await dependencies.resetSandbox(state.session?.sessionId);
            await dependencies.initializeSandbox(candidatePaths, candidate, state.session?.sessionId);
          } else {
            await dependencies.updateSandboxNetwork(candidatePaths, candidate, state.session?.sessionId);
          }
        }

        await dependencies.saveConfig(candidate);
        configPublished = true;
        state.config = candidate;
        state.paths = candidatePaths;
        if (authorizationChanged) {
          clearAuthorizationState();
        }
        await publishRootPolicy();
        if (state.mode !== "yolo" && sandboxTouched) {
          state.ready = true;
          state.error = undefined;
        }
        setStatus(ctx);
        ctx.ui.notify("pi-guard settings saved atomically", "info");
        return true;
      } catch (error) {
        if (sandboxTouched || configPublished) failClosed(ctx, error, "pi-guard settings were not fully published; policy state is fail-closed");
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
        `Network mode: ${state.config.networkMode}`,
        `Allow local binding: ${state.config.allowLocalBinding ? "on" : "off"}`,
        "Edit allowDomains",
        "Edit denyDomains",
        "Edit allowCommands",
        "Edit denyCommands",
        "Edit commandRules (JSON)",
        "Edit allowTools",
        "Edit confirmTools",
        "Edit denyTools",
        `Unknown tool policy: ${state.config.unknownToolPolicy}`,
        "Edit sensitiveDirectories",
        "Edit readOnlyDirectories",
        `Protect workspace metadata: ${state.config.protectWorkspaceMetadata ? "on" : "off"}`,
        "Edit writableDirectories",
      ];
      const choice = await ctx.ui.select("pi-guard settings", choices);
      if (choice === undefined) return;
      if (choice.startsWith("Runtime mode: ")) {
        await transitionMode(choice.slice("Runtime mode: ".length) as GuardMode, ctx);
        return;
      }
      if (choice.startsWith("Network mode: ")) {
        const selected = await ctx.ui.select("pi-guard network mode", [
          "off — block outbound network",
          "direct — unrestricted network, filesystem sandbox retained",
          "proxy — domain-filtered network through sandbox proxy",
        ]);
        if (selected === undefined) return;
        const networkMode = selected.split(" — ", 1)[0] as GuardConfig["networkMode"];
        await applyCandidate({ ...state.config, networkMode }, ctx);
        return;
      }
      if (choice.startsWith("Allow local binding: ")) {
        await applyCandidate({ ...state.config, allowLocalBinding: !state.config.allowLocalBinding }, ctx);
        return;
      }
      if (choice.startsWith("Unknown tool policy: ")) {
        const selected = await ctx.ui.select("pi-guard unknown tool policy", [
          "confirm — require exact-call approval",
          "deny — block tools without a specific rule",
          "allow — permit tools without a specific rule",
        ]);
        if (selected === undefined) return;
        await applyCandidate({ ...state.config, unknownToolPolicy: selected.split(" — ", 1)[0] }, ctx);
        return;
      }
      if (choice.startsWith("Protect workspace metadata: ")) {
        const protectWorkspaceMetadata = !state.config.protectWorkspaceMetadata;
        if (!protectWorkspaceMetadata) {
          const confirmed = await ctx.ui.confirm(
            "Disable workspace metadata protection?",
            "This removes the default write protection for .git, .agents, and .codex inside the workspace.",
          );
          if (!confirmed) return;
        }
        await applyCandidate({ ...state.config, protectWorkspaceMetadata }, ctx);
        return;
      }
      if (choice === "Edit commandRules (JSON)") {
        const edited = await ctx.ui.editor(
          "pi-guard commandRules JSON",
          JSON.stringify(state.config.commandRules, null, 2),
        );
        if (edited === undefined) return;
        let commandRules: unknown;
        try {
          commandRules = JSON.parse(edited);
        } catch (error) {
          ctx.ui.notify(`Invalid pi-guard commandRules JSON: ${error instanceof Error ? error.message : String(error)}`, "error");
          return;
        }
        await applyCandidate({ ...state.config, commandRules }, ctx);
        return;
      }

      const field = choice.slice("Edit ".length) as keyof Pick<GuardConfig,
        | "allowDomains"
        | "denyDomains"
        | "allowCommands"
        | "denyCommands"
        | "allowTools"
        | "confirmTools"
        | "denyTools"
        | "sensitiveDirectories"
        | "readOnlyDirectories"
        | "writableDirectories">;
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
        const ownerId = toolOwners.get(id);
        const owner = ownerId ? states.get(ownerId) : undefined;
        if (!owner) throw new Error("pi-guard fail-closed: Bash tool call is missing its session owner");
        return sessionScope.run(owner, async () => {
          await assertSessionLive(owner);
          const pendingCall = state.pendingBashCalls.get(id);
          const pendingWrite = state.pendingBashWriteRoots.get(id);
          const pendingNetwork = state.pendingBashNetwork.get(id);
          state.pendingBashCalls.delete(id);
          state.pendingBashWriteRoots.delete(id);
          state.pendingBashNetwork.delete(id);
          if (!state.ready) throw new Error(`pi-guard fail-closed: ${state.error ?? "sandbox is not initialized"}`);
          const actualDigest = commandDigest(params.command);
          if (!pendingCall) throw new Error("pi-guard fail-closed: Bash execution has no matching approved tool call");
          for (const pending of [pendingCall, pendingWrite, pendingNetwork]) {
            if (pending && (pending.callDigest !== actualDigest || !policyBindingMatches(state, pending))) {
              throw new Error("pi-guard fail-closed: approved Bash command or policy changed before execution");
            }
          }
          if (state.mode === "yolo") return createBashTool(state.workspace).execute(id, params, signal, onUpdate);
          const extraWriteRoots = pendingWrite?.roots;
          const networkProfile = pendingNetwork?.profile;
          let operations: BashOperations;
          if (networkProfile) {
            if (!state.paths) throw new Error("pi-guard fail-closed: baseline paths are unavailable");
            operations = dependencies.createEphemeralNetworkBashOperations(state.paths, state.config, networkProfile, extraWriteRoots ?? []);
          } else if (extraWriteRoots?.length) {
            if (!state.paths) throw new Error("pi-guard fail-closed: baseline paths are unavailable");
            operations = dependencies.createSandboxedBashOperations(
              state.paths,
              extraWriteRoots,
              state.session?.sessionId,
              (command, kind) => rememberSuspectedNetworkDenial(owner, "bash", command, kind),
            );
          } else {
            operations = dependencies.createSandboxedBashOperations(
              undefined,
              undefined,
              state.session?.sessionId,
              (command, kind) => rememberSuspectedNetworkDenial(owner, "bash", command, kind),
            );
          }
          return createBashTool(state.workspace, { operations }).execute(id, params, signal, onUpdate);
        });
      },
    });

    pi.on("session_start", async (_event, ctx) => {
      const id = piSessionId(ctx);
      const existing = states.get(id);
      if (existing) {
        sessionScope.run(existing, () => failClosed(ctx, new Error("duplicate session_start for an active session"), "pi-guard lifecycle conflict"));
        return;
      }
      const owner = initialState(id);
      states.set(id, owner);
      await sessionScope.run(owner, () => serialize(async () => {
        try {
          const child = isSubagentChild();
          const guardExtensionPath = fileURLToPath(import.meta.url);
          state.extensionDigest = await dependencies.hashFile(guardExtensionPath);
          if (child) {
            const snapshot = await dependencies.loadPolicySnapshot();
            if (snapshot.extensionDigest !== state.extensionDigest) {
              throw new Error("loaded pi-guard extension does not match the signed parent policy snapshot");
            }
            state.config = snapshot.config;
            state.mode = snapshot.mode;
            state.policyGeneration = snapshot.generation;
            state.policyDigest = snapshot.policyDigest;
          } else {
            state.config = await dependencies.loadConfig();
            state.mode = resolveMode({
              child: false,
              envMode: process.env.PI_GUARD_MODE,
              defaultMode: state.config.defaultMode,
              flags: {
              safe: pi.getFlag("safe") === true,
              "full-auto": pi.getFlag("full-auto") === true,
              yolo: pi.getFlag("yolo") === true,
              },
            });
          }
          state.lastGuardedMode = state.mode === "yolo"
            ? state.config.defaultMode === "yolo" ? "full-auto" : state.config.defaultMode
            : state.mode;
          state.workspace = await dependencies.resolveWorkspace(ctx.cwd);
          state.externalGitMetadataRoot = await dependencies.detectExternalGitMetadataRoot(state.workspace);
          state.paths = withExternalGitProtection(
            await dependencies.preparePaths(state.workspace, state.config),
            state.externalGitMetadataRoot,
          );
          state.session = startGuardSession(state.mode);
          if (!state.session.child) {
            try {
              state.subagentCoverage = await dependencies.auditSubagents(state.workspace);
            } catch (error) {
              state.subagentAuditError = error instanceof Error ? error.message : String(error);
            }
          }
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
          if (!state.session.child) {
            if (!state.session.approvalSigningKey || !state.extensionDigest) throw new Error("root policy signing state is unavailable");
            state.policyPublisher = await dependencies.createPolicyPublisher({
              tempDirectory: state.paths.tempDirectory,
              sessionId: state.session.sessionId,
              signingKey: state.session.approvalSigningKey,
              rootWorkspace: state.workspace,
              extensionDigest: state.extensionDigest,
            });
            const snapshot = await publishRootPolicy();
            state.childLauncher = await dependencies.installChildLauncher({
              wrapperPath: fileURLToPath(new URL("../bin/pi-guard-child.mjs", import.meta.url)),
              extensionPath: guardExtensionPath,
              snapshotPath: state.policyPublisher.path,
              snapshot,
              parentSessionId: state.piSessionId,
              approvalPublicKey: state.session.approvalPublicKey,
            });
          }
          const runtimeSensitiveDirectories = [
            process.env.PI_GUARD_LAUNCH_REGISTRY_DIR,
            state.policyPublisher?.path ? dirname(state.policyPublisher.path) : undefined,
            process.env.PI_GUARD_POLICY_SNAPSHOT_PATH ? dirname(process.env.PI_GUARD_POLICY_SNAPSHOT_PATH) : undefined,
          ].filter((path): path is string => Boolean(path));
          for (const directory of runtimeSensitiveDirectories) {
            const canonical = await canonicalizePath(directory, state.workspace);
            if (!state.runtimeSensitiveDirectories.includes(canonical)) state.runtimeSensitiveDirectories.push(canonical);
            if (!state.paths.sensitiveDirectories.includes(canonical)) state.paths.sensitiveDirectories.push(canonical);
          }
          if (state.mode !== "yolo") {
            await dependencies.initializeParser();
            await dependencies.initializeSandbox(state.paths, state.config, state.session.sessionId);
          }
          state.ready = true;
          state.error = undefined;
          if (state.session.child) {
            if (!state.policyDigest || !state.extensionDigest) throw new Error("child policy identity is unavailable");
            await dependencies.writeReadyAttestation({
              sessionId: state.session.sessionId,
              policyDigest: state.policyDigest,
              extensionDigest: state.extensionDigest,
            });
          }
          setStatus(ctx);
          const broadWritableDirectories = describeBroadWritableDirectories(state.paths);
          if (!state.session.child && ctx.hasUI && broadWritableDirectories.length > 0) {
            ctx.ui.notify(broadWritableDirectoryWarning(state.paths), "warning");
          }
          if (!state.session.child && ctx.hasUI && state.config.sensitiveDirectories.length === 0) {
            ctx.ui.notify(emptySensitiveDirectoriesWarning(), "warning");
          }
          if (!state.session.child && ctx.hasUI && !state.config.protectWorkspaceMetadata) {
            ctx.ui.notify(disabledWorkspaceMetadataWarning(), "warning");
          }
          if (!state.session.child && ctx.hasUI && state.subagentCoverage && state.subagentCoverage.uncovered > 0 && !runtimeChildEnforcementActive()) {
            ctx.ui.notify(subagentCoverageWarning(state.subagentCoverage), "warning");
          }
          if (!state.session.child && ctx.hasUI && state.subagentAuditError) {
            ctx.ui.notify(`⚠ pi-guard could not audit child extension coverage: ${state.subagentAuditError}`, "warning");
          }
          if (state.mode === "yolo") {
            ctx.ui.notify("⚠ PI-GUARD YOLO: approvals, policy, and sandbox are disabled for this root process tree", "warning");
          }
        } catch (error) {
          await state.approvalServer?.stop().catch(() => undefined);
          state.approvalServer = undefined;
          failClosed(ctx, error, "pi-guard initialization failed; protected operations are blocked");
          if (isSubagentChild() && process.env.PI_GUARD_REQUIRED === "1") ctx.shutdown();
        }
      }));
    });

    pi.on("before_agent_start", async (_event, ctx) => {
      try {
        return await withSession(ctx, async () => {
          await assertSessionLive();
          if (process.env.PI_GUARD_REQUIRED === "1" && !state.ready) {
            ctx.ui.notify(`pi-guard required child is not ready: ${state.error ?? "initialization incomplete"}`, "error");
            ctx.shutdown();
          }
        });
      } catch (error) {
        ctx.ui.notify(`pi-guard required session is unavailable: ${error instanceof Error ? error.message : String(error)}`, "error");
        ctx.shutdown();
      }
    });

    pi.on("tool_call", async (event, ctx) => {
      try {
        return await withSession(ctx, async () => {
          await assertSessionLive();
          if (!state.ready) return { block: true, reason: `pi-guard fail-closed: ${state.error ?? "not initialized"}` };
          const evaluatedPolicy: PolicyBinding = {
            policyGeneration: state.policyGeneration,
            policyDigest: state.policyDigest,
          };
          if (event.toolName === "subagent" && !runtimeChildEnforcementActive()) {
            return { block: true, reason: "pi-guard fail-closed: mandatory child launcher environment is missing or no longer owned" };
          }
          if (event.toolName === "bash") {
            if (typeof event.toolCallId !== "string" || event.toolCallId.length === 0) {
              return { block: true, reason: "pi-guard fail-closed: Bash call is missing its toolCallId" };
            }
            const previousOwner = toolOwners.get(event.toolCallId);
            if (previousOwner) {
              return { block: true, reason: "pi-guard fail-closed: duplicate or reused Bash toolCallId" };
            }
            toolOwners.set(event.toolCallId, state.piSessionId);
          }
          let decision: PolicyDecision;
          try {
            decision = await decideTool({
              toolName: event.toolName,
              input: event.input as Record<string, unknown>,
              mode: state.mode,
              cwd: ctx.cwd,
              policy: runtimePolicy(state),
            });
            if (event.toolName === "bash") {
              decision = addRetryNetworkApproval(decision, String((event.input as Record<string, unknown>).command ?? ""), "bash");
            }
          } catch (error) {
            return { block: true, reason: `pi-guard policy failed closed: ${error instanceof Error ? error.message : String(error)}` };
          }
          const approval = await resolveDecision(decision, ctx);
          if (!approval.approved) return { block: true, reason: approval.reason };
          const network = await resolveNetworkApproval("network" in decision ? decision.network : undefined, ctx);
          if (!network.result.approved) return { block: true, reason: network.result.reason };
          if (!policyBindingMatches(state, evaluatedPolicy)) {
            return { block: true, reason: "pi-guard fail-closed: policy changed while the Bash tool call was being authorized" };
          }
          const bashCommand = event.toolName === "bash" ? (event.input as Record<string, unknown>).command : undefined;
          if (event.toolName === "bash" && typeof bashCommand !== "string") {
            return { block: true, reason: "pi-guard fail-closed: Bash call is missing its final command string" };
          }
          const callBinding = event.toolName === "bash" ? {
            callDigest: commandDigest(bashCommand as string),
            policyGeneration: state.policyGeneration,
            policyDigest: state.policyDigest,
          } : undefined;
          if (event.toolName === "bash") state.pendingBashCalls.set(event.toolCallId, callBinding!);
          if (decision.action === "approve-write-root" && event.toolName === "bash") {
            if (typeof event.toolCallId !== "string" || event.toolCallId.length === 0) {
              return { block: true, reason: "pi-guard fail-closed: approved Bash call is missing its toolCallId" };
            }
            state.pendingBashWriteRoots.set(event.toolCallId, {
              ...callBinding!,
              roots: [...decision.approval.canonicalRoots],
            });
          }
          if (event.toolName === "bash" && network.profile) {
            if (!network.binding || network.profile.commandDigest !== callBinding!.callDigest) {
              return { block: true, reason: "pi-guard fail-closed: network approval is not bound to the final Bash command" };
            }
            state.pendingBashNetwork.set(event.toolCallId, {
              profile: network.profile,
              callDigest: callBinding!.callDigest,
              ...network.binding,
            });
          }
        });
      } catch (error) {
        return { block: true, reason: `pi-guard fail-closed: ${error instanceof Error ? error.message : String(error)}` };
      }
    });

    pi.on("user_bash", async (event, ctx) => {
      try {
        return await withSession(ctx, async () => {
          await assertSessionLive();
          if (!state.ready) return { operations: dependencies.createDeniedBashOperations(state.error ?? "sandbox is not initialized") };
          if (state.mode === "yolo") return;
          try {
            const evaluatedPolicy: PolicyBinding = {
              policyGeneration: state.policyGeneration,
              policyDigest: state.policyDigest,
            };
            let decision = await decideBash(event.command, state.mode, runtimePolicy(state), "user_bash");
            decision = addRetryNetworkApproval(decision, event.command, "user_bash");
            const approval = await resolveDecision(decision, ctx);
            if (!approval.approved) return { operations: dependencies.createDeniedBashOperations(approval.reason) };
            const network = await resolveNetworkApproval("network" in decision ? decision.network : undefined, ctx);
            if (!network.result.approved) return { operations: dependencies.createDeniedBashOperations(network.result.reason) };
            if (!policyBindingMatches(state, evaluatedPolicy)) {
              return { operations: dependencies.createDeniedBashOperations("policy changed while user_bash was being authorized") };
            }
            const extraWriteRoots = decision.action === "approve-write-root" ? [...decision.approval.canonicalRoots] : [];
            const owner = currentState();
            const callBinding = {
              callDigest: commandDigest(event.command),
              policyGeneration: owner.policyGeneration,
              policyDigest: owner.policyDigest,
            };
            if (network.profile && (!network.binding
              || network.profile.commandDigest !== callBinding.callDigest
              || !policyBindingMatches(owner, network.binding))) {
              return { operations: dependencies.createDeniedBashOperations("network approval is not bound to the final user_bash command and policy") };
            }
            const currentPaths = () => {
                if (!owner.ready || owner.mode === "yolo" || !owner.paths) {
                  throw new Error("pi-guard fail-closed: current baseline paths are unavailable for approved user_bash");
                }
                return owner.paths;
              };
            const operations = network.profile
              ? dependencies.createEphemeralNetworkBashOperations(currentPaths, owner.config, network.profile, extraWriteRoots)
              : dependencies.createSandboxedBashOperations(
                extraWriteRoots.length ? currentPaths : undefined,
                extraWriteRoots,
                owner.session?.sessionId,
                (command, kind) => rememberSuspectedNetworkDenial(owner, "user_bash", command, kind),
              );
            return {
              operations: withSessionLiveness(
                owner,
                operations,
                network.profile || extraWriteRoots.length > 0 ? callBinding : undefined,
              ),
            };
          } catch (error) {
            return { operations: dependencies.createDeniedBashOperations(`policy failed closed: ${error instanceof Error ? error.message : String(error)}`) };
          }
        });
      } catch (error) {
        return { operations: dependencies.createDeniedBashOperations(`session routing failed closed: ${error instanceof Error ? error.message : String(error)}`) };
      }
    });

    pi.on("tool_execution_end", (event, ctx) => {
      return withSession(ctx, () => {
        state.pendingBashWriteRoots.delete(event.toolCallId);
        state.pendingBashNetwork.delete(event.toolCallId);
        state.pendingBashCalls.delete(event.toolCallId);
        if (toolOwners.get(event.toolCallId) === state.piSessionId) toolOwners.delete(event.toolCallId);
      });
    });

    pi.on("turn_end", (_event, ctx) => {
      return withSession(ctx, () => {
        state.pendingBashCalls.clear();
        state.pendingBashWriteRoots.clear();
        state.pendingBashNetwork.clear();
        for (const [toolCallId, owner] of toolOwners) if (owner === state.piSessionId) toolOwners.delete(toolCallId);
      });
    });

    pi.on("session_shutdown", async (_event, ctx) => {
      const id = piSessionId(ctx);
      const owner = states.get(id);
      if (!owner) return;
      await sessionScope.run(owner, () => serialize(async () => {
        try {
          await state.approvalServer?.stop();
          if (state.mode !== "yolo") await dependencies.resetSandbox(state.session?.sessionId);
        } finally {
          await state.childLauncher?.cleanup();
          await state.policyPublisher?.cleanup().catch(() => undefined);
          state.session?.cleanup();
          for (const [toolCallId, toolOwner] of toolOwners) if (toolOwner === id) toolOwners.delete(toolCallId);
          if (states.get(id) === owner) states.delete(id);
        }
      }));
    });

    pi.registerCommand("guard", {
      description: "Show status, edit settings, or switch pi-guard runtime mode",
      handler: async (args, ctx) => {
        return withSession(ctx, async () => {
        const action = args.trim() || "status";
        if (action === "settings") {
          await serialize(() => openSettings(ctx));
          return;
        }
        if (action === "safe" || action === "full-auto" || action === "yolo") {
          await serialize(() => transitionMode(action, ctx));
          return;
        }
        if (action !== "status" && action !== "explain" && action !== "doctor") {
          ctx.ui.notify("Usage: /guard [status|explain|doctor|settings|safe|full-auto|yolo]", "warning");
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
        const networkGrantEntries = [...state.sessionNetworkGrants.entries()]
          .sort(([left], [right]) => left.localeCompare(right))
          .map(([toolName, grants]) => `${toolName}: ${[...grants.values()].map((grant) =>
            grant.profile.protocolClass === "raw-direct"
              ? `raw-direct exact command ${grant.profile.commandDigest.slice(0, 12)}…`
              : `${grant.profile.protocolClass} ${grant.profile.hosts.join(", ")}`,
          ).join("; ")}`);
        const approvedNetworkStatus = networkGrantEntries.length
          ? `session-approved network capabilities by tool:\n${networkGrantEntries.join("\n")}`
          : "session-approved network capabilities by tool: none";
        const broadWritableDirectories = state.paths ? describeBroadWritableDirectories(state.paths) : [];
        const lines = [
          `pi-guard mode: ${state.mode}${state.ready ? "" : " (not ready)"}`,
          `session id: ${state.session?.sessionId ?? "unavailable"}`,
          `policy generation: ${state.policyGeneration || "unavailable"}${state.policyDigest ? ` (${state.policyDigest.slice(0, 12)}…)` : ""}`,
          `workspace: ${state.workspace}`,
          `sandbox: ${sandbox}`,
          `network: ${state.config.networkMode}${state.config.networkMode === "proxy" ? ` (${state.config.allowDomains.length} allow / ${state.config.denyDomains.length} deny domain pattern(s))` : ""}`,
          `local binding: ${state.config.allowLocalBinding ? "allowed" : "blocked"}${state.config.networkMode === "direct" ? " (direct mode does not restrict networking)" : ""}`,
          `unknown tools: ${state.config.unknownToolPolicy}; explicit rules: ${state.config.allowTools.length} allow / ${state.config.confirmTools.length} confirm / ${state.config.denyTools.length} deny`,
          `command policy: ${state.config.commandRules.length} prefix rule(s); ${state.config.allowCommands.length} legacy allow / ${state.config.denyCommands.length} legacy deny basename(s)`,
          `read-only write carve-outs: ${state.paths?.readOnlyDirectories.length ?? 0} (${state.config.protectWorkspaceMetadata ? "workspace metadata protected" : "workspace metadata protection disabled"})`,
          state.session?.child
            ? `child extension enforcement: ${runtimeChildEnforcementActive() ? "active via inherited launcher" : "unavailable"}; declarative coverage not audited inside child sessions`
            : state.subagentCoverage
              ? runtimeChildEnforcementActive()
                ? `child extension enforcement: active via PI_SUBAGENT_PI_BINARY; effective runtime coverage: ${state.subagentCoverage.definitions.length}/${state.subagentCoverage.definitions.length}; declarative ${subagentCoverageSummary(state.subagentCoverage)}`
                : subagentCoverageSummary(state.subagentCoverage)
              : `child extension coverage: audit unavailable${state.subagentAuditError ? ` (${state.subagentAuditError})` : ""}`,
          approvedExactTargetsStatus,
          approvedWriteRootsStatus,
          approvedNetworkStatus,
          `lineage: ${Object.keys(lineage).length ? Object.entries(lineage).map(([key, value]) => `${key}=${value}`).join(", ") : "root"}`,
        ];
        if (broadWritableDirectories.length > 0) {
          lines.push(`dangerously broad configured write roots:\n${broadWritableDirectories.join("\n")}`);
        }
        const emptySensitiveDirectories = state.config.sensitiveDirectories.length === 0;
        if (emptySensitiveDirectories) {
          lines.push("⚠ sensitiveDirectories is empty: default read denials for ~/.ssh, ~/.aws, ~/.gnupg are removed");
        }
        if (!state.config.protectWorkspaceMetadata) lines.push(disabledWorkspaceMetadataWarning());
        if (action === "doctor" && state.subagentCoverage) lines.push(subagentCoverageDetails(state.subagentCoverage, 24, false, runtimeChildEnforcementActive()));
        if (action === "explain") {
          lines.push("safe offers once/session/deny for ordinary operations unless every effective Bash command is allowlisted. Sensitive paths are hard-denied; workspace metadata and configured read-only paths require scoped write approval. Unknown custom tools follow deny/confirm/allow rules and default to exact-call confirmation. full-auto removes ordinary built-in prompts but keeps these boundaries; yolo disables every pi-guard control.");
        }
        const subagentCoverageRisk = Boolean(
          state.subagentAuditError
          || (state.subagentCoverage && state.subagentCoverage.uncovered > 0
            && (!runtimeChildEnforcementActive() || action === "doctor")),
        );
        ctx.ui.notify(lines.join("\n"), state.mode === "yolo" || broadWritableDirectories.length > 0 || emptySensitiveDirectories || !state.config.protectWorkspaceMetadata || subagentCoverageRisk ? "warning" : "info");
        });
      },
    });

    pi.registerShortcut("ctrl+shift+y", {
      description: "Toggle pi-guard YOLO mode",
      handler: async (ctx) => {
        await withSession(ctx, () => serialize(() => transitionMode(state.mode === "yolo" ? state.lastGuardedMode : "yolo", ctx)));
      },
    });
  };
}

export default createPiGuardExtension();
