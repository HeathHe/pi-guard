import { existsSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import type { SandboxRuntimeConfig } from "@anthropic-ai/sandbox-runtime";
import type { BashOperations } from "@earendil-works/pi-coding-agent";
import type { GuardConfig } from "./config.ts";
import type { GuardPaths } from "./paths.ts";
import { SessionSandboxWorker } from "./sandbox-worker-client.ts";
import {
  DYNAMIC_PACKAGE_NETWORK_POLICY_DIAGNOSTIC,
  NETWORK_POLICY_DIAGNOSTIC,
  looksLikeDynamicPackageNetworkCommand,
  looksLikeSandboxNetworkDenial,
  type ApprovedNetworkProfile,
} from "./network.ts";
import { startNetworkBroker } from "./network-broker.ts";

export type SandboxNetworkPolicy = Pick<GuardConfig, "networkMode" | "allowDomains" | "denyDomains" | "allowLocalBinding">;
export type NetworkDenialKind = "signature" | "dynamic-package-manager";

export function sandboxNetworkConfig(policy: SandboxNetworkPolicy): SandboxRuntimeConfig["network"] {
  if (policy.networkMode === "direct") {
    // sandbox-runtime interprets an omitted allowedDomains property as unrestricted
    // networking while continuing to enforce the filesystem sandbox.
    return { deniedDomains: [] } as unknown as SandboxRuntimeConfig["network"];
  }
  return {
    allowedDomains: policy.networkMode === "proxy" ? [...policy.allowDomains] : [],
    deniedDomains: policy.networkMode === "proxy" ? [...policy.denyDomains] : [],
    strictAllowlist: true,
    allowLocalBinding: policy.allowLocalBinding,
  };
}

export function sandboxConfig(paths: GuardPaths, network: SandboxNetworkPolicy): SandboxRuntimeConfig {
  return {
    network: sandboxNetworkConfig(network),
    filesystem: sandboxFilesystemConfig(paths),
  };
}

const sandboxWorkers = new Map<string, SessionSandboxWorker>();
const sandboxWorkerNetworks = new Map<string, SandboxNetworkPolicy>();
const DEFAULT_SANDBOX_SESSION = "pi-guard-default-sandbox-session";

function supportedPlatform(): boolean {
  return process.platform === "darwin" || process.platform === "linux" || process.platform === "win32";
}

export async function initializeSandbox(
  paths: GuardPaths,
  network: SandboxNetworkPolicy,
  sessionId = DEFAULT_SANDBOX_SESSION,
): Promise<void> {
  if (!supportedPlatform()) throw new Error(`sandbox-runtime does not support ${process.platform}`);
  if (process.platform === "win32" && sandboxWorkers.size > 0 && !sandboxWorkers.has(sessionId)) {
    throw new Error("concurrent pi-guard sandbox sessions are not yet verified on Windows");
  }
  if (sandboxWorkers.has(sessionId)) throw new Error(`sandbox worker is already initialized for session ${sessionId}`);
  const worker = await SessionSandboxWorker.start(sessionId, sandboxConfig(paths, network));
  sandboxWorkers.set(sessionId, worker);
  sandboxWorkerNetworks.set(sessionId, {
    ...network,
    allowDomains: [...network.allowDomains],
    denyDomains: [...network.denyDomains],
  });
}

/** Policy changes replace only the addressed session's worker. */
export async function updateSandboxNetwork(
  paths: GuardPaths,
  network: SandboxNetworkPolicy,
  sessionId = DEFAULT_SANDBOX_SESSION,
): Promise<void> {
  await resetSandbox(sessionId);
  await initializeSandbox(paths, network, sessionId);
}

export async function resetSandbox(sessionId = DEFAULT_SANDBOX_SESSION): Promise<void> {
  const worker = sandboxWorkers.get(sessionId);
  if (!worker) return;
  sandboxWorkers.delete(sessionId);
  sandboxWorkerNetworks.delete(sessionId);
  await worker.stop();
}

type GuardPathsSource = GuardPaths | (() => GuardPaths);

export function gitMandatoryDenyWritePaths(paths: GuardPaths): string[] {
  return [...new Set(paths.gitProtectionRoots.flatMap((root) => [
    join(root, "config"),
    join(root, "hooks"),
    join(root, ".git", "config"),
    join(root, ".git", "hooks"),
  ]))];
}

export function sandboxFilesystemConfig(paths: GuardPaths, extraWriteRoots: readonly string[] = []): NonNullable<SandboxRuntimeConfig["filesystem"]> {
  const approvedReadOnlyRoots = new Set(extraWriteRoots);
  return {
    // Keep sandbox-runtime's .git/config mandatory deny even when a scoped
    // approval temporarily reopens the surrounding .git metadata root.
    // Git hooks remain mandatory-denied by sandbox-runtime in all cases.
    allowGitConfig: false,
    denyRead: [...paths.sensitiveDirectories],
    allowWrite: [...new Set([...paths.allowedWriteRoots, ...extraWriteRoots])],
    denyWrite: [
      ...paths.sensitiveDirectories,
      ...paths.readOnlyDirectories.filter((readOnly) => !approvedReadOnlyRoots.has(readOnly)),
      ...gitMandatoryDenyWritePaths(paths),
    ],
  };
}

export function supportsPerExecutionFilesystemPolicy(): boolean {
  return supportedPlatform() && (process.platform === "darwin" || process.platform === "linux");
}

export function createSandboxedBashOperations(
  paths?: GuardPathsSource,
  extraWriteRoots?: readonly string[],
  sessionId = DEFAULT_SANDBOX_SESSION,
  onNetworkDenial?: (command: string, kind: NetworkDenialKind) => void,
): BashOperations {
  const capturedExtraWriteRoots = extraWriteRoots ? [...extraWriteRoots] : undefined;
  return {
    async exec(command, cwd, { onData, signal, timeout, env }) {
      if (!existsSync(cwd)) throw new Error(`working directory does not exist: ${cwd}`);
      let customConfig: Partial<SandboxRuntimeConfig> | undefined;
      if (capturedExtraWriteRoots?.length) {
        if (!supportsPerExecutionFilesystemPolicy()) {
          throw new Error(`pi-guard per-execution filesystem policy is not supported on ${process.platform}`);
        }
        if (!paths) throw new Error("pi-guard per-execution filesystem policy is missing current baseline paths");
        const currentPaths = typeof paths === "function" ? paths() : paths;
        customConfig = { filesystem: sandboxFilesystemConfig(currentPaths, capturedExtraWriteRoots) };
      }
      const worker = sandboxWorkers.get(sessionId);
      if (!worker) throw new Error(`pi-guard sandbox worker is not initialized for session ${sessionId}`);
      const result = await worker.execute({ command, cwd, env, timeout, signal, onData, customConfig });
      const denialKind: NetworkDenialKind | undefined = looksLikeSandboxNetworkDenial(result.stderrTail)
        ? "signature"
        : looksLikeDynamicPackageNetworkCommand(command) ? "dynamic-package-manager" : undefined;
      if (result.exitCode !== 0 && sandboxWorkerNetworks.get(sessionId)?.networkMode !== "direct" && denialKind) {
        onData(Buffer.from(denialKind === "signature" ? NETWORK_POLICY_DIAGNOSTIC : DYNAMIC_PACKAGE_NETWORK_POLICY_DIAGNOSTIC));
        onNetworkDenial?.(command, denialKind);
      }
      return { exitCode: result.exitCode };
    },
  };
}

function approvedNetworkPolicy(baseline: SandboxNetworkPolicy, profile: ApprovedNetworkProfile): SandboxNetworkPolicy {
  if (profile.protocolClass === "raw-direct") {
    return { ...baseline, networkMode: "direct", allowDomains: [], denyDomains: [] };
  }
  return {
    ...baseline,
    networkMode: "proxy",
    allowDomains: [...new Set([...baseline.allowDomains, ...profile.hosts])],
    denyDomains: [...baseline.denyDomains],
  };
}

/**
 * Execute one approved network call in a fresh worker. The session baseline
 * worker is never mutated, so concurrent calls cannot borrow this capability.
 */
export function createEphemeralNetworkBashOperations(
  paths: GuardPathsSource,
  baselineNetwork: SandboxNetworkPolicy,
  profile: ApprovedNetworkProfile,
  extraWriteRoots: readonly string[] = [],
): BashOperations {
  const capturedRoots = [...extraWriteRoots];
  const capturedProfile: ApprovedNetworkProfile = {
    ...profile,
    hosts: [...profile.hosts],
    rawTargets: [...profile.rawTargets],
  };
  return {
    async exec(command, cwd, { onData, signal, timeout, env }) {
      if (!existsSync(cwd)) throw new Error(`working directory does not exist: ${cwd}`);
      const currentPaths = typeof paths === "function" ? paths() : paths;
      const config = sandboxConfig(currentPaths, approvedNetworkPolicy(baselineNetwork, capturedProfile));
      config.filesystem = sandboxFilesystemConfig(currentPaths, capturedRoots);
      const broker = capturedProfile.protocolClass === "raw-direct" ? undefined : await startNetworkBroker(capturedProfile);
      try {
        if (broker && config.network) {
          config.network.parentProxy = { http: broker.proxyUrl, https: broker.proxyUrl, noProxy: "" };
        }
        const worker = await SessionSandboxWorker.start(`ephemeral-${randomUUID()}`, config);
        try {
          const effectiveTimeout = capturedProfile.protocolClass === "raw-direct"
            ? Math.min(timeout && timeout > 0 ? timeout : 300, 300)
            : timeout;
          const executionCommand = capturedProfile.protocolClass === "local-service"
            ? `export NO_PROXY= no_proxy=; ${command}`
            : command;
          const result = await worker.execute({ command: executionCommand, cwd, env, timeout: effectiveTimeout, signal, onData });
          return { exitCode: result.exitCode };
        } finally {
          await worker.stop();
        }
      } finally {
        await broker?.close();
      }
    },
  };
}

export function createDeniedBashOperations(reason: string): BashOperations {
  return { async exec() { throw new Error(`pi-guard blocked command: ${reason}`); } };
}
