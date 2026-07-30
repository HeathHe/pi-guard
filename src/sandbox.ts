import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { SandboxManager, type SandboxRuntimeConfig } from "@anthropic-ai/sandbox-runtime";
import type { BashOperations } from "@earendil-works/pi-coding-agent";
import type { GuardPaths } from "./paths.ts";

export function sandboxConfig(paths: GuardPaths, allowDomains: string[]): SandboxRuntimeConfig {
  return {
    network: { allowedDomains: [...allowDomains], deniedDomains: [] },
    filesystem: {
      denyRead: [...paths.sensitiveDirectories],
      allowWrite: [...paths.allowedWriteRoots],
      denyWrite: [...paths.sensitiveDirectories],
    },
  };
}

export async function initializeSandbox(paths: GuardPaths, allowDomains: string[]): Promise<void> {
  if (!SandboxManager.isSupportedPlatform()) throw new Error(`sandbox-runtime does not support ${process.platform}`);
  await SandboxManager.initialize(sandboxConfig(paths, allowDomains));
}

/** Filesystem policy is intentionally never hot-updated through this function. */
export async function updateSandboxNetwork(paths: GuardPaths, allowDomains: string[]): Promise<void> {
  await SandboxManager.updateConfig(sandboxConfig(paths, allowDomains));
}

export async function resetSandbox(): Promise<void> { if (SandboxManager.isSandboxingEnabled()) await SandboxManager.reset(); }

function killTree(child: ReturnType<typeof spawn>): void {
  if (!child.pid) return;
  try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
}

export function createSandboxedBashOperations(): BashOperations {
  return {
    async exec(command, cwd, { onData, signal, timeout, env }) {
      if (!existsSync(cwd)) throw new Error(`working directory does not exist: ${cwd}`);
      const wrappedCommand = await SandboxManager.wrapWithSandbox(command);
      return new Promise((resolve, reject) => {
        const child = spawn("bash", ["-c", wrappedCommand], { cwd, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
        let timedOut = false;
        const timer = timeout && timeout > 0 ? setTimeout(() => { timedOut = true; killTree(child); }, timeout * 1000) : undefined;
        child.stdout?.on("data", onData); child.stderr?.on("data", onData);
        const abort = () => killTree(child);
        signal?.addEventListener("abort", abort, { once: true });
        child.once("error", (error) => { if (timer) clearTimeout(timer); signal?.removeEventListener("abort", abort); reject(error); });
        child.once("close", (code) => {
          if (timer) clearTimeout(timer); signal?.removeEventListener("abort", abort);
          if (signal?.aborted) reject(new Error("aborted"));
          else if (timedOut) reject(new Error(`timeout:${timeout}`));
          else resolve({ exitCode: code });
        });
      });
    },
  };
}

export function createDeniedBashOperations(reason: string): BashOperations {
  return { async exec() { throw new Error(`pi-guard blocked command: ${reason}`); } };
}
