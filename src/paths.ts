import { lstat, realpath } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

export const sensitiveDirectories = (home = homedir()): string[] => [".ssh", ".aws", ".gnupg"].map((name) => join(home, name));

function expandHome(input: string, home = homedir()): string {
  return input === "~" ? home : input.startsWith("~" + sep) ? join(home, input.slice(2)) : input;
}

export async function canonicalizePath(input: string, cwd: string, home = homedir()): Promise<string> {
  const absolute = resolve(cwd, expandHome(input, home));
  let cursor = absolute;
  const missing: string[] = [];
  for (;;) {
    try {
      await lstat(cursor);
      const base = await realpath(cursor);
      return missing.reduceRight((current, part) => join(current, part), base);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      const parent = dirname(cursor);
      if (parent === cursor) throw error;
      missing.push(cursor.slice(parent.length + (parent.endsWith(sep) ? 0 : 1)));
      cursor = parent;
    }
  }
}

export function isWithin(candidate: string, boundary: string): boolean {
  const path = relative(boundary, candidate);
  return path === "" || (!path.startsWith(".." + sep) && path !== ".." && !isAbsolute(path));
}

export interface GuardPaths {
  workspace: string;
  homeDirectory: string;
  tempDirectory: string;
  sensitiveDirectories: string[];
  readOnlyDirectories: string[];
  workspaceMetadataDirectories: string[];
  /** Git roots whose config and hooks remain denied even during scoped metadata approval. */
  gitProtectionRoots: string[];
  writableDirectories: string[];
  allowedWriteRoots: string[];
}

export interface BroadWritableDirectoryDiagnostic {
  path: string;
  reason: "filesystem-root" | "contains-home-directory";
}

/** Diagnose canonical configured roots that make most or all user files writable. */
export function diagnoseBroadWritableDirectories(
  writableDirectories: string[],
  canonicalHome: string,
): BroadWritableDirectoryDiagnostic[] {
  return writableDirectories.flatMap<BroadWritableDirectoryDiagnostic>((path) => {
    if (dirname(path) === path) return [{ path, reason: "filesystem-root" as const }];
    if (isWithin(canonicalHome, path)) return [{ path, reason: "contains-home-directory" as const }];
    return [];
  });
}

function unique(paths: string[]): string[] { return [...new Set(paths)]; }

/** Prepare every policy and sandbox root through the same canonicalization path. */
export async function prepareGuardPaths(
  workspace: string,
  configuredSensitiveDirectories: string[],
  configuredWritableDirectories: string[],
  home = homedir(),
  temporaryDirectory = tmpdir(),
  configuredReadOnlyDirectories: string[] = [],
  protectWorkspaceMetadata = true,
): Promise<GuardPaths> {
  const canonicalWorkspace = await canonicalizePath(workspace, workspace, home);
  const canonicalHome = await canonicalizePath(home, canonicalWorkspace, home);
  const canonicalTemp = await canonicalizePath(temporaryDirectory, canonicalWorkspace, home);
  const sensitive = await Promise.all(configuredSensitiveDirectories.map((path) => canonicalizePath(path, canonicalWorkspace, home)));
  const configuredReadOnly = await Promise.all(configuredReadOnlyDirectories.map((path) => canonicalizePath(path, canonicalWorkspace, home)));
  const workspaceGitMetadata = await canonicalizePath(join(canonicalWorkspace, ".git"), canonicalWorkspace, home);
  const workspaceMetadataDirectories = protectWorkspaceMetadata
    ? [
      workspaceGitMetadata,
      ...await Promise.all([".agents", ".codex"].map((name) => canonicalizePath(join(canonicalWorkspace, name), canonicalWorkspace, home))),
    ]
    : [];
  const writable = await Promise.all(configuredWritableDirectories.map((path) => canonicalizePath(path, canonicalWorkspace, home)));
  const writableDirectories = unique(writable);
  return {
    workspace: canonicalWorkspace,
    homeDirectory: canonicalHome,
    tempDirectory: canonicalTemp,
    sensitiveDirectories: unique(sensitive),
    readOnlyDirectories: unique([...configuredReadOnly, ...workspaceMetadataDirectories]),
    workspaceMetadataDirectories: unique(workspaceMetadataDirectories),
    gitProtectionRoots: [workspaceGitMetadata],
    writableDirectories,
    allowedWriteRoots: unique([canonicalWorkspace, canonicalTemp, ...writableDirectories]),
  };
}

export async function resolveWorkspace(cwd: string): Promise<string> { return realpath(cwd); }

export async function checkPathWithinRoots(input: string, cwd: string, roots: string[]): Promise<{ allowed: boolean; canonical: string }> {
  const canonical = await canonicalizePath(input, cwd);
  return { allowed: roots.some((root) => isWithin(canonical, root)), canonical };
}

export async function checkWorkspacePath(input: string, cwd: string, workspace: string): Promise<{ allowed: boolean; canonical: string }> {
  return checkPathWithinRoots(input, cwd, [workspace]);
}

export async function isSensitivePath(input: string, cwd: string, home = homedir(), roots?: string[]): Promise<boolean> {
  const canonical = await canonicalizePath(input, cwd, home);
  const dirs = roots ?? await Promise.all(sensitiveDirectories(home).map((path) => canonicalizePath(path, cwd, home)));
  return dirs.some((directory) => isWithin(canonical, directory));
}
