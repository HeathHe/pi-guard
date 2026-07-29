import { lstat, realpath } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

export const sensitiveDirectories = (home = homedir()): string[] => [".ssh", ".aws", ".gnupg"].map((name) => join(home, name));

export async function canonicalizePath(input: string, cwd: string): Promise<string> {
  const absolute = resolve(cwd, input.startsWith("~" + sep) ? join(homedir(), input.slice(2)) : input);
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

export async function resolveWorkspace(cwd: string): Promise<string> { return realpath(cwd); }

export async function checkWorkspacePath(input: string, cwd: string, workspace: string): Promise<{ allowed: boolean; canonical: string }> {
  const canonical = await canonicalizePath(input, cwd);
  return { allowed: isWithin(canonical, workspace), canonical };
}

export async function isSensitivePath(input: string, cwd: string, home = homedir()): Promise<boolean> {
  const canonical = await canonicalizePath(input, cwd);
  const dirs = await Promise.all(sensitiveDirectories(home).map((path) => canonicalizePath(path, cwd)));
  return dirs.some((directory) => isWithin(canonical, directory));
}
