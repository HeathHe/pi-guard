import { readFile, stat } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { canonicalizePath, isWithin } from "./paths.ts";

const GITDIR_PREFIX = "gitdir:";

async function readSmallText(path: string, label: string): Promise<string> {
  const info = await stat(path);
  if (!info.isFile() || info.size > 64 * 1024) throw new Error(`${label} is not a small regular file: ${path}`);
  return readFile(path, "utf8");
}

/**
 * Detect a linked-worktree/submodule-style .git indirection without invoking Git
 * or an unguarded shell. Returns the canonical common metadata directory only
 * when it lives outside the workspace.
 */
export async function detectExternalGitMetadataRoot(workspace: string): Promise<string | undefined> {
  const dotGit = resolve(workspace, ".git");
  let info;
  try {
    info = await stat(dotGit);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  if (info.isDirectory()) return undefined;

  const pointer = (await readSmallText(dotGit, "Git metadata pointer")).trim();
  if (!pointer.toLowerCase().startsWith(GITDIR_PREFIX)) throw new Error(`invalid Git metadata pointer: ${dotGit}`);
  const rawGitDirectory = pointer.slice(pointer.indexOf(":") + 1).trim();
  if (!rawGitDirectory || rawGitDirectory.includes("\0")) throw new Error(`invalid Git metadata directory in ${dotGit}`);
  const gitDirectory = await canonicalizePath(rawGitDirectory, workspace);

  let commonDirectory = gitDirectory;
  const commonPointer = resolve(gitDirectory, "commondir");
  try {
    const rawCommonDirectory = (await readSmallText(commonPointer, "Git common-dir pointer")).trim();
    if (!rawCommonDirectory || rawCommonDirectory.includes("\0")) throw new Error(`invalid Git common-dir pointer: ${commonPointer}`);
    commonDirectory = await canonicalizePath(rawCommonDirectory, dirname(commonPointer));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }

  return isWithin(commonDirectory, workspace) ? undefined : commonDirectory;
}
