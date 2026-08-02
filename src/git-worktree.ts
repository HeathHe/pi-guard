import { readFile, stat } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { canonicalizePath, isWithin } from "./paths.ts";

const GITDIR_PREFIX = "gitdir:";

async function readSmallText(path: string, label: string): Promise<string> {
  const info = await stat(path);
  if (!info.isFile() || info.size > 64 * 1024) throw new Error(`${label} is not a small regular file: ${path}`);
  return readFile(path, "utf8");
}

async function resolveExternalPointerRoot(dotGit: string, repositoryDirectory: string, workspace: string): Promise<string | undefined> {
  const pointer = (await readSmallText(dotGit, "Git metadata pointer")).trim();
  if (!pointer.toLowerCase().startsWith(GITDIR_PREFIX)) throw new Error(`invalid Git metadata pointer: ${dotGit}`);
  const rawGitDirectory = pointer.slice(pointer.indexOf(":") + 1).trim();
  if (!rawGitDirectory || rawGitDirectory.includes("\0")) throw new Error(`invalid Git metadata directory in ${dotGit}`);
  const gitDirectory = await canonicalizePath(rawGitDirectory, repositoryDirectory);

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

/**
 * Detect the canonical write root Git needs outside the workspace without
 * invoking Git or an unguarded shell. This may be an ancestor repository root
 * or a linked-worktree/submodule common metadata directory.
 */
export async function detectExternalGitMetadataRoot(workspace: string): Promise<string | undefined> {
  const dotGit = resolve(workspace, ".git");
  let info;
  try {
    info = await stat(dotGit);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    let ancestor = dirname(workspace);
    while (ancestor !== workspace) {
      const ancestorDotGit = resolve(ancestor, ".git");
      try {
        const ancestorInfo = await stat(ancestorDotGit);
        if (ancestorInfo.isDirectory()) return canonicalizePath(ancestor, workspace);
        return await resolveExternalPointerRoot(ancestorDotGit, ancestor, workspace);
      } catch (ancestorError) {
        if ((ancestorError as NodeJS.ErrnoException).code !== "ENOENT") return undefined;
      }
      const parent = dirname(ancestor);
      if (parent === ancestor) return undefined;
      ancestor = parent;
    }
    return undefined;
  }
  if (info.isDirectory()) return undefined;
  return resolveExternalPointerRoot(dotGit, workspace, workspace);
}
