import { lstat } from "node:fs/promises";
import { dirname } from "node:path";
import type { GuardMode } from "./mode.ts";
import { analyzeBash, type BashAnalysis, type BashCommand } from "./bash-parser.ts";
import { canonicalizePath, checkPathWithinRoots, checkWorkspacePath, isSensitivePath, isWithin, type GuardPaths } from "./paths.ts";

export interface WriteRootApproval {
  canonicalRoots: string[];
  canonicalPaths: string[];
  summary: string;
}

export type PolicyDecision =
  | { action: "allow"; reason: string }
  | { action: "confirm"; reason: string }
  | { action: "deny"; reason: string }
  | { action: "approve-write-root"; reason: string; approval: WriteRootApproval };

const ALLOW: PolicyDecision = { action: "allow", reason: "allowed by guard mode" };
const hardCommands = new Set(["sudo", "doas", "shutdown", "reboot", "mount", "umount"]);
const wrappers = new Set(["command", "exec", "env", "nohup", "xargs"]);
const mutatingCommands = new Set(["rm", "mv", "cp", "touch", "mkdir", "chmod", "chown", "tee", "truncate", "install", "ln"]);
const mutatingGitSubcommands = new Set([
  "add", "am", "apply", "bisect", "branch", "checkout", "cherry-pick", "clean", "clone", "commit", "fetch", "gc", "init",
  "merge", "mv", "notes", "prune", "pull", "rebase", "reflog", "remote", "repack", "reset", "restore", "revert", "rm", "stash",
  "switch", "symbolic-ref", "tag", "update-ref", "worktree",
]);

export interface RuntimePolicy {
  allowCommands: string[];
  denyCommands: string[];
  paths: GuardPaths;
  externalGitMetadataRoot?: string;
}

interface ApprovalCandidate { canonicalPath: string; directory: boolean }

const baseName = (name: string): string => name.split("/").at(-1) ?? name;
function unquote(word: string): string {
  return word.length >= 2 && ((word.startsWith('"') && word.endsWith('"')) || (word.startsWith("'") && word.endsWith("'")))
    ? word.slice(1, -1)
    : word;
}

function wrappedCommandIndex(wrapper: string, words: string[]): number {
  const optionTakesValue = wrapper === "env"
    ? new Set(["-u", "--unset", "-C", "--chdir", "-S", "--split-string"])
    : wrapper === "xargs"
      ? new Set(["-E", "--eof", "-I", "--replace", "-L", "--max-lines", "-n", "--max-args", "-P", "--max-procs", "-s", "--max-chars"])
      : wrapper === "exec"
        ? new Set(["-a"])
        : new Set<string>();
  let skipValue = false;
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];
    if (skipValue) { skipValue = false; continue; }
    if (wrapper === "env" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) continue;
    if (word === "--") return index + 1 < words.length ? index + 1 : -1;
    if (word.startsWith("-")) {
      if (optionTakesValue.has(word)) skipValue = true;
      continue;
    }
    return index;
  }
  return -1;
}

function effectiveCommand(command: BashCommand): { name: string; words: string[] } {
  let name = baseName(unquote(command.name));
  let words = command.words.map(unquote);
  if (words[0] === unquote(command.name)) words = words.slice(1);
  let remaining = words.length + 1;
  while (wrappers.has(name) && words.length > 0 && remaining-- > 0) {
    const index = wrappedCommandIndex(name, words);
    if (index < 0) break;
    name = baseName(words[index]);
    words = words.slice(index + 1);
  }
  return { name, words };
}

function gitSubcommand(words: string[]): string | undefined {
  const optionsWithValues = new Set(["-C", "-c", "--config-env", "--exec-path", "--git-dir", "--namespace", "--super-prefix", "--work-tree"]);
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];
    if (word === "--") return words[index + 1];
    if (optionsWithValues.has(word)) { index += 1; continue; }
    if (word.startsWith("--") && word.includes("=")) continue;
    if (word.startsWith("-")) continue;
    return word;
  }
  return undefined;
}

async function canonicalApprovalRoot(candidate: ApprovalCandidate): Promise<string> {
  if (candidate.directory) return candidate.canonicalPath;
  try {
    if ((await lstat(candidate.canonicalPath)).isDirectory()) return candidate.canonicalPath;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  return dirname(candidate.canonicalPath);
}

async function approvalDecision(summary: string, candidates: ApprovalCandidate[], reason: string): Promise<PolicyDecision> {
  const canonicalPaths = [...new Set(candidates.map((item) => item.canonicalPath))];
  const canonicalRoots = [...new Set(await Promise.all(candidates.map(canonicalApprovalRoot)))];
  return {
    action: "approve-write-root",
    reason,
    approval: { canonicalRoots, canonicalPaths, summary: summary.slice(0, 4096) },
  };
}

async function mutationCandidate(raw: string, policy: RuntimePolicy): Promise<ApprovalCandidate | undefined> {
  const word = unquote(raw);
  if (!word || word.startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) return undefined;
  return { canonicalPath: await canonicalizePath(word, policy.paths.workspace), directory: false };
}

function isSensitiveWritePath(canonicalPath: string, policy: RuntimePolicy): boolean {
  return policy.paths.sensitiveDirectories.some((root) => isWithin(canonicalPath, root));
}

function isAllowedWritePath(canonicalPath: string, policy: RuntimePolicy): boolean {
  return policy.paths.allowedWriteRoots.some((root) => isWithin(canonicalPath, root));
}

/**
 * Evaluate an already-validated AST. Unoverrideable command denials complete
 * before the only escalation class: writes beyond the current canonical roots.
 */
export async function evaluateBashAnalysis(analysis: BashAnalysis, mode: Exclude<GuardMode, "yolo">, policy: RuntimePolicy): Promise<PolicyDecision> {
  const commands = analysis.commands.map(effectiveCommand);

  for (const effective of commands) {
    if (hardCommands.has(effective.name)) return { action: "deny", reason: `hard-deny command: ${effective.name}` };
    if (effective.name === "rm") {
      const flags = effective.words.filter((word) => word.startsWith("-")).join("");
      const recursive = /r|recursive/.test(flags);
      const force = /f|force/.test(flags);
      if (recursive && force) return { action: "deny", reason: "hard-deny recursive forced removal" };
    }
  }

  const denied = new Set(policy.denyCommands);
  for (const command of commands) {
    if (denied.has(command.name)) return { action: "deny", reason: `configured deny command: ${command.name}` };
  }

  const candidates: ApprovalCandidate[] = [];
  for (const effective of commands) {
    if (mutatingCommands.has(effective.name)) {
      for (const word of effective.words) {
        const candidate = await mutationCandidate(word, policy);
        if (!candidate) continue;
        if (isSensitiveWritePath(candidate.canonicalPath, policy)) {
          return { action: "deny", reason: `sensitive write path is denied: ${candidate.canonicalPath}` };
        }
        if (!isAllowedWritePath(candidate.canonicalPath, policy)) candidates.push(candidate);
      }
    }
    if (effective.name === "git" && policy.externalGitMetadataRoot && mutatingGitSubcommands.has(gitSubcommand(effective.words) ?? "")) {
      if (isSensitiveWritePath(policy.externalGitMetadataRoot, policy)) {
        return { action: "deny", reason: `sensitive Git metadata path is denied: ${policy.externalGitMetadataRoot}` };
      }
      if (!isAllowedWritePath(policy.externalGitMetadataRoot, policy)) {
        candidates.push({ canonicalPath: policy.externalGitMetadataRoot, directory: true });
      }
    }
  }

  for (const match of analysis.source.matchAll(/(?:^|[^<])(?:>>?|&>)\s*(["']?)([^\s;"']+)/g)) {
    const canonicalPath = await canonicalizePath(match[2], policy.paths.workspace);
    if (isSensitiveWritePath(canonicalPath, policy)) {
      return { action: "deny", reason: `sensitive redirect path is denied: ${canonicalPath}` };
    }
    if (!isAllowedWritePath(canonicalPath, policy)) candidates.push({ canonicalPath, directory: false });
  }

  if (candidates.length > 0) {
    return approvalDecision(`Bash: ${analysis.source}`, candidates, "Bash may write outside the currently allowed roots");
  }

  if (mode === "safe" && commands.length > 0) {
    const allowed = new Set(policy.allowCommands);
    if (commands.every((command) => allowed.has(command.name))) {
      return { action: "allow", reason: "all effective commands are configured for safe-mode auto-approval" };
    }
  }
  return mode === "safe" ? { action: "confirm", reason: `run Bash in OS sandbox: ${analysis.source}` } : ALLOW;
}

export async function decideBash(command: string, mode: GuardMode, policy: RuntimePolicy): Promise<PolicyDecision> {
  if (mode === "yolo") return ALLOW;
  let analysis: BashAnalysis;
  try {
    analysis = await analyzeBash(command);
  } catch (error) {
    return { action: "deny", reason: `Bash parser failed closed: ${error instanceof Error ? error.message : String(error)}` };
  }
  return evaluateBashAnalysis(analysis, mode, policy);
}

interface PathValue { value: string; directory: boolean }
function pathValues(value: unknown, key = ""): PathValue[] {
  if (Array.isArray(value)) return value.flatMap((item) => pathValues(item, key));
  if (!value || typeof value !== "object") {
    return typeof value === "string" && /^(path|file|filename|filePath|targetPath|directory|cwd)$/i.test(key)
      ? [{ value, directory: /^(directory|cwd)$/i.test(key) }]
      : [];
  }
  return Object.entries(value as Record<string, unknown>).flatMap(([nestedKey, nested]) => pathValues(nested, nestedKey));
}

export interface ToolPolicyInput {
  toolName: string;
  input: Record<string, unknown>;
  mode: GuardMode;
  cwd: string;
  policy: RuntimePolicy;
}

export async function decideTool(input: ToolPolicyInput): Promise<PolicyDecision> {
  if (input.mode === "yolo") return ALLOW;
  if (input.toolName === "bash") return decideBash(String(input.input.command ?? ""), input.mode, input.policy);
  if (input.toolName === "read") {
    const path = input.input.path;
    if (typeof path !== "string") return { action: "deny", reason: "read.path is required" };
    if (await isSensitivePath(path, input.cwd, undefined, input.policy.paths.sensitiveDirectories)) {
      return { action: "deny", reason: `sensitive path is denied: ${path}` };
    }
    if (input.mode === "safe") {
      const checked = await checkWorkspacePath(path, input.cwd, input.policy.paths.workspace);
      if (!checked.allowed) return { action: "confirm", reason: `read outside workspace: ${checked.canonical}` };
    }
    return ALLOW;
  }
  if (input.toolName === "write" || input.toolName === "edit") {
    const path = input.input.path;
    if (typeof path !== "string") return { action: "deny", reason: `${input.toolName}.path is required` };
    const checked = await checkPathWithinRoots(path, input.cwd, input.policy.paths.allowedWriteRoots);
    if (isSensitiveWritePath(checked.canonical, input.policy)) {
      return { action: "deny", reason: `sensitive write path is denied: ${checked.canonical}` };
    }
    if (!checked.allowed) {
      return approvalDecision(`${input.toolName}: ${checked.canonical}`, [{ canonicalPath: checked.canonical, directory: false }], `${input.toolName} targets a path outside the currently allowed roots`);
    }
    return input.mode === "safe" ? { action: "confirm", reason: `${input.toolName} ${checked.canonical}` } : ALLOW;
  }
  const candidates: ApprovalCandidate[] = [];
  for (const path of pathValues(input.input)) {
    const checked = await checkPathWithinRoots(path.value, input.cwd, input.policy.paths.allowedWriteRoots);
    if (isSensitiveWritePath(checked.canonical, input.policy)) {
      return { action: "deny", reason: `path-bearing tool targets a sensitive write path: ${checked.canonical}` };
    }
    if (!checked.allowed) candidates.push({ canonicalPath: checked.canonical, directory: path.directory });
  }
  if (candidates.length > 0) {
    return approvalDecision(`${input.toolName}: path-bearing tool call`, candidates, `path-bearing tool ${input.toolName} targets a path outside the currently allowed roots`);
  }
  return ALLOW;
}
