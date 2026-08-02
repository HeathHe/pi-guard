import { createHash } from "node:crypto";
import { lstat } from "node:fs/promises";
import { dirname } from "node:path";
import type { GuardMode } from "./mode.ts";
import { analyzeBash, type BashAnalysis, type BashCommand } from "./bash-parser.ts";
import { canonicalizePath, checkPathWithinRoots, checkWorkspacePath, isSensitivePath, isWithin, type GuardPaths } from "./paths.ts";

export interface WriteRootApproval {
  toolName: string;
  canonicalRoots: string[];
  canonicalPaths: string[];
  summary: string;
}

export interface ExactApproval {
  toolName: string;
  grantKey: string;
  canonicalPaths: string[];
  summary: string;
  authorizationTargets: string[];
  policyReason: string;
}

export type PolicyDecision =
  | { action: "allow"; reason: string }
  | { action: "confirm"; reason: string; approval: ExactApproval }
  | { action: "deny"; reason: string }
  | { action: "approve-write-root"; reason: string; approval: WriteRootApproval };

const ALLOW: PolicyDecision = { action: "allow", reason: "allowed by guard mode" };
const SUMMARY_LIMIT = 4096;
const TARGET_LIMIT = 2048;

function truncateForDisplay(value: string, limit: number): string {
  return value.length <= limit ? value : `${value.slice(0, Math.max(0, limit - 20))}… [${value.length} chars]`;
}

function textStatistics(value: unknown): string {
  if (typeof value !== "string") return "content not supplied";
  const lines = value.length === 0 ? 0 : value.split(/\r?\n/).length;
  return `${lines} line${lines === 1 ? "" : "s"}, ${value.length} character${value.length === 1 ? "" : "s"}`;
}

function redactCommandForDisplay(command: string): string {
  return command
    .replace(/\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)=(?:"[^"]*"|'[^']*'|[^\s]+)/gi, "$1=[REDACTED]")
    .replace(/(--(?:access-token|api-key|auth-token|password|passwd|secret|token))(?:=|\s+)(?:"[^"]*"|'[^']*'|[^\s]+)/gi, "$1=[REDACTED]")
    .replace(/\b(authorization:\s*bearer)\s+[^\s]+/gi, "$1 [REDACTED]")
    .replace(/(https?:\/\/)[^@\s/]+@/gi, "$1[REDACTED]@");
}

function editStatistics(input: Record<string, unknown>): string {
  if (Array.isArray(input.edits)) {
    const replacements = input.edits.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object");
    const oldText = replacements.map((item) => typeof item.oldText === "string" ? item.oldText : "").join("");
    const newText = replacements.map((item) => typeof item.newText === "string" ? item.newText : "").join("");
    return `${replacements.length} replacement${replacements.length === 1 ? "" : "s"}; old text: ${textStatistics(oldText)}; new text: ${textStatistics(newText)}`;
  }
  return `old text: ${textStatistics(input.oldText)}; new text: ${textStatistics(input.newText)}`;
}

function toolMutationSummary(toolName: "write" | "edit", canonicalPath: string, input: Record<string, unknown>): string {
  const details = toolName === "write" ? `content: ${textStatistics(input.content)}` : editStatistics(input);
  return truncateForDisplay(`${toolName}: ${canonicalPath} (${details})`, SUMMARY_LIMIT);
}

function exactApprovalDecision(
  toolName: string,
  grantKey: string,
  canonicalPaths: string[],
  summary: string,
  authorizationTargets: string[],
  reason: string,
): PolicyDecision {
  return {
    action: "confirm",
    reason,
    approval: {
      toolName,
      grantKey,
      canonicalPaths,
      summary: truncateForDisplay(summary, SUMMARY_LIMIT),
      authorizationTargets: authorizationTargets.map((target) => truncateForDisplay(target, TARGET_LIMIT)),
      policyReason: truncateForDisplay(reason, SUMMARY_LIMIT),
    },
  };
}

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
  /** Canonical ancestor repository root or linked-worktree common metadata directory outside the workspace. */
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

async function approvalDecision(toolName: string, summary: string, candidates: ApprovalCandidate[], reason: string): Promise<PolicyDecision> {
  const canonicalPaths = [...new Set(candidates.map((item) => item.canonicalPath))];
  const canonicalRoots = [...new Set(await Promise.all(candidates.map(canonicalApprovalRoot)))];
  return {
    action: "approve-write-root",
    reason,
    approval: { toolName, canonicalRoots, canonicalPaths, summary: truncateForDisplay(summary, SUMMARY_LIMIT) },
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
export async function evaluateBashAnalysis(
  analysis: BashAnalysis,
  mode: Exclude<GuardMode, "yolo">,
  policy: RuntimePolicy,
  toolName = "bash",
): Promise<PolicyDecision> {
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
    return approvalDecision(toolName, `Bash: ${analysis.source}`, candidates, "Bash may write outside the currently allowed roots");
  }

  if (mode === "safe" && commands.length > 0) {
    const allowed = new Set(policy.allowCommands);
    if (commands.every((command) => allowed.has(command.name))) {
      return { action: "allow", reason: "all effective commands are configured for safe-mode auto-approval" };
    }
  }
  if (mode !== "safe") return ALLOW;
  const commandDigest = createHash("sha256").update(analysis.source).digest("hex");
  const redactedCommand = redactCommandForDisplay(analysis.source);
  const displayedCommand = truncateForDisplay(redactedCommand, TARGET_LIMIT);
  const redactionNotice = redactedCommand === analysis.source ? "" : " (secret-like values redacted from display)";
  return exactApprovalDecision(
    toolName,
    `command-sha256:${commandDigest}`,
    [],
    `Bash command${redactionNotice}: ${displayedCommand}`,
    [`exact command (${analysis.source.length} characters; display may be redacted/truncated): ${JSON.stringify(displayedCommand)}`],
    "run Bash in the OS sandbox",
  );
}

export async function decideBash(command: string, mode: GuardMode, policy: RuntimePolicy, toolName = "bash"): Promise<PolicyDecision> {
  if (mode === "yolo") return ALLOW;
  let analysis: BashAnalysis;
  try {
    analysis = await analyzeBash(command);
  } catch (error) {
    return { action: "deny", reason: `Bash parser failed closed: ${error instanceof Error ? error.message : String(error)}` };
  }
  return evaluateBashAnalysis(analysis, mode, policy, toolName);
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
      if (!checked.allowed) {
        return exactApprovalDecision(
          input.toolName,
          `exact-path:${checked.canonical}`,
          [checked.canonical],
          `read: ${checked.canonical}`,
          [`exact path: ${checked.canonical}`],
          `read outside workspace: ${checked.canonical}`,
        );
      }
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
    const summary = toolMutationSummary(input.toolName, checked.canonical, input.input);
    if (!checked.allowed) {
      return approvalDecision(input.toolName, summary, [{ canonicalPath: checked.canonical, directory: false }], `${input.toolName} targets a path outside the currently allowed roots`);
    }
    return input.mode === "safe"
      ? exactApprovalDecision(
        input.toolName,
        `exact-path:${checked.canonical}`,
        [checked.canonical],
        summary,
        [`exact path: ${checked.canonical}`],
        `${input.toolName} targets an allowed write path in safe mode`,
      )
      : ALLOW;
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
    return approvalDecision(input.toolName, `${input.toolName}: path-bearing tool call`, candidates, `path-bearing tool ${input.toolName} targets a path outside the currently allowed roots`);
  }
  return ALLOW;
}
