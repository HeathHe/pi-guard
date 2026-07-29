import { homedir, tmpdir } from "node:os";
import { isAbsolute, resolve } from "node:path";
import type { GuardMode } from "./mode.ts";
import { analyzeBash, type BashAnalysis, type BashCommand } from "./bash-parser.ts";
import { checkWorkspacePath, isSensitivePath, isWithin } from "./paths.ts";

export type PolicyDecision = { action: "allow" | "confirm" | "deny"; reason: string };
const ALLOW: PolicyDecision = { action: "allow", reason: "allowed by guard mode" };
const hardCommands = new Set(["sudo", "doas", "shutdown", "reboot", "mount", "umount"]);
const wrappers = new Set(["command", "exec", "env", "nohup", "xargs"]);
const mutatingCommands = new Set(["rm", "mv", "cp", "touch", "mkdir", "chmod", "chown", "tee", "truncate", "install", "ln"]);

const baseName = (name: string): string => name.split("/").at(-1) ?? name;
function unquote(word: string): string {
  return word.length >= 2 && ((word.startsWith('"') && word.endsWith('"')) || (word.startsWith("'") && word.endsWith("'")))
    ? word.slice(1, -1)
    : word;
}

function effectiveCommand(command: BashCommand): { name: string; words: string[] } {
  let name = baseName(unquote(command.name));
  let words = command.words.map(unquote);
  let remaining = words.length + 1;
  while (wrappers.has(name) && words.length > 0 && remaining-- > 0) {
    const index = words.findIndex((word) => !word.startsWith("-") && !(name === "env" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)));
    if (index < 0) break;
    name = baseName(words[index]);
    words = words.slice(index + 1);
  }
  return { name, words };
}

function expandsToAllowedPath(raw: string, workspace: string): boolean {
  const word = unquote(raw);
  if (!word || word.startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) return true;
  const pathLike = isAbsolute(word) || word === ".." || word.startsWith("../") || word.includes("/../") || word.startsWith("~/");
  if (!pathLike) return true;
  const expanded = word.startsWith("~/") ? resolve(homedir(), word.slice(2)) : resolve(workspace, word);
  return [resolve(workspace), resolve(tmpdir())].some((root) => isWithin(expanded, root));
}

export function evaluateBashAnalysis(analysis: BashAnalysis, workspace: string): PolicyDecision {
  for (const command of analysis.commands) {
    const effective = effectiveCommand(command);
    if (hardCommands.has(effective.name)) return { action: "deny", reason: `hard-deny command: ${effective.name}` };
    if (effective.name === "rm") {
      const flags = effective.words.filter((word) => word.startsWith("-")).join("");
      const recursive = /r|recursive/.test(flags);
      const force = /f|force/.test(flags);
      if (recursive && force) return { action: "deny", reason: "hard-deny recursive forced removal" };
    }
    if (mutatingCommands.has(effective.name)) {
      for (const word of effective.words) {
        if (!expandsToAllowedPath(word, workspace)) return { action: "deny", reason: `obvious out-of-workspace path: ${word}` };
      }
    }
  }
  for (const match of analysis.source.matchAll(/(?:^|[^<])(?:>>?|&>)\s*(["']?)([^\s;"']+)/g)) {
    const path = match[2];
    if (!expandsToAllowedPath(path, workspace)) return { action: "deny", reason: `out-of-workspace redirect: ${path}` };
  }
  return ALLOW;
}

export async function decideBash(command: string, mode: GuardMode, workspace: string): Promise<PolicyDecision> {
  if (mode === "yolo") return ALLOW;
  let analysis: BashAnalysis;
  try {
    analysis = await analyzeBash(command);
  } catch (error) {
    return { action: "deny", reason: `Bash parser failed closed: ${error instanceof Error ? error.message : String(error)}` };
  }
  const hard = evaluateBashAnalysis(analysis, workspace);
  if (hard.action === "deny") return hard;
  return mode === "safe" ? { action: "confirm", reason: `run Bash in OS sandbox: ${command}` } : ALLOW;
}

function pathValues(value: unknown, key = ""): string[] {
  if (Array.isArray(value)) return value.flatMap((item) => pathValues(item, key));
  if (!value || typeof value !== "object") {
    return typeof value === "string" && /^(path|file|filename|filePath|targetPath|directory|cwd)$/i.test(key) ? [value] : [];
  }
  return Object.entries(value as Record<string, unknown>).flatMap(([nestedKey, nested]) => pathValues(nested, nestedKey));
}

export interface ToolPolicyInput { toolName: string; input: Record<string, unknown>; mode: GuardMode; cwd: string; workspace: string; }
export async function decideTool(input: ToolPolicyInput): Promise<PolicyDecision> {
  if (input.mode === "yolo") return ALLOW;
  if (input.toolName === "bash") return decideBash(String(input.input.command ?? ""), input.mode, input.workspace);
  if (input.toolName === "read") {
    const path = input.input.path;
    if (typeof path !== "string") return { action: "deny", reason: "read.path is required" };
    if (await isSensitivePath(path, input.cwd)) return { action: "deny", reason: `sensitive path is denied: ${path}` };
    if (input.mode === "safe") {
      const checked = await checkWorkspacePath(path, input.cwd, input.workspace);
      if (!checked.allowed) return { action: "confirm", reason: `read outside workspace: ${checked.canonical}` };
    }
    return ALLOW;
  }
  if (input.toolName === "write" || input.toolName === "edit") {
    const path = input.input.path;
    if (typeof path !== "string") return { action: "deny", reason: `${input.toolName}.path is required` };
    const checked = await checkWorkspacePath(path, input.cwd, input.workspace);
    if (!checked.allowed) return { action: "deny", reason: `path escapes workspace: ${checked.canonical}` };
    return input.mode === "safe" ? { action: "confirm", reason: `${input.toolName} ${checked.canonical}` } : ALLOW;
  }
  const paths = pathValues(input.input);
  for (const path of paths) {
    const checked = await checkWorkspacePath(path, input.cwd, input.workspace);
    if (!checked.allowed) return { action: "deny", reason: `path-bearing tool ${input.toolName} escapes workspace: ${checked.canonical}` };
  }
  return ALLOW;
}
