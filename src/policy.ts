import { createHash } from "node:crypto";
import { lstat } from "node:fs/promises";
import { dirname } from "node:path";
import type { CommandRule, CommandRuleDecision } from "./config.ts";
import type { GuardMode } from "./mode.ts";
import { analyzeBash, type BashAnalysis, type BashCommand } from "./bash-parser.ts";
import {
  commandDigest,
  detectNetworkIntent,
  domainPatternMatches,
  isLocalServiceHost,
  isPrivateOrSpecialAddress,
  looksLikeDynamicPackageNetworkCommand,
  type ApprovedNetworkProfile,
  type NetworkProtocolClass,
} from "./network.ts";
import { canonicalizePath, checkPathWithinRoots, isWithin, type GuardPaths } from "./paths.ts";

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

export interface NetworkApproval extends ApprovedNetworkProfile {
  toolName: string;
  grantKey: string;
  summary: string;
  authorizationTargets: string[];
  policyReason: string;
}

export type PolicyDecision =
  | { action: "allow"; reason: string; network?: NetworkApproval }
  | { action: "confirm"; reason: string; approval: ExactApproval; network?: NetworkApproval }
  | { action: "deny"; reason: string }
  | { action: "approve-write-root"; reason: string; approval: WriteRootApproval; network?: NetworkApproval };

const ALLOW: Extract<PolicyDecision, { action: "allow" }> = { action: "allow", reason: "allowed by guard mode" };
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
  commandRules: CommandRule[];
  allowTools: string[];
  confirmTools: string[];
  denyTools: string[];
  unknownToolPolicy: "allow" | "confirm" | "deny";
  networkMode: "off" | "proxy" | "direct";
  allowDomains: string[];
  denyDomains: string[];
  allowLocalBinding: boolean;
  paths: GuardPaths;
  /** Canonical workspace .git path, including a not-yet-created metadata path. */
  gitMetadataWriteRoot?: string;
  /** Canonical ancestor repository root or linked-worktree common metadata directory outside the workspace. */
  externalGitMetadataRoot?: string;
}

type NetworkEvaluation = { approval?: NetworkApproval; denial?: string };

function networkEvaluation(analysis: BashAnalysis, toolName: string, policy: RuntimePolicy): NetworkEvaluation {
  if (policy.networkMode === "direct") return {};
  const digest = commandDigest(analysis.source);
  if (looksLikeDynamicPackageNetworkCommand(analysis.source)) {
    return {
      approval: {
        toolName,
        grantKey: `raw-direct:${digest}`,
        protocolClass: "raw-direct",
        hosts: [],
        rawTargets: ["dynamic package registry/config/lockfile destination"],
        commandDigest: digest,
        summary: "recognized package-manager operation with dynamic registry or lockfile destinations",
        authorizationTargets: [
          "detected target (reference only): dynamic package registry/config/lockfile destination",
          "enforced capability: unrestricted raw outbound network for this exact command",
        ],
        policyReason: `current networkMode=${policy.networkMode}; package-manager destinations can be loaded from registry config and lockfiles, so execution requires an exact-command temporary network capability`,
      },
    };
  }
  const intent = detectNetworkIntent(analysis);
  if (intent.kind === "none" || intent.kind === "unknown-network") return {};
  if (intent.kind === "http") {
    const localHosts = intent.hosts.filter(isLocalServiceHost);
    const forbiddenAddresses = intent.hosts.filter((host) => isPrivateOrSpecialAddress(host) && !isLocalServiceHost(host));
    if (forbiddenAddresses.length > 0) {
      return { denial: `private, link-local, multicast, or metadata-style literal address is denied by default: ${forbiddenAddresses.join(", ")}` };
    }
    if (localHosts.length > 0 && localHosts.length !== intent.hosts.length) {
      return { denial: "a single command may not combine local-service and remote HTTP destinations; request them separately" };
    }
    const denied = intent.hosts.filter((host) => policy.denyDomains.some((pattern) => domainPatternMatches(host, pattern)));
    if (denied.length > 0) return { denial: `configured network deny matched: ${denied.join(", ")}` };
    const missing = policy.networkMode === "proxy"
      ? intent.hosts.filter((host) => !policy.allowDomains.some((pattern) => domainPatternMatches(host, pattern)))
      : intent.hosts;
    if (missing.length === 0) return {};
    const protocolClass: NetworkProtocolClass = localHosts.length > 0 ? "local-service" : "proxy-http";
    const hosts = [...new Set(missing)].sort();
    return {
      approval: {
        toolName,
        grantKey: `${protocolClass}:${createHash("sha256").update(JSON.stringify(hosts)).digest("hex")}`,
        protocolClass,
        hosts,
        rawTargets: [],
        commandDigest: digest,
        summary: `${protocolClass === "local-service" ? "local HTTP service" : "HTTP(S)"} destinations: ${hosts.join(", ")}`,
        authorizationTargets: hosts.map((host) => `${protocolClass}: ${host}`),
        policyReason: `current networkMode=${policy.networkMode} does not allow the detected destination`,
      },
    };
  }
  const denied = intent.targets.filter((target) => {
    const host = target.replace(/^\[([^\]]+)\](?::\d+)?$/, "$1").replace(/:\d+$/, "");
    return policy.denyDomains.some((pattern) => domainPatternMatches(host, pattern));
  });
  if (denied.length > 0) return { denial: `configured network deny matched: ${denied.join(", ")}` };
  if (analysis.commands.length !== 1 || /(^|[^&])&([^&]|$)/.test(analysis.source) || /\b(?:nohup|setsid|daemon)\b/.test(analysis.source)) {
    return { denial: "raw direct approval refuses compound, background, or daemon-style commands; run one foreground network client per approval" };
  }
  return {
    approval: {
      toolName,
      grantKey: `raw-direct:${digest}`,
      protocolClass: "raw-direct",
      hosts: [],
      rawTargets: [...intent.targets],
      commandDigest: digest,
      summary: `detected ${intent.protocol} target(s): ${intent.targets.join(", ")}`,
      authorizationTargets: [
        ...intent.targets.map((target) => `detected target: ${target}`),
        "enforced capability: unrestricted raw outbound network for this exact command",
      ],
      policyReason: `current networkMode=${policy.networkMode}; sandbox-runtime cannot restrict direct mode to a single raw host/port`,
    },
  };
}

function withNetwork<T extends Exclude<PolicyDecision, { action: "deny" }>>(decision: T, network?: NetworkApproval): T {
  return network ? { ...decision, network } : decision;
}

interface ApprovalCandidate {
  canonicalPath: string;
  directory: boolean;
  authorizationRoot?: string;
}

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

const commandRuleRank: Record<CommandRuleDecision, number> = { allow: 0, confirm: 1, deny: 2 };

function commandRuleMatches(rule: CommandRule, argv: string[]): boolean {
  if (rule.pattern.length > argv.length) return false;
  return rule.pattern.every((token, index) =>
    typeof token === "string" ? argv[index] === token : token.anyOf.includes(argv[index] ?? ""),
  );
}

interface CommandRuleEvaluation {
  units: Array<{ name: string; argv: string[]; decision?: CommandRuleDecision }>;
  decision?: CommandRuleDecision;
  justifications: string[];
}

function evaluateCommandRules(
  analysis: BashAnalysis,
  commands: Array<{ name: string; words: string[] }>,
  rules: CommandRule[],
): CommandRuleEvaluation {
  const units = analysis.safeForCommandAllowlist
    ? commands.map((command) => ({ name: command.name, argv: [command.name, ...command.words] }))
    : [{ name: "bash", argv: ["bash", "-c", analysis.source] }];
  let overallDecision: CommandRuleDecision | undefined;
  const justifications = new Set<string>();
  const evaluatedUnits = units.map((unit) => {
    let decision: CommandRuleDecision | undefined;
    for (const rule of rules) {
      if (!commandRuleMatches(rule, unit.argv)) continue;
      if (rule.justification) justifications.add(rule.justification);
      if (decision === undefined || commandRuleRank[rule.decision] > commandRuleRank[decision]) decision = rule.decision;
    }
    if (decision !== undefined && (overallDecision === undefined || commandRuleRank[decision] > commandRuleRank[overallDecision])) {
      overallDecision = decision;
    }
    return { ...unit, decision };
  });
  return { units: evaluatedUnits, decision: overallDecision, justifications: [...justifications] };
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
  if (candidate.authorizationRoot) return candidate.authorizationRoot;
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

function bashExactApproval(toolName: string, analysis: BashAnalysis, reason: string): PolicyDecision {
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
    reason,
  );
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

function readOnlyWriteRoot(canonicalPath: string, policy: RuntimePolicy): string | undefined {
  return policy.paths.readOnlyDirectories
    .filter((root) => isWithin(canonicalPath, root))
    .sort((left, right) => right.length - left.length)[0];
}

function writeCandidate(canonicalPath: string, directory: boolean, policy: RuntimePolicy): ApprovalCandidate | undefined {
  const readOnlyRoot = readOnlyWriteRoot(canonicalPath, policy);
  if (readOnlyRoot) return { canonicalPath, directory, authorizationRoot: readOnlyRoot };
  if (!isAllowedWritePath(canonicalPath, policy)) return { canonicalPath, directory };
  return undefined;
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

  const commandRules = evaluateCommandRules(analysis, commands, policy.commandRules);
  const ruleDetails = commandRules.justifications.length > 0 ? `: ${commandRules.justifications.join("; ")}` : "";
  if (commandRules.decision === "deny") {
    return { action: "deny", reason: `configured command rule denied execution${ruleDetails}` };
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
        const guardedCandidate = writeCandidate(candidate.canonicalPath, candidate.directory, policy);
        if (guardedCandidate) candidates.push(guardedCandidate);
      }
    }
    if (effective.name === "git" && mutatingGitSubcommands.has(gitSubcommand(effective.words) ?? "")) {
      for (const gitRoot of [policy.gitMetadataWriteRoot, policy.externalGitMetadataRoot].filter((root): root is string => Boolean(root))) {
        if (isSensitiveWritePath(gitRoot, policy)) {
          return { action: "deny", reason: `sensitive Git metadata path is denied: ${gitRoot}` };
        }
        const guardedCandidate = writeCandidate(gitRoot, true, policy);
        if (guardedCandidate) candidates.push(guardedCandidate);
      }
    }
  }

  for (const match of analysis.source.matchAll(/(?:^|[^<])(?:>>?|&>)\s*(["']?)([^\s;"']+)/g)) {
    const canonicalPath = await canonicalizePath(match[2], policy.paths.workspace);
    if (isSensitiveWritePath(canonicalPath, policy)) {
      return { action: "deny", reason: `sensitive redirect path is denied: ${canonicalPath}` };
    }
    const guardedCandidate = writeCandidate(canonicalPath, false, policy);
    if (guardedCandidate) candidates.push(guardedCandidate);
  }

  const network = networkEvaluation(analysis, toolName, policy);
  if (network.denial) return { action: "deny", reason: network.denial };

  if (candidates.length > 0) {
    const decision = await approvalDecision(toolName, `Bash: ${analysis.source}`, candidates, "Bash may write outside the currently allowed roots");
    return decision.action === "approve-write-root" ? withNetwork(decision, network.approval) : decision;
  }

  if (policy.confirmTools.includes(toolName)) {
    const decision = bashExactApproval(toolName, analysis, `configured confirmation for tool ${toolName}`);
    return decision.action === "confirm" ? withNetwork(decision, network.approval) : decision;
  }
  if (commandRules.decision === "confirm") {
    const decision = bashExactApproval(toolName, analysis, `configured command rule requires confirmation${ruleDetails}`);
    return decision.action === "confirm" ? withNetwork(decision, network.approval) : decision;
  }
  if (policy.allowTools.includes(toolName) && !policy.confirmTools.includes(toolName)) return withNetwork(ALLOW, network.approval);

  if (mode === "safe" && commandRules.units.length > 0) {
    const allowed = new Set(policy.allowCommands);
    if (commandRules.units.every((unit) =>
      unit.decision === "allow" || (analysis.safeForCommandAllowlist && unit.decision === undefined && allowed.has(unit.name)),
    )) {
      return withNetwork({ action: "allow", reason: "all effective commands are configured for safe-mode auto-approval" }, network.approval);
    }
  }
  if (mode !== "safe") return withNetwork(ALLOW, network.approval);
  const decision = bashExactApproval(toolName, analysis, "run Bash in the OS sandbox");
  return decision.action === "confirm" ? withNetwork(decision, network.approval) : decision;
}

export async function decideBash(command: string, mode: GuardMode, policy: RuntimePolicy, toolName = "bash"): Promise<PolicyDecision> {
  if (mode === "yolo") return ALLOW;
  if (policy.denyTools.includes(toolName)) {
    return { action: "deny", reason: `configured deny tool: ${toolName}` };
  }
  let analysis: BashAnalysis;
  try {
    analysis = await analyzeBash(command);
  } catch (error) {
    return { action: "deny", reason: `Bash parser failed closed: ${error instanceof Error ? error.message : String(error)}` };
  }
  return evaluateBashAnalysis(analysis, mode, policy, toolName);
}

interface PathValue { value: string; directory: boolean }
function pathValues(value: unknown, key = "", ancestors = new Set<object>()): PathValue[] {
  if (!value || typeof value !== "object") {
    return typeof value === "string" && /^(path|file|filename|filePath|targetPath|directory|cwd)$/i.test(key)
      ? [{ value, directory: /^(directory|cwd)$/i.test(key) }]
      : [];
  }
  const object = value as object;
  if (ancestors.has(object)) throw new Error("tool input contains a circular reference");
  ancestors.add(object);
  try {
    if (Array.isArray(value)) return value.flatMap((item) => pathValues(item, key, ancestors));
    return Object.entries(value as Record<string, unknown>)
      .flatMap(([nestedKey, nested]) => pathValues(nested, nestedKey, ancestors));
  } finally {
    ancestors.delete(object);
  }
}

export interface ToolPolicyInput {
  toolName: string;
  input: Record<string, unknown>;
  mode: GuardMode;
  cwd: string;
  policy: RuntimePolicy;
}

const readOnlyTools = new Set(["read", "grep", "find", "ls"]);
const knownTools = new Set(["bash", "read", "grep", "find", "ls", "write", "edit"]);
const secretLikeKey = /token|secret|password|passwd|credential|api.?key|private.?key|authorization/i;

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.entries(value as Record<string, unknown>)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, nested]) => `${JSON.stringify(key)}:${canonicalJson(nested)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

function canonicalGrantEncoding(value: unknown, ancestors = new Set<object>()): string {
  if (value === null) return '["null"]';
  switch (typeof value) {
    case "undefined": return '["undefined"]';
    case "string": return `["string",${JSON.stringify(value)}]`;
    case "boolean": return `["boolean",${value ? "true" : "false"}]`;
    case "number": {
      const encoded = Number.isNaN(value)
        ? "NaN"
        : value === Infinity
          ? "Infinity"
          : value === -Infinity
            ? "-Infinity"
            : Object.is(value, -0)
              ? "-0"
              : String(value);
      return `["number",${JSON.stringify(encoded)}]`;
    }
    case "bigint": return `["bigint",${JSON.stringify(value.toString())}]`;
    case "symbol":
    case "function":
      throw new Error(`unsupported tool input type: ${typeof value}`);
    case "object": {
      const object = value as object;
      if (ancestors.has(object)) throw new Error("tool input contains a circular reference");
      ancestors.add(object);
      try {
        if (Array.isArray(value)) {
          const unexpectedKeys = Reflect.ownKeys(value).filter((key) =>
            typeof key !== "string" || (key !== "length" && (!/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length)),
          );
          if (unexpectedKeys.length > 0) {
            throw new Error("unsupported non-index array property in tool input");
          }
          const items = Array.from({ length: value.length }, (_, index) => {
            const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
            if (!descriptor) return '["hole"]';
            if (!("value" in descriptor) || !descriptor.enumerable) {
              throw new Error("unsupported accessor or non-enumerable array item in tool input");
            }
            return canonicalGrantEncoding(descriptor.value, ancestors);
          });
          return `["array",[${items.join(",")}]]`;
        }
        const prototype = Object.getPrototypeOf(value);
        if (prototype !== Object.prototype && prototype !== null) {
          throw new Error("unsupported non-plain object in tool input");
        }
        if (Object.getOwnPropertySymbols(value).length > 0) throw new Error("unsupported symbol property in tool input");
        const entries = Object.entries(Object.getOwnPropertyDescriptors(value))
          .sort(([left], [right]) => left.localeCompare(right))
          .map(([key, descriptor]) => {
            if (!("value" in descriptor) || !descriptor.enumerable) {
              throw new Error("unsupported accessor or non-enumerable property in tool input");
            }
            return `[${JSON.stringify(key)},${canonicalGrantEncoding(descriptor.value, ancestors)}]`;
          });
        return `["object",[${entries.join(",")}]]`;
      } finally {
        ancestors.delete(object);
      }
    }
  }
  throw new Error(`unsupported tool input type: ${typeof value}`);
}

function redactToolInput(value: unknown, key = ""): unknown {
  if (secretLikeKey.test(key)) return "[REDACTED]";
  if (Array.isArray(value)) return value.map((item) => redactToolInput(item));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([nestedKey, nested]) =>
      [nestedKey, redactToolInput(nested, nestedKey)],
    ));
  }
  return value;
}

function exactToolDecision(toolName: string, input: Record<string, unknown>, reason: string): PolicyDecision {
  const serialized = canonicalGrantEncoding(input);
  const digest = createHash("sha256").update(serialized).digest("hex");
  const displayed = truncateForDisplay(canonicalJson(redactToolInput(input)), TARGET_LIMIT);
  return exactApprovalDecision(
    toolName,
    `tool-input-sha256:${digest}`,
    [],
    `${toolName}: ${displayed}`,
    [`exact tool call (${serialized.length} characters; secret-like fields redacted): ${displayed}`],
    reason,
  );
}

async function decideReadOnlyTool(input: ToolPolicyInput): Promise<PolicyDecision> {
  if (input.toolName === "read" && typeof input.input.path !== "string") {
    return { action: "deny", reason: "read.path is required" };
  }
  const values = pathValues(input.input);
  const paths = values.length > 0 ? values : [{ value: input.cwd, directory: true }];
  const canonicalPaths = await Promise.all(paths.map(({ value }) => canonicalizePath(value, input.cwd)));
  for (const canonical of canonicalPaths) {
    if (input.policy.paths.sensitiveDirectories.some((root) => isWithin(canonical, root))) {
      return { action: "deny", reason: `sensitive read path is denied: ${canonical}` };
    }
  }
  if (input.policy.confirmTools.includes(input.toolName)) {
    return exactToolDecision(input.toolName, input.input, `configured confirmation for tool ${input.toolName}`);
  }
  if (input.policy.allowTools.includes(input.toolName)) return ALLOW;
  if (input.mode === "safe") {
    const outside = canonicalPaths.filter((canonical) => !isWithin(canonical, input.policy.paths.workspace));
    if (outside.length > 0) {
      const digest = createHash("sha256").update(canonicalJson(outside)).digest("hex");
      return exactApprovalDecision(
        input.toolName,
        `read-paths-sha256:${digest}`,
        outside,
        `${input.toolName}: ${outside.join(", ")}`,
        outside.map((path) => `exact path: ${path}`),
        `read outside workspace with ${input.toolName}`,
      );
    }
  }
  return ALLOW;
}

export async function decideTool(input: ToolPolicyInput): Promise<PolicyDecision> {
  if (input.mode === "yolo") return ALLOW;
  if (input.policy.denyTools.includes(input.toolName)) {
    return { action: "deny", reason: `configured deny tool: ${input.toolName}` };
  }
  if (input.toolName === "bash") return decideBash(String(input.input.command ?? ""), input.mode, input.policy);
  if (readOnlyTools.has(input.toolName)) return decideReadOnlyTool(input);
  if (input.toolName === "write" || input.toolName === "edit") {
    const path = input.input.path;
    if (typeof path !== "string") return { action: "deny", reason: `${input.toolName}.path is required` };
    const checked = await checkPathWithinRoots(path, input.cwd, input.policy.paths.allowedWriteRoots);
    if (isSensitiveWritePath(checked.canonical, input.policy)) {
      return { action: "deny", reason: `sensitive write path is denied: ${checked.canonical}` };
    }
    const summary = toolMutationSummary(input.toolName, checked.canonical, input.input);
    const candidate = writeCandidate(checked.canonical, false, input.policy);
    if (candidate) {
      const reason = candidate.authorizationRoot
        ? `${input.toolName} targets a protected read-only path`
        : `${input.toolName} targets a path outside the currently allowed roots`;
      return approvalDecision(input.toolName, summary, [candidate], reason);
    }
    if (input.policy.allowTools.includes(input.toolName)) return ALLOW;
    return input.mode === "safe" || input.policy.confirmTools.includes(input.toolName)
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
    const candidate = writeCandidate(checked.canonical, path.directory, input.policy);
    if (candidate) candidates.push(candidate);
  }
  if (candidates.length > 0) {
    return approvalDecision(input.toolName, `${input.toolName}: path-bearing tool call`, candidates, `path-bearing tool ${input.toolName} targets a path outside the currently allowed roots`);
  }
  if (input.policy.confirmTools.includes(input.toolName)) {
    return exactToolDecision(input.toolName, input.input, `configured confirmation for tool ${input.toolName}`);
  }
  if (input.policy.allowTools.includes(input.toolName)) return ALLOW;
  if (!knownTools.has(input.toolName)) {
    if (input.policy.unknownToolPolicy === "deny") return { action: "deny", reason: `unknown tool is denied by policy: ${input.toolName}` };
    if (input.policy.unknownToolPolicy === "confirm") {
      return exactToolDecision(input.toolName, input.input, `unknown tool requires confirmation: ${input.toolName}`);
    }
  }
  return ALLOW;
}
