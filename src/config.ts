import { randomUUID } from "node:crypto";
import { readFile, rename, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { parseMode, type GuardMode } from "./mode.ts";

export type NetworkMode = "off" | "direct" | "proxy";
export type UnknownToolPolicy = "allow" | "confirm" | "deny";
export type CommandRuleDecision = "allow" | "confirm" | "deny";
export type CommandRulePatternToken = string | { anyOf: string[] };
export interface CommandRule {
  pattern: CommandRulePatternToken[];
  decision: CommandRuleDecision;
  justification?: string;
}

export interface GuardConfig {
  defaultMode: GuardMode;
  networkMode: NetworkMode;
  allowDomains: string[];
  denyDomains: string[];
  allowLocalBinding: boolean;
  allowCommands: string[];
  denyCommands: string[];
  commandRules: CommandRule[];
  allowTools: string[];
  confirmTools: string[];
  denyTools: string[];
  unknownToolPolicy: UnknownToolPolicy;
  sensitiveDirectories: string[];
  readOnlyDirectories: string[];
  protectWorkspaceMetadata: boolean;
  writableDirectories: string[];
}

export const defaultSensitiveDirectories = (home = homedir()): string[] =>
  [".ssh", ".aws", ".gnupg"].map((name) => join(home, name));

export const createDefaultConfig = (home = homedir()): GuardConfig => ({
  defaultMode: "full-auto",
  networkMode: "off",
  allowDomains: [],
  denyDomains: [],
  allowLocalBinding: false,
  allowCommands: [],
  denyCommands: [],
  commandRules: [],
  allowTools: [],
  confirmTools: [],
  denyTools: [],
  unknownToolPolicy: "confirm",
  sensitiveDirectories: defaultSensitiveDirectories(home),
  readOnlyDirectories: [],
  protectWorkspaceMetadata: true,
  writableDirectories: [],
});

export const DEFAULT_CONFIG: GuardConfig = createDefaultConfig();
export const globalConfigPath = (home = homedir()): string => join(home, ".pi", "agent", "pi-guard.json");

type ListField =
  | "allowDomains"
  | "denyDomains"
  | "allowCommands"
  | "denyCommands"
  | "allowTools"
  | "confirmTools"
  | "denyTools"
  | "sensitiveDirectories"
  | "readOnlyDirectories"
  | "writableDirectories";

function validateList(value: unknown, field: ListField, source: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string" || item.trim().length === 0 || item.includes("\0"))) {
    throw new Error(`${source}: ${field} must be an array of non-empty strings`);
  }
  return [...new Set((value as string[]).map((item) => item.trim()))];
}

function validateCommandRules(value: unknown, source: string): CommandRule[] {
  if (!Array.isArray(value)) throw new Error(`${source}: commandRules must be an array`);
  return value.map((entry, ruleIndex) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new Error(`${source}: commandRules[${ruleIndex}] must be an object`);
    }
    const rule = entry as Record<string, unknown>;
    const unknownKeys = Object.keys(rule).filter((key) => !["pattern", "decision", "justification"].includes(key));
    if (unknownKeys.length > 0) {
      throw new Error(`${source}: commandRules[${ruleIndex}] contains unknown field ${JSON.stringify(unknownKeys[0])}`);
    }
    if (!Array.isArray(rule.pattern) || rule.pattern.length === 0 || rule.pattern.length > 64) {
      throw new Error(`${source}: commandRules[${ruleIndex}].pattern must contain 1-64 tokens`);
    }
    const pattern = rule.pattern.map<CommandRulePatternToken>((token, tokenIndex) => {
      if (typeof token === "string" && token.length > 0) return token;
      if (!token || typeof token !== "object" || Array.isArray(token)) {
        throw new Error(`${source}: commandRules[${ruleIndex}].pattern[${tokenIndex}] must be a string or {"anyOf": [...]}`);
      }
      const alternative = token as Record<string, unknown>;
      if (Object.keys(alternative).length !== 1 || !Object.hasOwn(alternative, "anyOf")) {
        throw new Error(`${source}: commandRules[${ruleIndex}].pattern[${tokenIndex}] must contain only anyOf`);
      }
      const anyOf = alternative.anyOf;
      if (!Array.isArray(anyOf) || anyOf.length === 0 || anyOf.some((item) => typeof item !== "string" || item.length === 0)) {
        throw new Error(`${source}: commandRules[${ruleIndex}].pattern[${tokenIndex}].anyOf must be an array of non-empty strings`);
      }
      return { anyOf: [...new Set(anyOf as string[])] };
    });
    if (rule.decision !== "allow" && rule.decision !== "confirm" && rule.decision !== "deny") {
      throw new Error(`${source}: commandRules[${ruleIndex}].decision must be allow, confirm, or deny`);
    }
    if (rule.justification !== undefined && (typeof rule.justification !== "string" || rule.justification.length === 0)) {
      throw new Error(`${source}: commandRules[${ruleIndex}].justification must be a non-empty string`);
    }
    return {
      pattern,
      decision: rule.decision,
      ...(rule.justification === undefined ? {} : { justification: rule.justification }),
    };
  });
}

/** Validate and clone config data without publishing or persisting it. */
export function validateConfig(value: unknown, source = "pi-guard config", home = homedir()): GuardConfig {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${source} must contain a JSON object`);
  const object = value as Record<string, unknown>;
  const defaults = createDefaultConfig(home);
  const unknownKeys = Object.keys(object).filter((key) => !Object.hasOwn(defaults, key));
  if (unknownKeys.length > 0) throw new Error(`${source}: unknown configuration field ${JSON.stringify(unknownKeys[0])}`);
  const defaultMode = object.defaultMode === undefined ? defaults.defaultMode : parseMode(object.defaultMode);
  if (!defaultMode) throw new Error(`${source}: defaultMode must be safe, full-auto, or yolo`);
  const allowDomains = validateList(object.allowDomains === undefined ? defaults.allowDomains : object.allowDomains, "allowDomains", source);
  const networkMode = object.networkMode === undefined
    ? allowDomains.length > 0 ? "proxy" : defaults.networkMode
    : object.networkMode;
  if (networkMode !== "off" && networkMode !== "direct" && networkMode !== "proxy") {
    throw new Error(`${source}: networkMode must be off, direct, or proxy`);
  }
  if (object.allowLocalBinding !== undefined && typeof object.allowLocalBinding !== "boolean") {
    throw new Error(`${source}: allowLocalBinding must be a boolean`);
  }
  const unknownToolPolicy = object.unknownToolPolicy === undefined ? defaults.unknownToolPolicy : object.unknownToolPolicy;
  if (unknownToolPolicy !== "allow" && unknownToolPolicy !== "confirm" && unknownToolPolicy !== "deny") {
    throw new Error(`${source}: unknownToolPolicy must be allow, confirm, or deny`);
  }
  if (object.protectWorkspaceMetadata !== undefined && typeof object.protectWorkspaceMetadata !== "boolean") {
    throw new Error(`${source}: protectWorkspaceMetadata must be a boolean`);
  }
  const allowTools = validateList(object.allowTools === undefined ? defaults.allowTools : object.allowTools, "allowTools", source);
  const confirmTools = validateList(object.confirmTools === undefined ? defaults.confirmTools : object.confirmTools, "confirmTools", source);
  const denyTools = validateList(object.denyTools === undefined ? defaults.denyTools : object.denyTools, "denyTools", source);
  const toolDecisions = new Map<string, string>();
  for (const [decision, tools] of [["allowTools", allowTools], ["confirmTools", confirmTools], ["denyTools", denyTools]] as const) {
    for (const tool of tools) {
      const previous = toolDecisions.get(tool);
      if (previous) throw new Error(`${source}: tool ${JSON.stringify(tool)} appears in both ${previous} and ${decision}`);
      toolDecisions.set(tool, decision);
    }
  }

  return {
    defaultMode,
    networkMode,
    allowDomains,
    denyDomains: validateList(object.denyDomains === undefined ? defaults.denyDomains : object.denyDomains, "denyDomains", source),
    allowLocalBinding: object.allowLocalBinding === undefined ? defaults.allowLocalBinding : object.allowLocalBinding,
    allowCommands: validateList(object.allowCommands === undefined ? defaults.allowCommands : object.allowCommands, "allowCommands", source),
    denyCommands: validateList(object.denyCommands === undefined ? defaults.denyCommands : object.denyCommands, "denyCommands", source),
    commandRules: validateCommandRules(object.commandRules === undefined ? defaults.commandRules : object.commandRules, source),
    allowTools,
    confirmTools,
    denyTools,
    unknownToolPolicy,
    sensitiveDirectories: validateList(
      object.sensitiveDirectories === undefined ? defaults.sensitiveDirectories : object.sensitiveDirectories,
      "sensitiveDirectories",
      source,
    ),
    readOnlyDirectories: validateList(
      object.readOnlyDirectories === undefined ? defaults.readOnlyDirectories : object.readOnlyDirectories,
      "readOnlyDirectories",
      source,
    ),
    protectWorkspaceMetadata: object.protectWorkspaceMetadata === undefined
      ? defaults.protectWorkspaceMetadata
      : object.protectWorkspaceMetadata,
    writableDirectories: validateList(
      object.writableDirectories === undefined ? defaults.writableDirectories : object.writableDirectories,
      "writableDirectories",
      source,
    ),
  };
}

export async function loadConfig(path = globalConfigPath()): Promise<GuardConfig> {
  let source: string;
  try {
    source = await readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return createDefaultConfig();
    throw new Error(`cannot read ${path}: ${String(error)}`);
  }
  let value: unknown;
  try { value = JSON.parse(source); } catch (error) { throw new Error(`invalid JSON in ${path}: ${String(error)}`); }
  return validateConfig(value, path);
}

/** Same-directory temporary write followed by atomic rename. */
export async function saveConfigAtomic(config: GuardConfig, path = globalConfigPath()): Promise<void> {
  const candidate = validateConfig(config, path);
  const temporary = join(dirname(path), `.${path.split(/[\\/]/).at(-1) ?? "pi-guard.json"}.${process.pid}.${randomUUID()}.tmp`);
  try {
    await writeFile(temporary, `${JSON.stringify(candidate, null, 2)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await rename(temporary, path);
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => undefined);
    throw new Error(`cannot atomically write ${path}: ${String(error)}`);
  }
}
