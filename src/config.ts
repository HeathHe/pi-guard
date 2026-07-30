import { randomUUID } from "node:crypto";
import { readFile, rename, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { parseMode, type GuardMode } from "./mode.ts";

export interface GuardConfig {
  defaultMode: GuardMode;
  allowDomains: string[];
  allowCommands: string[];
  denyCommands: string[];
  sensitiveDirectories: string[];
  writableDirectories: string[];
}

export const defaultSensitiveDirectories = (home = homedir()): string[] =>
  [".ssh", ".aws", ".gnupg"].map((name) => join(home, name));

export const createDefaultConfig = (home = homedir()): GuardConfig => ({
  defaultMode: "full-auto",
  allowDomains: [],
  allowCommands: [],
  denyCommands: [],
  sensitiveDirectories: defaultSensitiveDirectories(home),
  writableDirectories: [],
});

export const DEFAULT_CONFIG: GuardConfig = createDefaultConfig();
export const globalConfigPath = (home = homedir()): string => join(home, ".pi", "agent", "pi-guard.json");

type ListField = "allowDomains" | "allowCommands" | "denyCommands" | "sensitiveDirectories" | "writableDirectories";

function validateList(value: unknown, field: ListField, source: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string" || item.length === 0)) {
    throw new Error(`${source}: ${field} must be an array of non-empty strings`);
  }
  return [...value] as string[];
}

/** Validate and clone config data without publishing or persisting it. */
export function validateConfig(value: unknown, source = "pi-guard config", home = homedir()): GuardConfig {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${source} must contain a JSON object`);
  const object = value as Record<string, unknown>;
  const defaults = createDefaultConfig(home);
  const defaultMode = object.defaultMode === undefined ? defaults.defaultMode : parseMode(object.defaultMode);
  if (!defaultMode) throw new Error(`${source}: defaultMode must be safe, full-auto, or yolo`);

  return {
    defaultMode,
    allowDomains: validateList(object.allowDomains === undefined ? defaults.allowDomains : object.allowDomains, "allowDomains", source),
    allowCommands: validateList(object.allowCommands === undefined ? defaults.allowCommands : object.allowCommands, "allowCommands", source),
    denyCommands: validateList(object.denyCommands === undefined ? defaults.denyCommands : object.denyCommands, "denyCommands", source),
    sensitiveDirectories: validateList(
      object.sensitiveDirectories === undefined ? defaults.sensitiveDirectories : object.sensitiveDirectories,
      "sensitiveDirectories",
      source,
    ),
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
