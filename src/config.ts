import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { parseMode, type GuardMode } from "./mode.ts";

export interface GuardConfig {
  defaultMode: GuardMode;
  allowDomains: string[];
}

export const DEFAULT_CONFIG: GuardConfig = { defaultMode: "full-auto", allowDomains: [] };
export const globalConfigPath = (home = homedir()): string => join(home, ".pi", "agent", "pi-guard.json");

export async function loadConfig(path = globalConfigPath()): Promise<GuardConfig> {
  let source: string;
  try {
    source = await readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { ...DEFAULT_CONFIG };
    throw new Error(`cannot read ${path}: ${String(error)}`);
  }
  let value: unknown;
  try { value = JSON.parse(source); } catch (error) { throw new Error(`invalid JSON in ${path}: ${String(error)}`); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${path} must contain a JSON object`);
  const object = value as Record<string, unknown>;
  const defaultMode = object.defaultMode === undefined ? DEFAULT_CONFIG.defaultMode : parseMode(object.defaultMode);
  if (!defaultMode) throw new Error(`${path}: defaultMode must be safe, full-auto, or yolo`);
  const allowDomains = object.allowDomains ?? [];
  if (!Array.isArray(allowDomains) || allowDomains.some((item) => typeof item !== "string" || item.length === 0)) {
    throw new Error(`${path}: allowDomains must be an array of non-empty strings`);
  }
  return { defaultMode, allowDomains: [...allowDomains] as string[] };
}
