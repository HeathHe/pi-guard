import { randomUUID } from "node:crypto";
import type { GuardMode } from "./mode.ts";

const KEYS = ["PI_GUARD_MODE", "PI_GUARD_SESSION_ID"] as const;
type Key = (typeof KEYS)[number];

export interface GuardSession {
  mode: GuardMode;
  sessionId: string;
  child: boolean;
  lineage: Record<string, string>;
  cleanup(): void;
}

export function isSubagentChild(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.PI_SUBAGENT_CHILD === "1";
}

export function collectLineage(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  return Object.fromEntries(Object.entries(env).filter(([key, value]) => key.startsWith("PI_SUBAGENT_") && value !== undefined) as [string, string][]);
}

export function startGuardSession(mode: GuardMode, env: NodeJS.ProcessEnv = process.env, idFactory: () => string = randomUUID): GuardSession {
  const child = isSubagentChild(env);
  if (child) {
    const sessionId = env.PI_GUARD_SESSION_ID;
    if (!sessionId) throw new Error("child process is missing inherited PI_GUARD_SESSION_ID");
    return { mode, sessionId, child, lineage: collectLineage(env), cleanup() {} };
  }
  const originals = new Map<Key, string | undefined>(KEYS.map((key) => [key, env[key]]));
  const sessionId = idFactory();
  const owned = { PI_GUARD_MODE: mode, PI_GUARD_SESSION_ID: sessionId } satisfies Record<Key, string>;
  Object.assign(env, owned);
  let cleaned = false;
  return {
    mode, sessionId, child, lineage: {},
    cleanup() {
      if (cleaned) return;
      cleaned = true;
      for (const key of KEYS) {
        if (env[key] !== owned[key]) continue;
        const original = originals.get(key);
        if (original === undefined) delete env[key]; else env[key] = original;
      }
    },
  };
}
