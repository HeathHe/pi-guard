import { randomUUID, type KeyObject } from "node:crypto";
import {
  createApprovalSigningIdentity,
  isApprovalPublicKey,
  type ApprovalSigningIdentity,
} from "./approval.ts";
import type { GuardMode } from "./mode.ts";

const ROOT_KEYS = ["PI_GUARD_MODE", "PI_GUARD_SESSION_ID", "PI_GUARD_APPROVAL_DEPTH", "PI_GUARD_APPROVAL_PUBLIC_KEY"] as const;
type RootKey = (typeof ROOT_KEYS)[number];

export interface GuardSession {
  mode: GuardMode;
  sessionId: string;
  requesterId: string;
  child: boolean;
  canForwardApprovals: boolean;
  approvalPublicKey: string;
  approvalSigningKey?: KeyObject;
  lineage: Record<string, string>;
  updateMode(mode: GuardMode): void;
  cleanup(): void;
}

export function isSubagentChild(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.PI_SUBAGENT_CHILD === "1";
}

export function collectLineage(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  return Object.fromEntries(Object.entries(env).filter(([key, value]) => key.startsWith("PI_SUBAGENT_") && value !== undefined) as [string, string][]);
}

export function startGuardSession(
  mode: GuardMode,
  env: NodeJS.ProcessEnv = process.env,
  idFactory: () => string = randomUUID,
  identityFactory: () => ApprovalSigningIdentity = createApprovalSigningIdentity,
): GuardSession {
  const child = isSubagentChild(env);
  if (child) {
    const sessionId = env.PI_GUARD_SESSION_ID;
    if (!sessionId) throw new Error("child process is missing inherited PI_GUARD_SESSION_ID");
    const approvalPublicKey = env.PI_GUARD_APPROVAL_PUBLIC_KEY;
    if (!isApprovalPublicKey(approvalPublicKey)) throw new Error("child process is missing a valid inherited PI_GUARD_APPROVAL_PUBLIC_KEY");
    const inheritedDepth = env.PI_GUARD_APPROVAL_DEPTH;
    const canForwardApprovals = inheritedDepth === "0";
    const ownedDepth = canForwardApprovals ? "1" : inheritedDepth;
    if (ownedDepth !== undefined) env.PI_GUARD_APPROVAL_DEPTH = ownedDepth;
    let cleaned = false;
    return {
      mode,
      sessionId,
      requesterId: idFactory(),
      child,
      canForwardApprovals,
      approvalPublicKey,
      lineage: collectLineage(env),
      updateMode() { throw new Error("child sessions cannot update PI_GUARD_MODE"); },
      cleanup() {
        if (cleaned) return;
        cleaned = true;
        if (ownedDepth !== undefined && env.PI_GUARD_APPROVAL_DEPTH === ownedDepth) {
          if (inheritedDepth === undefined) delete env.PI_GUARD_APPROVAL_DEPTH;
          else env.PI_GUARD_APPROVAL_DEPTH = inheritedDepth;
        }
      },
    };
  }

  const originals = new Map<RootKey, string | undefined>(ROOT_KEYS.map((key) => [key, env[key]]));
  const sessionId = idFactory();
  const identity = identityFactory();
  if (!isApprovalPublicKey(identity.publicKey) || identity.privateKey.type !== "private" || identity.privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error("guard session approval identity must be a valid Ed25519 key pair");
  }
  const owned = {
    PI_GUARD_MODE: mode,
    PI_GUARD_SESSION_ID: sessionId,
    PI_GUARD_APPROVAL_DEPTH: "0",
    PI_GUARD_APPROVAL_PUBLIC_KEY: identity.publicKey,
  } satisfies Record<RootKey, string>;
  Object.assign(env, owned);
  let cleaned = false;
  const session: GuardSession = {
    mode,
    sessionId,
    requesterId: sessionId,
    child,
    canForwardApprovals: false,
    approvalPublicKey: identity.publicKey,
    approvalSigningKey: identity.privateKey,
    lineage: {},
    updateMode(nextMode) {
      if (cleaned) throw new Error("guard session is already cleaned up");
      if (env.PI_GUARD_MODE !== owned.PI_GUARD_MODE) throw new Error("guard session no longer owns PI_GUARD_MODE");
      env.PI_GUARD_MODE = nextMode;
      owned.PI_GUARD_MODE = nextMode;
      session.mode = nextMode;
    },
    cleanup() {
      if (cleaned) return;
      cleaned = true;
      for (const key of ROOT_KEYS) {
        if (env[key] !== owned[key]) continue;
        const original = originals.get(key);
        if (original === undefined) delete env[key]; else env[key] = original;
      }
    },
  };
  return session;
}
