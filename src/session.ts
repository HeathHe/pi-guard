import { randomUUID, type KeyObject } from "node:crypto";
import {
  createApprovalSigningIdentity,
  isApprovalPublicKey,
  type ApprovalSigningIdentity,
} from "./approval.ts";
import type { GuardMode } from "./mode.ts";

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
    if (!inheritedDepth || !/^\d+$/.test(inheritedDepth)) {
      throw new Error("child process is missing a valid inherited PI_GUARD_APPROVAL_DEPTH");
    }
    const depth = Number(inheritedDepth);
    if (!Number.isSafeInteger(depth) || depth < 0 || depth >= 32) {
      throw new Error("child process inherited an unsupported pi-guard approval depth");
    }
    const canForwardApprovals = true;
    const ownedDepth = String(depth + 1);
    env.PI_GUARD_APPROVAL_DEPTH = ownedDepth;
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
        if (env.PI_GUARD_APPROVAL_DEPTH === ownedDepth) {
          env.PI_GUARD_APPROVAL_DEPTH = inheritedDepth;
        }
      },
    };
  }

  const sessionId = idFactory();
  const identity = identityFactory();
  if (!isApprovalPublicKey(identity.publicKey) || identity.privateKey.type !== "private" || identity.privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error("guard session approval identity must be a valid Ed25519 key pair");
  }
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
      session.mode = nextMode;
    },
    cleanup() {
      if (cleaned) return;
      cleaned = true;
    },
  };
  return session;
}
