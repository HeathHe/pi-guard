import { constants } from "node:fs";
import {
  createHash,
  createPublicKey,
  randomUUID,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import { chmod, lstat, mkdir, open, realpath, rename, rm, rmdir, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join } from "node:path";
import { validateConfig, type GuardConfig } from "./config.ts";
import { parseMode, type GuardMode } from "./mode.ts";

const SNAPSHOT_VERSION = 1;
const MAX_SNAPSHOT_BYTES = 256 * 1024;

export const POLICY_SNAPSHOT_PATH_ENV = "PI_GUARD_POLICY_SNAPSHOT_PATH";
export const POLICY_DIGEST_ENV = "PI_GUARD_POLICY_DIGEST";

export interface GuardPolicySnapshotV1 {
  version: 1;
  sessionId: string;
  generation: number;
  mode: GuardMode;
  config: GuardConfig;
  rootWorkspace: string;
  extensionDigest: string;
  issuedAt: number;
  policyDigest: string;
  signature: string;
}

type UnsignedSnapshot = Omit<GuardPolicySnapshotV1, "policyDigest" | "signature">;
type SigningSnapshot = Omit<GuardPolicySnapshotV1, "signature">;

export interface PolicySnapshotPublisher {
  readonly path: string;
  publish(input: {
    generation: number;
    mode: GuardMode;
    config: GuardConfig;
  }): Promise<GuardPolicySnapshotV1>;
  cleanup(): Promise<void>;
}

function decodePublicKey(value: string): KeyObject {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new Error("policy snapshot public key is not valid base64");
  const encoded = Buffer.from(value, "base64");
  if (encoded.toString("base64") !== value) throw new Error("policy snapshot public key is not canonical base64");
  const key = createPublicKey({ key: encoded, type: "spki", format: "der" });
  if (key.asymmetricKeyType !== "ed25519") throw new Error("policy snapshot public key is not Ed25519");
  return key;
}

function unsignedPayload(snapshot: UnsignedSnapshot): Buffer {
  return Buffer.from(JSON.stringify([
    snapshot.version,
    snapshot.sessionId,
    snapshot.generation,
    snapshot.mode,
    snapshot.config,
    snapshot.rootWorkspace,
    snapshot.extensionDigest,
    snapshot.issuedAt,
  ]), "utf8");
}

function signingPayload(snapshot: SigningSnapshot): Buffer {
  return Buffer.from(JSON.stringify([
    snapshot.version,
    snapshot.sessionId,
    snapshot.generation,
    snapshot.mode,
    snapshot.config,
    snapshot.rootWorkspace,
    snapshot.extensionDigest,
    snapshot.issuedAt,
    snapshot.policyDigest,
  ]), "utf8");
}

function digestSnapshot(snapshot: UnsignedSnapshot): string {
  return createHash("sha256").update(unsignedPayload(snapshot)).digest("hex");
}

function hasExactKeys(value: object, expected: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  return actual.length === sortedExpected.length && actual.every((key, index) => key === sortedExpected[index]);
}

function isDigest(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

function isBoundedString(value: unknown, maximum: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= maximum && !value.includes("\0");
}

async function assertOwnerOnlyDirectory(path: string): Promise<void> {
  const direct = await lstat(path);
  if (!direct.isDirectory() || direct.isSymbolicLink()) throw new Error(`policy snapshot directory is not a real directory: ${path}`);
  if ((direct.mode & 0o077) !== 0) throw new Error(`policy snapshot directory is not owner-only: ${path}`);
  if (typeof process.getuid !== "function" || direct.uid !== process.getuid()) {
    throw new Error(`policy snapshot directory is not owned by the current user: ${path}`);
  }
  const resolved = await realpath(path);
  const target = await lstat(resolved);
  if (!target.isDirectory() || target.dev !== direct.dev || target.ino !== direct.ino) {
    throw new Error(`policy snapshot directory did not resolve to itself: ${path}`);
  }
}

async function readOwnerOnlyFile(path: string): Promise<string> {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error(`policy snapshot is not a regular file: ${path}`);
    if ((stat.mode & 0o077) !== 0) throw new Error(`policy snapshot is not owner-only: ${path}`);
    if (typeof process.getuid !== "function" || stat.uid !== process.getuid()) {
      throw new Error(`policy snapshot is not owned by the current user: ${path}`);
    }
    if (stat.size <= 0 || stat.size > MAX_SNAPSHOT_BYTES) throw new Error("policy snapshot size is invalid");
    return await handle.readFile({ encoding: "utf8" });
  } finally {
    await handle.close();
  }
}

async function writeImmutableAtomic(path: string, value: unknown): Promise<void> {
  const temporary = join(dirname(path), `.generation.${process.pid}.${randomUUID()}.tmp`);
  try {
    await writeFile(temporary, `${JSON.stringify(value)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await rename(temporary, path);
    await chmod(path, 0o600);
  } finally {
    await rm(temporary, { force: true }).catch(() => undefined);
  }
}

function parseSnapshot(value: unknown): GuardPolicySnapshotV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("policy snapshot must be an object");
  const item = value as Record<string, unknown>;
  if (!hasExactKeys(item, [
    "version", "sessionId", "generation", "mode", "config", "rootWorkspace", "extensionDigest", "issuedAt", "policyDigest", "signature",
  ])) throw new Error("policy snapshot contains missing or unknown fields");
  if (item.version !== SNAPSHOT_VERSION) throw new Error("unsupported policy snapshot version");
  if (!isBoundedString(item.sessionId, 256)) throw new Error("policy snapshot sessionId is invalid");
  if (!Number.isSafeInteger(item.generation) || (item.generation as number) < 1) throw new Error("policy snapshot generation is invalid");
  const mode = parseMode(item.mode);
  if (!mode) throw new Error("policy snapshot mode is invalid");
  const config = validateConfig(item.config, "pi-guard inherited policy snapshot");
  if (!isBoundedString(item.rootWorkspace, 4096) || !isAbsolute(item.rootWorkspace)) throw new Error("policy snapshot rootWorkspace is invalid");
  if (!isDigest(item.extensionDigest) || !isDigest(item.policyDigest)) throw new Error("policy snapshot digest is invalid");
  if (!Number.isSafeInteger(item.issuedAt) || (item.issuedAt as number) <= 0) throw new Error("policy snapshot issuedAt is invalid");
  if (!isBoundedString(item.signature, 256)) throw new Error("policy snapshot signature is invalid");
  return {
    version: SNAPSHOT_VERSION,
    sessionId: item.sessionId,
    generation: item.generation as number,
    mode,
    config,
    rootWorkspace: item.rootWorkspace,
    extensionDigest: item.extensionDigest,
    issuedAt: item.issuedAt as number,
    policyDigest: item.policyDigest,
    signature: item.signature,
  };
}

export function verifyPolicySnapshot(input: {
  value: unknown;
  publicKey: string;
  expectedSessionId: string;
  expectedExtensionDigest: string;
}): GuardPolicySnapshotV1 {
  const snapshot = parseSnapshot(input.value);
  if (snapshot.sessionId !== input.expectedSessionId) throw new Error("policy snapshot session does not match the inherited root session");
  if (snapshot.extensionDigest !== input.expectedExtensionDigest) throw new Error("policy snapshot extension digest does not match the loaded guard");
  const unsigned: UnsignedSnapshot = {
    version: snapshot.version,
    sessionId: snapshot.sessionId,
    generation: snapshot.generation,
    mode: snapshot.mode,
    config: snapshot.config,
    rootWorkspace: snapshot.rootWorkspace,
    extensionDigest: snapshot.extensionDigest,
    issuedAt: snapshot.issuedAt,
  };
  if (digestSnapshot(unsigned) !== snapshot.policyDigest) throw new Error("policy snapshot digest verification failed");
  const signature = Buffer.from(snapshot.signature, "base64");
  if (signature.length !== 64 || signature.toString("base64") !== snapshot.signature) throw new Error("policy snapshot signature encoding is invalid");
  if (!verify(null, signingPayload({ ...unsigned, policyDigest: snapshot.policyDigest }), decodePublicKey(input.publicKey), signature)) {
    throw new Error("policy snapshot signature verification failed");
  }
  return snapshot;
}

export async function loadPolicySnapshotFromEnv(env: NodeJS.ProcessEnv = process.env): Promise<GuardPolicySnapshotV1> {
  const path = env[POLICY_SNAPSHOT_PATH_ENV];
  const sessionId = env.PI_GUARD_SESSION_ID;
  const publicKey = env.PI_GUARD_APPROVAL_PUBLIC_KEY;
  const extensionDigest = env.PI_GUARD_EXTENSION_DIGEST;
  if (!path || !isAbsolute(path)) throw new Error("child process is missing a valid inherited policy snapshot path");
  if (!sessionId || !publicKey || !extensionDigest) throw new Error("child process is missing inherited policy snapshot identity");
  await assertOwnerOnlyDirectory(dirname(path));
  let value: unknown;
  try {
    value = JSON.parse(await readOwnerOnlyFile(path)) as unknown;
  } catch (error) {
    throw new Error(`cannot read inherited policy snapshot: ${error instanceof Error ? error.message : String(error)}`);
  }
  const snapshot = verifyPolicySnapshot({ value, publicKey, expectedSessionId: sessionId, expectedExtensionDigest: extensionDigest });
  env[POLICY_DIGEST_ENV] = snapshot.policyDigest;
  env.PI_GUARD_MODE = snapshot.mode;
  return snapshot;
}

export async function createPolicySnapshotPublisher(input: {
  tempDirectory: string;
  sessionId: string;
  signingKey: KeyObject;
  rootWorkspace: string;
  extensionDigest: string;
}): Promise<PolicySnapshotPublisher> {
  if (!isAbsolute(input.tempDirectory) || !isAbsolute(input.rootWorkspace)) throw new Error("policy snapshot roots must be absolute");
  if (!isBoundedString(input.sessionId, 256) || !isDigest(input.extensionDigest)) throw new Error("policy snapshot publisher identity is invalid");
  if (input.signingKey.type !== "private" || input.signingKey.asymmetricKeyType !== "ed25519") throw new Error("policy snapshot publisher requires an Ed25519 private key");
  const parent = join(input.tempDirectory, "pi-guard-policy");
  await mkdir(parent, { recursive: true, mode: 0o700 });
  await chmod(parent, 0o700);
  await assertOwnerOnlyDirectory(parent);
  const sessionDirectory = join(parent, createHash("sha256").update(input.sessionId).digest("hex"));
  await mkdir(sessionDirectory, { mode: 0o700 });
  await assertOwnerOnlyDirectory(sessionDirectory);
  let path = join(sessionDirectory, "unpublished.json");
  let cleaned = false;
  let lastGeneration = 0;

  return {
    get path() { return path; },
    async publish({ generation, mode, config }) {
      if (cleaned) throw new Error("policy snapshot publisher is closed");
      if (!Number.isSafeInteger(generation) || generation <= lastGeneration) throw new Error("policy snapshot generation must increase monotonically");
      const unsigned: UnsignedSnapshot = {
        version: SNAPSHOT_VERSION,
        sessionId: input.sessionId,
        generation,
        mode,
        config: validateConfig(config, "pi-guard policy publication"),
        rootWorkspace: input.rootWorkspace,
        extensionDigest: input.extensionDigest,
        issuedAt: Date.now(),
      };
      const signing: SigningSnapshot = { ...unsigned, policyDigest: digestSnapshot(unsigned) };
      const snapshot: GuardPolicySnapshotV1 = {
        ...signing,
        signature: sign(null, signingPayload(signing), input.signingKey).toString("base64"),
      };
      path = join(sessionDirectory, `generation-${generation}-${snapshot.policyDigest}.json`);
      await writeImmutableAtomic(path, snapshot);
      lastGeneration = generation;
      return snapshot;
    },
    async cleanup() {
      if (cleaned) return;
      cleaned = true;
      await rm(sessionDirectory, { recursive: true, force: true });
      await rmdir(parent).catch(() => undefined);
    },
  };
}
