import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify, type KeyObject } from "node:crypto";
import { access, mkdir, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { isAbsolute, join } from "node:path";

const PROTOCOL_VERSION = 3;
const DEFAULT_POLL_MS = 50;
const DEFAULT_TIMEOUT_MS = 30_000;

export interface ApprovalSigningIdentity {
  privateKey: KeyObject;
  publicKey: string;
}

function encodeApprovalPublicKey(key: KeyObject): string {
  const publicKey = key.type === "private" ? createPublicKey(key) : key;
  if (publicKey.asymmetricKeyType !== "ed25519") throw new Error("pi-guard approval signing requires an Ed25519 key");
  return publicKey.export({ type: "spki", format: "der" }).toString("base64");
}

function decodeBase64(value: string): Buffer | undefined {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return undefined;
  const decoded = Buffer.from(value, "base64");
  return decoded.toString("base64") === value ? decoded : undefined;
}

function decodeApprovalPublicKey(value: unknown): KeyObject | undefined {
  if (typeof value !== "string") return undefined;
  const encoded = decodeBase64(value);
  if (!encoded) return undefined;
  try {
    const publicKey = createPublicKey({ key: encoded, type: "spki", format: "der" });
    return publicKey.asymmetricKeyType === "ed25519" ? publicKey : undefined;
  } catch {
    return undefined;
  }
}

export function isApprovalPublicKey(value: unknown): value is string {
  return decodeApprovalPublicKey(value) !== undefined;
}

export function createApprovalSigningIdentity(): ApprovalSigningIdentity {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privateKey, publicKey: encodeApprovalPublicKey(publicKey) };
}

export type ApprovalScope = "once" | "session";

export interface WriteRootApprovalRequest {
  requester: "root" | "child";
  requesterId: string;
  toolName: string;
  summary: string;
  canonicalPaths: string[];
  canonicalRoots: string[];
}

export type WriteRootApprovalResult =
  | { approved: true; scope: ApprovalScope; reason: string }
  | { approved: false; reason: string };

interface ForwardedRequestFile {
  version: 3;
  id: string;
  sessionId: string;
  requester: "child";
  requesterId: string;
  toolName: string;
  summary: string;
  canonicalPaths: string[];
  canonicalRoots: string[];
  createdAt: number;
}

interface ForwardedResponseFile {
  version: 3;
  id: string;
  sessionId: string;
  requestHash: string;
  approved: boolean;
  scope?: ApprovalScope;
  reason: string;
  respondedAt: number;
  signature: string;
}

type UnsignedForwardedResponse = Omit<ForwardedResponseFile, "signature">;

function requestDigest(request: ForwardedRequestFile): string {
  return createHash("sha256").update(JSON.stringify([
    request.version,
    request.id,
    request.sessionId,
    request.requester,
    request.requesterId,
    request.toolName,
    request.summary,
    request.canonicalPaths,
    request.canonicalRoots,
    request.createdAt,
  ])).digest("hex");
}

function responseSigningPayload(response: UnsignedForwardedResponse): Buffer {
  return Buffer.from(JSON.stringify([
    response.version,
    response.id,
    response.sessionId,
    response.requestHash,
    response.approved,
    response.scope ?? null,
    response.reason,
    response.respondedAt,
  ]), "utf8");
}

export interface ApprovalForwardingPaths {
  root: string;
  requests: string;
  responses: string;
  marker: string;
}

export function approvalForwardingPaths(tempDirectory: string, sessionId: string): ApprovalForwardingPaths {
  const key = createHash("sha256").update(sessionId).digest("hex");
  const root = join(tempDirectory, "pi-guard-approvals", key);
  return {
    root,
    requests: join(root, "requests"),
    responses: join(root, "responses"),
    marker: join(root, "ready.json"),
  };
}

function isSafeId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9-]{8,128}$/.test(value);
}

function isBoundedString(value: unknown, maximum: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= maximum;
}

function isCanonicalPaths(value: unknown, maximumItems: number): value is string[] {
  return Array.isArray(value)
    && value.length > 0
    && value.length <= maximumItems
    && value.every((path) => typeof path === "string" && path.length > 0 && path.length <= 4096 && isAbsolute(path));
}

function isApprovalScope(value: unknown): value is ApprovalScope {
  return value === "once" || value === "session";
}

function parseRequest(value: unknown): ForwardedRequestFile | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const item = value as Partial<ForwardedRequestFile>;
  if (item.version !== PROTOCOL_VERSION || !isSafeId(item.id) || typeof item.sessionId !== "string" || item.requester !== "child") return undefined;
  if (!isBoundedString(item.requesterId, 256) || !isBoundedString(item.toolName, 256) || !isBoundedString(item.summary, 4096)) return undefined;
  if (!isCanonicalPaths(item.canonicalPaths, 64) || !isCanonicalPaths(item.canonicalRoots, 32)) return undefined;
  if (typeof item.createdAt !== "number" || !Number.isFinite(item.createdAt)) return undefined;
  return item as ForwardedRequestFile;
}

function parseResponse(value: unknown, id: string, sessionId: string): ForwardedResponseFile | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const item = value as Partial<ForwardedResponseFile>;
  if (item.version !== PROTOCOL_VERSION || item.id !== id || item.sessionId !== sessionId || typeof item.approved !== "boolean") return undefined;
  if (typeof item.requestHash !== "string" || !/^[a-f0-9]{64}$/.test(item.requestHash)) return undefined;
  if (item.approved ? !isApprovalScope(item.scope) : item.scope !== undefined) return undefined;
  if (!isBoundedString(item.reason, 4096)) return undefined;
  if (typeof item.respondedAt !== "number" || !Number.isFinite(item.respondedAt)) return undefined;
  if (typeof item.signature !== "string" || decodeBase64(item.signature)?.length !== 64) return undefined;
  return item as ForwardedResponseFile;
}

async function readJson(path: string): Promise<unknown> {
  const source = await readFile(path, "utf8");
  return JSON.parse(source) as unknown;
}

async function writeJsonAtomic(path: string, value: unknown): Promise<void> {
  const temporary = `${path}.${process.pid}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, `${JSON.stringify(value)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await rename(temporary, path);
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => undefined);
    throw error;
  }
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

export interface ForwardApprovalOptions extends Omit<WriteRootApprovalRequest, "requester"> {
  tempDirectory: string;
  sessionId: string;
  publicKey: string;
  timeoutMs?: number;
  pollMs?: number;
  idFactory?: () => string;
}

/** Child-side one-hop forwarding. Every missing/invalid/error outcome is a denial. */
export async function requestForwardedWriteRootApproval(options: ForwardApprovalOptions): Promise<WriteRootApprovalResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const pollMs = options.pollMs ?? DEFAULT_POLL_MS;
  const publicKey = decodeApprovalPublicKey(options.publicKey);
  if (!publicKey) return { approved: false, reason: "pi-guard child is missing a valid inherited approval public key" };
  const location = approvalForwardingPaths(options.tempDirectory, options.sessionId);
  const id = (options.idFactory ?? randomUUID)();
  if (!isSafeId(id)) return { approved: false, reason: "pi-guard approval protocol generated an invalid request ID" };
  if (!isBoundedString(options.requesterId, 256) || !isBoundedString(options.toolName, 256)
    || !isBoundedString(options.summary, 4096) || !isCanonicalPaths(options.canonicalPaths, 64)
    || !isCanonicalPaths(options.canonicalRoots, 32)) {
    return { approved: false, reason: "pi-guard approval protocol rejected invalid request details" };
  }

  const requestPath = join(location.requests, `${id}.json`);
  const responsePath = join(location.responses, `${id}.json`);
  try {
    const marker = await readJson(location.marker);
    if (!marker || typeof marker !== "object" || (marker as { version?: unknown }).version !== PROTOCOL_VERSION
      || (marker as { sessionId?: unknown }).sessionId !== options.sessionId
      || (marker as { publicKey?: unknown }).publicKey !== options.publicKey) {
      return { approved: false, reason: "pi-guard root approval server marker is invalid or unauthenticated" };
    }
    await Promise.all([access(location.requests), access(location.responses)]);
  } catch (error) {
    return { approved: false, reason: `no reachable interactive root approval server: ${error instanceof Error ? error.message : String(error)}` };
  }

  const request: ForwardedRequestFile = {
    version: PROTOCOL_VERSION,
    id,
    sessionId: options.sessionId,
    requester: "child",
    requesterId: options.requesterId,
    toolName: options.toolName,
    summary: options.summary,
    canonicalPaths: [...options.canonicalPaths],
    canonicalRoots: [...options.canonicalRoots],
    createdAt: Date.now(),
  };

  try {
    await writeJsonAtomic(requestPath, request);
  } catch (error) {
    return { approved: false, reason: `could not write child approval request: ${error instanceof Error ? error.message : String(error)}` };
  }

  try {
    const deadline = Date.now() + Math.max(0, timeoutMs);
    while (Date.now() < deadline) {
      try {
        const responseValue = await readJson(responsePath);
        const response = parseResponse(responseValue, id, options.sessionId);
        if (!response) return { approved: false, reason: "invalid or mismatched root approval response" };
        if (response.requestHash !== requestDigest(request)) {
          return { approved: false, reason: "root approval response does not match the child request" };
        }
        const signature = decodeBase64(response.signature);
        if (!signature || !verify(null, responseSigningPayload(response), publicKey, signature)) {
          return { approved: false, reason: "unauthenticated root approval response" };
        }
        return response.approved
          ? { approved: true, scope: response.scope!, reason: response.reason }
          : { approved: false, reason: response.reason };
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
          return { approved: false, reason: `could not read root approval response: ${error instanceof Error ? error.message : String(error)}` };
        }
      }
      await sleep(Math.max(1, pollMs));
    }
    return { approved: false, reason: "timed out waiting for interactive root approval" };
  } finally {
    await Promise.all([rm(requestPath, { force: true }), rm(responsePath, { force: true })]).catch(() => undefined);
  }
}

export interface ApprovalServer {
  start(): Promise<void>;
  stop(): Promise<void>;
}

export interface ApprovalServerOptions {
  tempDirectory: string;
  sessionId: string;
  signingKey: KeyObject;
  pollMs?: number;
  decide(request: WriteRootApprovalRequest): Promise<WriteRootApprovalResult>;
}

/** Root-side, session-scoped inbox. It serves child requests only. */
export function createWriteRootApprovalServer(options: ApprovalServerOptions): ApprovalServer {
  const location = approvalForwardingPaths(options.tempDirectory, options.sessionId);
  const publicKey = encodeApprovalPublicKey(options.signingKey);
  const pollMs = options.pollMs ?? DEFAULT_POLL_MS;
  let timer: NodeJS.Timeout | undefined;
  let stopped = true;
  let processing = false;

  async function processInbox(): Promise<void> {
    if (processing || stopped) return;
    processing = true;
    try {
      const names = (await readdir(location.requests)).filter((name) => name.endsWith(".json")).sort();
      for (const name of names) {
        if (stopped) return;
        const requestPath = join(location.requests, name);
        let request: ForwardedRequestFile | undefined;
        try {
          request = parseRequest(await readJson(requestPath));
        } catch {
          request = undefined;
        }
        if (!request || `${request.id}.json` !== name || request.sessionId !== options.sessionId) {
          await rm(requestPath, { force: true }).catch(() => undefined);
          continue;
        }

        let decision: WriteRootApprovalResult;
        try {
          decision = await options.decide({
            requester: "child",
            requesterId: request.requesterId,
            toolName: request.toolName,
            summary: request.summary,
            canonicalPaths: request.canonicalPaths,
            canonicalRoots: request.canonicalRoots,
          });
        } catch (error) {
          decision = { approved: false, reason: `root approval handler failed closed: ${error instanceof Error ? error.message : String(error)}` };
        }
        if (stopped) return;
        const unsignedResponse: UnsignedForwardedResponse = {
          version: PROTOCOL_VERSION,
          id: request.id,
          sessionId: options.sessionId,
          requestHash: requestDigest(request),
          approved: decision.approved,
          ...(decision.approved ? { scope: decision.scope } : {}),
          reason: decision.reason || (decision.approved ? "approved by root user" : "denied by root user"),
          respondedAt: Date.now(),
        };
        const response: ForwardedResponseFile = {
          ...unsignedResponse,
          signature: sign(null, responseSigningPayload(unsignedResponse), options.signingKey).toString("base64"),
        };
        try {
          await writeJsonAtomic(join(location.responses, `${request.id}.json`), response);
        } finally {
          await rm(requestPath, { force: true }).catch(() => undefined);
        }
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT" && !stopped) {
        // The child will time out and deny. Do not turn a server I/O error into approval.
      }
    } finally {
      processing = false;
    }
  }

  function schedule(): void {
    if (stopped) return;
    timer = setTimeout(() => {
      void processInbox().finally(schedule);
    }, Math.max(1, pollMs));
    timer.unref();
  }

  return {
    async start() {
      stopped = false;
      await rm(location.root, { recursive: true, force: true });
      await Promise.all([
        mkdir(location.requests, { recursive: true, mode: 0o700 }),
        mkdir(location.responses, { recursive: true, mode: 0o700 }),
      ]);
      await writeJsonAtomic(location.marker, { version: PROTOCOL_VERSION, sessionId: options.sessionId, publicKey, startedAt: Date.now() });
      await processInbox();
      schedule();
    },
    async stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      timer = undefined;
      await rm(location.root, { recursive: true, force: true });
    },
  };
}
