import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify, type KeyObject } from "node:crypto";
import { constants } from "node:fs";
import { access, link, lstat, mkdir, open, readdir, realpath, rm, writeFile } from "node:fs/promises";
import { isAbsolute, join } from "node:path";

const PROTOCOL_VERSION = 5;
const DEFAULT_POLL_MS = 50;
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_STRING = 4096;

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

interface ApprovalRequestCommon {
  requester: "root" | "child";
  requesterId: string;
  toolName: string;
  summary: string;
  canonicalPaths: string[];
}

export interface WriteRootApprovalRequest extends ApprovalRequestCommon {
  kind: "write-root";
  canonicalRoots: string[];
}

export interface ExactTargetApprovalRequest extends ApprovalRequestCommon {
  kind: "exact-target";
  grantKey: string;
  authorizationTargets: string[];
  policyReason: string;
}

export interface NetworkApprovalRequest extends ApprovalRequestCommon {
  kind: "network";
  grantKey: string;
  protocolClass: "proxy-http" | "local-service" | "raw-direct";
  hosts: string[];
  rawTargets: string[];
  commandDigest: string;
  policyGeneration: number;
  authorizationTargets: string[];
  policyReason: string;
}

export type ApprovalRequest = WriteRootApprovalRequest | ExactTargetApprovalRequest | NetworkApprovalRequest;

export type ApprovalResult =
  | { approved: true; scope: ApprovalScope; reason: string }
  | { approved: false; reason: string };

/** Retained as a source-compatible result alias for callers of the v3 API. */
export type WriteRootApprovalResult = ApprovalResult;

interface ForwardedRequestCommon {
  version: 5;
  id: string;
  sessionId: string;
  requester: "child";
  requesterId: string;
  toolName: string;
  summary: string;
  canonicalPaths: string[];
  createdAt: number;
}

interface ForwardedWriteRootRequest extends ForwardedRequestCommon {
  kind: "write-root";
  canonicalRoots: string[];
}

interface ForwardedExactTargetRequest extends ForwardedRequestCommon {
  kind: "exact-target";
  grantKey: string;
  authorizationTargets: string[];
  policyReason: string;
}

interface ForwardedNetworkRequest extends ForwardedRequestCommon {
  kind: "network";
  grantKey: string;
  protocolClass: "proxy-http" | "local-service" | "raw-direct";
  hosts: string[];
  rawTargets: string[];
  commandDigest: string;
  policyGeneration: number;
  authorizationTargets: string[];
  policyReason: string;
}

type ForwardedRequestFile = ForwardedWriteRootRequest | ForwardedExactTargetRequest | ForwardedNetworkRequest;

interface ForwardedResponseFile {
  version: 5;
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
  const fields = request.kind === "write-root"
    ? [
      request.version,
      request.kind,
      request.id,
      request.sessionId,
      request.requester,
      request.requesterId,
      request.toolName,
      request.summary,
      request.canonicalPaths,
      request.canonicalRoots,
      request.createdAt,
    ]
    : request.kind === "exact-target" ? [
      request.version,
      request.kind,
      request.id,
      request.sessionId,
      request.requester,
      request.requesterId,
      request.toolName,
      request.summary,
      request.grantKey,
      request.canonicalPaths,
      request.authorizationTargets,
      request.policyReason,
      request.createdAt,
    ] : [
      request.version,
      request.kind,
      request.id,
      request.sessionId,
      request.requester,
      request.requesterId,
      request.toolName,
      request.summary,
      request.grantKey,
      request.protocolClass,
      request.hosts,
      request.rawTargets,
      request.commandDigest,
      request.policyGeneration,
      request.canonicalPaths,
      request.authorizationTargets,
      request.policyReason,
      request.createdAt,
    ];
  return createHash("sha256").update(JSON.stringify(fields)).digest("hex");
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

function isCanonicalPaths(value: unknown, minimumItems: number, maximumItems: number): value is string[] {
  return Array.isArray(value)
    && value.length >= minimumItems
    && value.length <= maximumItems
    && value.every((path) => typeof path === "string" && path.length > 0 && path.length <= MAX_STRING && isAbsolute(path));
}

function isBoundedStrings(value: unknown, minimumItems: number, maximumItems: number, maximumLength: number): value is string[] {
  return Array.isArray(value)
    && value.length >= minimumItems
    && value.length <= maximumItems
    && value.every((item) => isBoundedString(item, maximumLength));
}

function isApprovalScope(value: unknown): value is ApprovalScope {
  return value === "once" || value === "session";
}

function hasExactKeys(value: object, expected: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  return actual.length === sortedExpected.length && actual.every((key, index) => key === sortedExpected[index]);
}

function isTimestamp(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

const commonRequestKeys = [
  "version", "kind", "id", "sessionId", "requester", "requesterId", "toolName", "summary", "canonicalPaths", "createdAt",
] as const;

function parseRequest(value: unknown): ForwardedRequestFile | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const item = value as Record<string, unknown>;
  if (item.version !== PROTOCOL_VERSION || !isSafeId(item.id) || !isBoundedString(item.sessionId, 256) || item.requester !== "child") return undefined;
  if (!isBoundedString(item.requesterId, 256) || !isBoundedString(item.toolName, 256) || !isBoundedString(item.summary, MAX_STRING)) return undefined;
  if (!isTimestamp(item.createdAt)) return undefined;
  if (item.kind === "write-root") {
    if (!hasExactKeys(item, [...commonRequestKeys, "canonicalRoots"])) return undefined;
    if (!isCanonicalPaths(item.canonicalPaths, 1, 64) || !isCanonicalPaths(item.canonicalRoots, 1, 32)) return undefined;
    return item as unknown as ForwardedWriteRootRequest;
  }
  if (item.kind === "exact-target") {
    if (!hasExactKeys(item, [...commonRequestKeys, "grantKey", "authorizationTargets", "policyReason"])) return undefined;
    if (!isBoundedString(item.grantKey, 256) || !isBoundedStrings(item.authorizationTargets, 1, 16, 2048)
      || !isBoundedString(item.policyReason, MAX_STRING)) return undefined;
    if ((item.toolName === "bash" || item.toolName === "user_bash") && !isCanonicalPaths(item.canonicalPaths, 0, 0)) return undefined;
    else if ((item.toolName === "write" || item.toolName === "edit") && !isCanonicalPaths(item.canonicalPaths, 1, 1)) return undefined;
    else if (new Set(["read", "grep", "find", "ls"]).has(item.toolName as string) && !isCanonicalPaths(item.canonicalPaths, 0, 16)) return undefined;
    else if (!new Set(["bash", "user_bash", "read", "grep", "find", "ls", "write", "edit"]).has(item.toolName as string)
      && !isCanonicalPaths(item.canonicalPaths, 0, 0)) return undefined;
    return item as unknown as ForwardedExactTargetRequest;
  }
  if (item.kind === "network") {
    if (!hasExactKeys(item, [
      ...commonRequestKeys,
      "grantKey", "protocolClass", "hosts", "rawTargets", "commandDigest", "policyGeneration", "authorizationTargets", "policyReason",
    ])) return undefined;
    if (!isBoundedString(item.grantKey, 256)
      || !new Set(["proxy-http", "local-service", "raw-direct"]).has(item.protocolClass as string)
      || !isBoundedStrings(item.hosts, 0, 32, 253)
      || !isBoundedStrings(item.rawTargets, 0, 32, 512)
      || typeof item.commandDigest !== "string" || !/^[a-f0-9]{64}$/.test(item.commandDigest)
      || typeof item.policyGeneration !== "number" || !Number.isSafeInteger(item.policyGeneration) || item.policyGeneration <= 0
      || !isBoundedStrings(item.authorizationTargets, 1, 32, 2048)
      || !isBoundedString(item.policyReason, MAX_STRING)
      || !isCanonicalPaths(item.canonicalPaths, 0, 0)) return undefined;
    if (item.protocolClass === "raw-direct" ? item.rawTargets.length === 0 || item.hosts.length !== 0 : item.hosts.length === 0 || item.rawTargets.length !== 0) return undefined;
    return item as unknown as ForwardedNetworkRequest;
  }
  return undefined;
}

function parseResponse(value: unknown, id: string, sessionId: string): ForwardedResponseFile | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const item = value as Record<string, unknown>;
  const expectedKeys = item.approved === true
    ? ["version", "id", "sessionId", "requestHash", "approved", "scope", "reason", "respondedAt", "signature"]
    : ["version", "id", "sessionId", "requestHash", "approved", "reason", "respondedAt", "signature"];
  if (!hasExactKeys(item, expectedKeys)) return undefined;
  if (item.version !== PROTOCOL_VERSION || item.id !== id || item.sessionId !== sessionId || typeof item.approved !== "boolean") return undefined;
  if (typeof item.requestHash !== "string" || !/^[a-f0-9]{64}$/.test(item.requestHash)) return undefined;
  if (item.approved ? !isApprovalScope(item.scope) : item.scope !== undefined) return undefined;
  if (!isBoundedString(item.reason, MAX_STRING) || !isTimestamp(item.respondedAt)) return undefined;
  if (typeof item.signature !== "string" || decodeBase64(item.signature)?.length !== 64) return undefined;
  return item as unknown as ForwardedResponseFile;
}

interface ReadyMarker {
  version: 5;
  sessionId: string;
  publicKey: string;
  startedAt: number;
}

function parseMarker(value: unknown): ReadyMarker | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const item = value as Record<string, unknown>;
  if (!hasExactKeys(item, ["version", "sessionId", "publicKey", "startedAt"])) return undefined;
  if (item.version !== PROTOCOL_VERSION || !isBoundedString(item.sessionId, 256) || !isApprovalPublicKey(item.publicKey) || !isTimestamp(item.startedAt)) return undefined;
  return item as unknown as ReadyMarker;
}

async function assertSecureDirectory(path: string): Promise<void> {
  const direct = await lstat(path);
  if (!direct.isDirectory() || direct.isSymbolicLink()) throw new Error(`approval path is not a real directory: ${path}`);
  if ((direct.mode & 0o077) !== 0) throw new Error(`approval directory is not owner-only: ${path}`);
  const getuid = process.getuid;
  if (typeof getuid !== "function" || direct.uid !== getuid()) throw new Error(`approval directory is not owned by the current user: ${path}`);
  const resolved = await realpath(path);
  const target = await lstat(resolved);
  if (!target.isDirectory() || target.dev !== direct.dev || target.ino !== direct.ino) throw new Error(`approval directory did not resolve to itself: ${path}`);
}

async function readSecureJson(path: string): Promise<unknown> {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const item = await handle.stat();
    if (!item.isFile()) throw new Error(`approval path is not a regular file: ${path}`);
    if ((item.mode & 0o077) !== 0) throw new Error(`approval file is not owner-only: ${path}`);
    const getuid = process.getuid;
    if (typeof getuid !== "function" || item.uid !== getuid()) throw new Error(`approval file is not owned by the current user: ${path}`);
    const source = await handle.readFile({ encoding: "utf8" });
    return JSON.parse(source) as unknown;
  } finally {
    await handle.close();
  }
}

/** Atomically publishes a new owner-only file and refuses to replace a pre-created destination. */
async function writeJsonAtomic(path: string, value: unknown): Promise<void> {
  const temporary = `${path}.${process.pid}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, `${JSON.stringify(value)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await link(temporary, path);
  } finally {
    await rm(temporary, { force: true }).catch(() => undefined);
  }
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

interface ForwardTransportOptions {
  tempDirectory: string;
  sessionId: string;
  publicKey: string;
  timeoutMs?: number;
  pollMs?: number;
  idFactory?: () => string;
}

export type ForwardWriteRootApprovalOptions = ForwardTransportOptions
  & Omit<WriteRootApprovalRequest, "requester" | "kind">;
export type ForwardExactTargetApprovalOptions = ForwardTransportOptions
  & Omit<ExactTargetApprovalRequest, "requester" | "kind">;
export type ForwardNetworkApprovalOptions = ForwardTransportOptions
  & Omit<NetworkApprovalRequest, "requester" | "kind">;
export type ForwardApprovalOptions = ForwardTransportOptions & (
  | ({ kind: "write-root" } & Omit<WriteRootApprovalRequest, "requester" | "kind">)
  | ({ kind: "exact-target" } & Omit<ExactTargetApprovalRequest, "requester" | "kind">)
  | ({ kind: "network" } & Omit<NetworkApprovalRequest, "requester" | "kind">)
);

function validateForwardOptions(options: ForwardApprovalOptions): boolean {
  if (!isBoundedString(options.sessionId, 256) || !isBoundedString(options.requesterId, 256)
    || !isBoundedString(options.toolName, 256) || !isBoundedString(options.summary, MAX_STRING)) return false;
  if (options.kind === "write-root") {
    return isCanonicalPaths(options.canonicalPaths, 1, 64) && isCanonicalPaths(options.canonicalRoots, 1, 32);
  }
  if (options.kind === "network") {
    if (!isBoundedString(options.grantKey, 256)
      || !new Set(["proxy-http", "local-service", "raw-direct"]).has(options.protocolClass)
      || !isBoundedStrings(options.hosts, 0, 32, 253)
      || !isBoundedStrings(options.rawTargets, 0, 32, 512)
      || !/^[a-f0-9]{64}$/.test(options.commandDigest)
      || !Number.isSafeInteger(options.policyGeneration) || options.policyGeneration <= 0
      || !isBoundedStrings(options.authorizationTargets, 1, 32, 2048)
      || !isBoundedString(options.policyReason, MAX_STRING)
      || !isCanonicalPaths(options.canonicalPaths, 0, 0)) return false;
    return options.protocolClass === "raw-direct"
      ? options.rawTargets.length > 0 && options.hosts.length === 0
      : options.hosts.length > 0 && options.rawTargets.length === 0;
  }
  if (!isBoundedString(options.grantKey, 256) || !isBoundedStrings(options.authorizationTargets, 1, 16, 2048)
    || !isBoundedString(options.policyReason, MAX_STRING)) return false;
  if (options.toolName === "bash" || options.toolName === "user_bash") return isCanonicalPaths(options.canonicalPaths, 0, 0);
  if (options.toolName === "write" || options.toolName === "edit") return isCanonicalPaths(options.canonicalPaths, 1, 1);
  if (new Set(["read", "grep", "find", "ls"]).has(options.toolName)) return isCanonicalPaths(options.canonicalPaths, 0, 16);
  return isCanonicalPaths(options.canonicalPaths, 0, 0);
}

/** Descendant-to-root forwarding. Every missing/invalid/error outcome is a denial. */
export async function requestForwardedApproval(options: ForwardApprovalOptions): Promise<ApprovalResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const pollMs = options.pollMs ?? DEFAULT_POLL_MS;
  const publicKey = decodeApprovalPublicKey(options.publicKey);
  if (!publicKey) return { approved: false, reason: "pi-guard child is missing a valid inherited approval public key" };
  if (!isBoundedString(options.tempDirectory, MAX_STRING) || !isAbsolute(options.tempDirectory) || !validateForwardOptions(options)) {
    return { approved: false, reason: "pi-guard approval protocol rejected invalid request details" };
  }
  const location = approvalForwardingPaths(options.tempDirectory, options.sessionId);
  let id: string;
  try {
    id = (options.idFactory ?? randomUUID)();
  } catch (error) {
    return { approved: false, reason: `pi-guard approval protocol could not generate a request ID: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (!isSafeId(id)) return { approved: false, reason: "pi-guard approval protocol generated an invalid request ID" };

  const requestPath = join(location.requests, `${id}.json`);
  const responsePath = join(location.responses, `${id}.json`);
  try {
    await Promise.all([
      assertSecureDirectory(location.root),
      assertSecureDirectory(location.requests),
      assertSecureDirectory(location.responses),
    ]);
    const marker = parseMarker(await readSecureJson(location.marker));
    if (!marker || marker.sessionId !== options.sessionId || marker.publicKey !== options.publicKey) {
      return { approved: false, reason: "pi-guard root approval server marker is invalid or unauthenticated" };
    }
    await Promise.all([access(location.requests), access(location.responses)]);
    if (await access(responsePath).then(() => true, () => false)) {
      return { approved: false, reason: "pi-guard approval protocol found a pre-created response file" };
    }
  } catch (error) {
    return { approved: false, reason: `no reachable interactive root approval server: ${error instanceof Error ? error.message : String(error)}` };
  }

  const common: ForwardedRequestCommon = {
    version: PROTOCOL_VERSION,
    id,
    sessionId: options.sessionId,
    requester: "child",
    requesterId: options.requesterId,
    toolName: options.toolName,
    summary: options.summary,
    canonicalPaths: [...options.canonicalPaths],
    createdAt: Date.now(),
  };
  const request: ForwardedRequestFile = options.kind === "write-root"
    ? { ...common, kind: "write-root", canonicalRoots: [...options.canonicalRoots] }
    : options.kind === "exact-target" ? {
      ...common,
      kind: "exact-target",
      grantKey: options.grantKey,
      authorizationTargets: [...options.authorizationTargets],
      policyReason: options.policyReason,
    } : {
      ...common,
      kind: "network",
      grantKey: options.grantKey,
      protocolClass: options.protocolClass,
      hosts: [...options.hosts],
      rawTargets: [...options.rawTargets],
      commandDigest: options.commandDigest,
      policyGeneration: options.policyGeneration,
      authorizationTargets: [...options.authorizationTargets],
      policyReason: options.policyReason,
    };

  try {
    await writeJsonAtomic(requestPath, request);
  } catch (error) {
    return { approved: false, reason: `could not write child approval request: ${error instanceof Error ? error.message : String(error)}` };
  }

  try {
    const deadline = Date.now() + Math.max(0, Math.min(timeoutMs, 300_000));
    while (Date.now() < deadline) {
      try {
        const response = parseResponse(await readSecureJson(responsePath), id, options.sessionId);
        if (!response) return { approved: false, reason: "invalid or mismatched root approval response" };
        if (response.requestHash !== requestDigest(request)) return { approved: false, reason: "root approval response does not match the child request" };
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
      await sleep(Math.max(1, Math.min(pollMs, 10_000)));
    }
    return { approved: false, reason: "timed out waiting for interactive root approval" };
  } finally {
    await Promise.all([rm(requestPath, { force: true }), rm(responsePath, { force: true })]).catch(() => undefined);
  }
}

/** Compatibility helper for write-root callers; the wire request is still strict v5. */
export function requestForwardedWriteRootApproval(options: ForwardWriteRootApprovalOptions): Promise<ApprovalResult> {
  return requestForwardedApproval({ ...options, kind: "write-root" });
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
  decide(request: ApprovalRequest): Promise<ApprovalResult>;
}

/** Root-side, session-scoped v5 inbox shared by direct and nested descendants. */
export function createApprovalServer(options: ApprovalServerOptions): ApprovalServer {
  const location = approvalForwardingPaths(options.tempDirectory, options.sessionId);
  const parent = join(options.tempDirectory, "pi-guard-approvals");
  const publicKey = encodeApprovalPublicKey(options.signingKey);
  const pollMs = options.pollMs ?? DEFAULT_POLL_MS;
  let timer: NodeJS.Timeout | undefined;
  let stopped = true;
  let processing = false;
  let ownsRoot = false;

  async function processInbox(): Promise<void> {
    if (processing || stopped) return;
    processing = true;
    try {
      await Promise.all([assertSecureDirectory(location.root), assertSecureDirectory(location.requests), assertSecureDirectory(location.responses)]);
      const names = (await readdir(location.requests)).filter((name) => name.endsWith(".json")).sort();
      for (const name of names) {
        if (stopped) return;
        const requestPath = join(location.requests, name);
        let request: ForwardedRequestFile | undefined;
        try {
          request = parseRequest(await readSecureJson(requestPath));
        } catch {
          request = undefined;
        }
        if (!request || `${request.id}.json` !== name || request.sessionId !== options.sessionId) {
          await rm(requestPath, { force: true }).catch(() => undefined);
          continue;
        }

        const publicRequest: ApprovalRequest = request.kind === "write-root"
          ? {
            kind: "write-root",
            requester: "child",
            requesterId: request.requesterId,
            toolName: request.toolName,
            summary: request.summary,
            canonicalPaths: [...request.canonicalPaths],
            canonicalRoots: [...request.canonicalRoots],
          }
          : request.kind === "exact-target" ? {
            kind: "exact-target",
            requester: "child",
            requesterId: request.requesterId,
            toolName: request.toolName,
            summary: request.summary,
            grantKey: request.grantKey,
            canonicalPaths: [...request.canonicalPaths],
            authorizationTargets: [...request.authorizationTargets],
            policyReason: request.policyReason,
          } : {
            kind: "network",
            requester: "child",
            requesterId: request.requesterId,
            toolName: request.toolName,
            summary: request.summary,
            canonicalPaths: [],
            grantKey: request.grantKey,
            protocolClass: request.protocolClass,
            hosts: [...request.hosts],
            rawTargets: [...request.rawTargets],
            commandDigest: request.commandDigest,
            policyGeneration: request.policyGeneration,
            authorizationTargets: [...request.authorizationTargets],
            policyReason: request.policyReason,
          };
        let decision: ApprovalResult;
        try {
          decision = await options.decide(publicRequest);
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
    }, Math.max(1, Math.min(pollMs, 10_000)));
    timer.unref();
  }

  return {
    async start() {
      if (!isBoundedString(options.sessionId, 256)) throw new Error("pi-guard approval server received an invalid session ID");
      try {
        await mkdir(parent, { mode: 0o700 });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      }
      await assertSecureDirectory(parent);
      await mkdir(location.root, { mode: 0o700 });
      ownsRoot = true;
      await Promise.all([
        mkdir(location.requests, { mode: 0o700 }),
        mkdir(location.responses, { mode: 0o700 }),
      ]);
      await Promise.all([
        assertSecureDirectory(location.root),
        assertSecureDirectory(location.requests),
        assertSecureDirectory(location.responses),
      ]);
      await writeJsonAtomic(location.marker, { version: PROTOCOL_VERSION, sessionId: options.sessionId, publicKey, startedAt: Date.now() });
      stopped = false;
      await processInbox();
      schedule();
    },
    async stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      timer = undefined;
      if (ownsRoot) await rm(location.root, { recursive: true, force: true });
      ownsRoot = false;
    },
  };
}

/** Retained for callers using the former write-root-only factory name. */
export const createWriteRootApprovalServer = createApprovalServer;
