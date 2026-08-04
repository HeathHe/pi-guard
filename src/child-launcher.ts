import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { chmod, lstat, mkdtemp, open, realpath, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import type { GuardPolicySnapshotV1 } from "./policy-snapshot.ts";

export const CHILD_WRAPPER_ENV = "PI_SUBAGENT_PI_BINARY";
export const ROUTER_DIRECTORY_ENV = "PI_GUARD_LAUNCH_REGISTRY_DIR";
export const ROOT_ROUTE_ENV = "PI_GUARD_ROOT_ROUTE_ID";
export const REQUIRED_GUARD_ENV = "PI_GUARD_REQUIRED";
export const REQUIRED_EXTENSION_ENV = "PI_GUARD_REQUIRED_EXTENSION";
export const EXTENSION_DIGEST_ENV = "PI_GUARD_EXTENSION_DIGEST";
export const READY_PATH_ENV = "PI_GUARD_READY_PATH";
export const READY_NONCE_ENV = "PI_GUARD_READY_NONCE";

const INFRA_ENV_KEYS = [
  CHILD_WRAPPER_ENV,
  ROUTER_DIRECTORY_ENV,
  "PI_GUARD_DOWNSTREAM_PI_BINARY",
  "PI_GUARD_REAL_NODE_BINARY",
  "PI_GUARD_REAL_PI_CLI",
  REQUIRED_EXTENSION_ENV,
  EXTENSION_DIGEST_ENV,
] as const;
type InfraEnvKey = (typeof INFRA_ENV_KEYS)[number];

export interface GuardLaunchRouteV1 {
  version: 1;
  parentSessionId: string;
  guardSessionId: string;
  extensionPath: string;
  extensionDigest: string;
  policySnapshotPath: string;
  policyDigest: string;
  approvalPublicKey: string;
  generation: number;
  createdAt: number;
}

interface RouterState {
  env: NodeJS.ProcessEnv;
  wrapperPath: string;
  extensionPath: string;
  extensionDigest: string;
  routerDirectory: string;
  previous: Map<InfraEnvKey, string | undefined>;
  owned: Record<InfraEnvKey, string | undefined>;
  routes: Map<string, GuardLaunchRouteV1>;
}

const ROUTERS_SYMBOL = Symbol.for("@heathehe/pi-guard.launch-routers.v1");
const sharedGlobal = globalThis as typeof globalThis & {
  [ROUTERS_SYMBOL]?: WeakMap<NodeJS.ProcessEnv, RouterState>;
};
const routers = sharedGlobal[ROUTERS_SYMBOL] ??= new WeakMap<NodeJS.ProcessEnv, RouterState>();

export interface ChildLauncherRegistration {
  readonly wrapperPath: string;
  readonly extensionPath: string;
  readonly extensionDigest: string;
  readonly parentSessionId?: string;
  updatePolicy(snapshot: GuardPolicySnapshotV1, snapshotPath?: string): void | Promise<void>;
  isOwned(): boolean;
  cleanup(): void | Promise<void>;
}

async function canonicalRegularFile(path: string, label: string): Promise<string> {
  if (!isAbsolute(path)) throw new Error(`${label} must be an absolute path`);
  const canonical = await realpath(path);
  const stat = await lstat(canonical);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`${label} is not a regular file: ${canonical}`);
  return canonical;
}

export async function sha256File(path: string): Promise<string> {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error(`cannot hash non-regular file: ${path}`);
    return createHash("sha256").update(await handle.readFile()).digest("hex");
  } finally {
    await handle.close();
  }
}

export function launchRoutePath(routerDirectory: string, parentSessionId: string): string {
  return join(routerDirectory, `${createHash("sha256").update(parentSessionId).digest("hex")}.json`);
}

async function writeRoute(router: RouterState, route: GuardLaunchRouteV1): Promise<void> {
  const path = launchRoutePath(router.routerDirectory, route.parentSessionId);
  const temporary = join(router.routerDirectory, `.route.${process.pid}.${randomUUID()}.tmp`);
  try {
    await writeFile(temporary, `${JSON.stringify(route)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await rename(temporary, path);
    await chmod(path, 0o600);
  } finally {
    await rm(temporary, { force: true }).catch(() => undefined);
  }
}

async function createRouter(input: {
  env: NodeJS.ProcessEnv;
  wrapperPath: string;
  extensionPath: string;
  extensionDigest: string;
  argv1?: string;
  execPath?: string;
}): Promise<RouterState> {
  const { env, wrapperPath, extensionPath, extensionDigest } = input;
  const previous = new Map<InfraEnvKey, string | undefined>(INFRA_ENV_KEYS.map((key) => [key, env[key]]));
  const existingBinary = env[CHILD_WRAPPER_ENV]?.trim();
  let downstreamBinary: string | undefined;
  let realNode: string | undefined;
  let realPiCli: string | undefined;
  if (existingBinary) {
    const canonicalExisting = isAbsolute(existingBinary)
      ? await realpath(existingBinary).catch(() => undefined)
      : undefined;
    if (canonicalExisting !== wrapperPath) {
      downstreamBinary = existingBinary;
    } else if (env.PI_GUARD_DOWNSTREAM_PI_BINARY?.trim()) {
      downstreamBinary = env.PI_GUARD_DOWNSTREAM_PI_BINARY.trim();
    } else if (env.PI_GUARD_REAL_NODE_BINARY && env.PI_GUARD_REAL_PI_CLI) {
      realNode = await canonicalRegularFile(env.PI_GUARD_REAL_NODE_BINARY, "inherited real Node executable");
      realPiCli = await canonicalRegularFile(env.PI_GUARD_REAL_PI_CLI, "inherited real Pi CLI entrypoint");
    }
  }
  if (!downstreamBinary && (!realNode || !realPiCli)) {
    const argv1 = input.argv1 ?? process.argv[1];
    const execPath = input.execPath ?? process.execPath;
    if (!argv1 || !execPath) throw new Error("cannot resolve the real Pi CLI for child launches");
    realNode = await canonicalRegularFile(await realpath(execPath), "Node executable");
    realPiCli = await canonicalRegularFile(await realpath(argv1), "Pi CLI entrypoint");
    if (realPiCli === wrapperPath) throw new Error("resolved Pi CLI recursively points to the pi-guard child wrapper");
  }
  if (realPiCli === wrapperPath) throw new Error("inherited Pi CLI recursively points to the pi-guard child wrapper");
  const routerDirectory = await mkdtemp(join(tmpdir(), "pi-guard-launch-router-"));
  await chmod(routerDirectory, 0o700);
  const owned: Record<InfraEnvKey, string | undefined> = {
    PI_SUBAGENT_PI_BINARY: wrapperPath,
    PI_GUARD_LAUNCH_REGISTRY_DIR: routerDirectory,
    PI_GUARD_DOWNSTREAM_PI_BINARY: downstreamBinary,
    PI_GUARD_REAL_NODE_BINARY: realNode,
    PI_GUARD_REAL_PI_CLI: realPiCli,
    PI_GUARD_REQUIRED_EXTENSION: extensionPath,
    PI_GUARD_EXTENSION_DIGEST: extensionDigest,
  };
  for (const [key, value] of Object.entries(owned) as [InfraEnvKey, string | undefined][]) {
    if (value === undefined) delete env[key]; else env[key] = value;
  }
  const router: RouterState = {
    env, wrapperPath, extensionPath, extensionDigest, routerDirectory, previous, owned, routes: new Map(),
  };
  routers.set(env, router);
  return router;
}

export async function installChildLauncher(input: {
  wrapperPath: string;
  extensionPath: string;
  snapshotPath: string;
  snapshot: GuardPolicySnapshotV1;
  parentSessionId?: string;
  approvalPublicKey?: string;
  env?: NodeJS.ProcessEnv;
  argv1?: string;
  execPath?: string;
}): Promise<ChildLauncherRegistration> {
  const env = input.env ?? process.env;
  const wrapperPath = await canonicalRegularFile(input.wrapperPath, "pi-guard child wrapper");
  const extensionPath = await canonicalRegularFile(input.extensionPath, "pi-guard extension");
  const extensionDigest = await sha256File(extensionPath);
  if (extensionDigest !== input.snapshot.extensionDigest) throw new Error("pi-guard extension changed after policy snapshot publication");
  const parentSessionId = input.parentSessionId ?? input.snapshot.sessionId;
  if (!parentSessionId || parentSessionId.length > 512) throw new Error("child launcher parent session id is invalid");
  const approvalPublicKey = input.approvalPublicKey ?? env.PI_GUARD_APPROVAL_PUBLIC_KEY;
  if (!approvalPublicKey) throw new Error("child launcher approval public key is missing");

  let router = routers.get(env);
  if (!router) {
    router = await createRouter({ env, wrapperPath, extensionPath, extensionDigest, argv1: input.argv1, execPath: input.execPath });
  } else if (router.wrapperPath !== wrapperPath || router.extensionPath !== extensionPath || router.extensionDigest !== extensionDigest) {
    throw new Error("pi-guard child router infrastructure changed while sessions are active");
  }
  if (router.routes.has(parentSessionId)) throw new Error(`pi-guard child route already exists for session ${parentSessionId}`);

  let snapshotPath = await canonicalRegularFile(input.snapshotPath, "pi-guard policy snapshot");
  const makeRoute = (snapshot: GuardPolicySnapshotV1): GuardLaunchRouteV1 => ({
    version: 1,
    parentSessionId,
    guardSessionId: snapshot.sessionId,
    extensionPath,
    extensionDigest,
    policySnapshotPath: snapshotPath,
    policyDigest: snapshot.policyDigest,
    approvalPublicKey,
    generation: snapshot.generation,
    createdAt: Date.now(),
  });
  let route = makeRoute(input.snapshot);
  router.routes.set(parentSessionId, route);
  await writeRoute(router, route);
  let cleaned = false;
  let routeQueue: Promise<void> = Promise.resolve();
  const registration: ChildLauncherRegistration = {
    wrapperPath,
    extensionPath,
    extensionDigest,
    parentSessionId,
    updatePolicy(snapshot, nextSnapshotPath) {
      const operation = routeQueue.then(async () => {
        if (cleaned || !registration.isOwned()) throw new Error("pi-guard no longer owns this child launch route");
        if (snapshot.extensionDigest !== extensionDigest || snapshot.sessionId !== route.guardSessionId) {
          throw new Error("updated policy snapshot references a different guard identity");
        }
        try {
          if (nextSnapshotPath) snapshotPath = await canonicalRegularFile(nextSnapshotPath, "pi-guard policy snapshot");
          if (cleaned) throw new Error("pi-guard child launch route was closed during policy publication");
          route = makeRoute(snapshot);
          router!.routes.set(parentSessionId, route);
          await writeRoute(router!, route);
        } catch (error) {
          router!.routes.delete(parentSessionId);
          await rm(launchRoutePath(router!.routerDirectory, parentSessionId), { force: true });
          throw error;
        }
      });
      routeQueue = operation.catch(() => undefined);
      return operation;
    },
    isOwned() {
      return !cleaned
        && routers.get(env) === router
        && router!.routes.get(parentSessionId) === route
        && INFRA_ENV_KEYS.every((key) => env[key] === router!.owned[key]);
    },
    async cleanup() {
      if (cleaned) return;
      cleaned = true;
      await routeQueue;
      if (router!.routes.get(parentSessionId) === route) router!.routes.delete(parentSessionId);
      await rm(launchRoutePath(router!.routerDirectory, parentSessionId), { force: true });
      if (router!.routes.size !== 0) return;
      routers.delete(env);
      for (const key of INFRA_ENV_KEYS) {
        if (env[key] !== router!.owned[key]) continue;
        const original = router!.previous.get(key);
        if (original === undefined) delete env[key]; else env[key] = original;
      }
      await rm(router!.routerDirectory, { recursive: true, force: true });
    },
  };
  return registration;
}

export function childLauncherEnvironmentReady(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.PI_SUBAGENT_CHILD === "1") {
    return env[REQUIRED_EXTENSION_ENV] !== undefined
      && env[EXTENSION_DIGEST_ENV] !== undefined
      && env.PI_GUARD_POLICY_SNAPSHOT_PATH !== undefined
      && env.PI_GUARD_SESSION_ID !== undefined;
  }
  const router = routers.get(env);
  return router !== undefined
    && env[CHILD_WRAPPER_ENV] === router.wrapperPath
    && env[ROUTER_DIRECTORY_ENV] === router.routerDirectory;
}

export async function assertChildRouteLive(env: NodeJS.ProcessEnv = process.env): Promise<void> {
  if (env.PI_SUBAGENT_CHILD !== "1" || env.PI_GUARD_REQUIRED !== "1") return;
  const routerDirectory = env[ROUTER_DIRECTORY_ENV];
  const rootRouteId = env[ROOT_ROUTE_ENV];
  if (!routerDirectory || !isAbsolute(routerDirectory) || !rootRouteId) {
    throw new Error("required child is missing its Root launch route");
  }
  const directory = await lstat(routerDirectory);
  if (!directory.isDirectory() || directory.isSymbolicLink() || (directory.mode & 0o077) !== 0) {
    throw new Error("required child launch registry is not owner-only");
  }
  if (typeof process.getuid !== "function" || directory.uid !== process.getuid()) {
    throw new Error("required child launch registry has the wrong owner");
  }
  const handle = await open(launchRoutePath(routerDirectory, rootRouteId), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || (stat.mode & 0o077) !== 0 || stat.size <= 0 || stat.size > 256 * 1024) {
      throw new Error("required child launch route is invalid");
    }
    if (typeof process.getuid !== "function" || stat.uid !== process.getuid()) throw new Error("required child launch route has the wrong owner");
    const route = JSON.parse(await handle.readFile("utf8")) as Partial<GuardLaunchRouteV1>;
    if (route.version !== 1
      || route.parentSessionId !== rootRouteId
      || route.guardSessionId !== env.PI_GUARD_SESSION_ID
      || route.approvalPublicKey !== env.PI_GUARD_APPROVAL_PUBLIC_KEY
      || route.extensionDigest !== env.PI_GUARD_EXTENSION_DIGEST
      || route.policyDigest !== env.PI_GUARD_POLICY_DIGEST) {
      throw new Error("required child Root route was revoked or replaced");
    }
  } finally {
    await handle.close();
  }
}

export async function writeReadyAttestation(input: {
  sessionId: string;
  policyDigest: string;
  extensionDigest: string;
  env?: NodeJS.ProcessEnv;
}): Promise<void> {
  const env = input.env ?? process.env;
  if (env[REQUIRED_GUARD_ENV] !== "1") return;
  const path = env[READY_PATH_ENV];
  const nonce = env[READY_NONCE_ENV];
  if (!path || !nonce || !isAbsolute(path)) throw new Error("required child is missing its readiness attestation channel");
  const parent = dirname(path);
  const direct = await lstat(parent);
  if (!direct.isDirectory() || direct.isSymbolicLink() || (direct.mode & 0o077) !== 0) {
    throw new Error("readiness attestation directory is not owner-only");
  }
  if (typeof process.getuid !== "function" || direct.uid !== process.getuid()) throw new Error("readiness attestation directory has the wrong owner");
  const temporary = join(parent, `.ready.${process.pid}.${randomUUID()}.tmp`);
  const value = {
    version: 1,
    nonce,
    sessionId: input.sessionId,
    policyDigest: input.policyDigest,
    extensionDigest: input.extensionDigest,
    pid: process.pid,
    readyAt: Date.now(),
  };
  try {
    await writeFile(temporary, `${JSON.stringify(value)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await rename(temporary, path);
  } finally {
    await rm(temporary, { force: true }).catch(() => undefined);
  }
}
