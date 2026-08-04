import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { createServer } from "node:net";
import { dirname, join } from "node:path";
import test from "node:test";
import {
  createSandboxedBashOperations,
  createEphemeralNetworkBashOperations,
  initializeSandbox,
  resetSandbox,
} from "../src/sandbox.ts";
import { prepareGuardPaths } from "../src/paths.ts";

const exists = (path: string): Promise<boolean> => access(path).then(() => true, () => false);

test("OS sandbox enforces baseline, sensitive, and approved read-only write boundaries", async (context) => {
  if (process.platform !== "darwin" && process.platform !== "linux") {
    context.skip(`sandbox integration is unavailable on ${process.platform}`);
    return;
  }

  const workspace = await mkdtemp(join(tmpdir(), "pi-guard-sandbox-workspace-"));
  const outside = join(dirname(process.cwd()), `.pi-guard-sandbox-outside-${randomUUID()}`);
  const sensitive = join(workspace, "sensitive");
  const protectedDirectory = join(workspace, ".codex");
  const gitDirectory = join(workspace, ".git");
  const gitHooksDirectory = join(gitDirectory, "hooks");
  await Promise.all([mkdir(outside), mkdir(sensitive), mkdir(protectedDirectory), mkdir(gitHooksDirectory, { recursive: true })]);
  await writeFile(join(sensitive, "secret.txt"), "secret\n");
  await writeFile(join(gitDirectory, "HEAD"), "ref: refs/heads/main\n");
  await writeFile(join(gitDirectory, "config"), "[core]\n\trepositoryformatversion = 0\n");
  await writeFile(join(gitHooksDirectory, "pre-commit"), "#!/bin/sh\nexit 0\n");
  const paths = await prepareGuardPaths(workspace, [sensitive], [], undefined, undefined, [], true);
  const canonicalProtectedDirectory = paths.workspaceMetadataDirectories.find((path) => path.endsWith("/.codex"));
  const canonicalGitDirectory = paths.workspaceMetadataDirectories.find((path) => path.endsWith("/.git"));
  assert.ok(canonicalProtectedDirectory);
  assert.ok(canonicalGitDirectory);

  const execute = async (command: string, extraWriteRoots: readonly string[] = []) => {
    let output = "";
    const operations = createSandboxedBashOperations(paths, extraWriteRoots);
    const result = await operations.exec(command, workspace, {
      env: process.env,
      timeout: 10,
      onData(chunk) { output += String(chunk); },
    });
    return { exitCode: result.exitCode, output };
  };

  try {
    try {
      await initializeSandbox(paths, { networkMode: "off", allowDomains: [], denyDomains: [], allowLocalBinding: false });
    } catch (error) {
      context.skip(`sandbox runtime dependencies unavailable: ${error instanceof Error ? error.message : String(error)}`);
      return;
    }

    assert.equal((await execute("printf ok > inside.txt")).exitCode, 0);
    assert.equal(await exists(join(workspace, "inside.txt")), true);

    const backgroundMarker = join(workspace, "background-survived.txt");
    const background = await execute(`node -e ${JSON.stringify(`setTimeout(()=>require('fs').writeFileSync(${JSON.stringify(backgroundMarker)},'survived'),1000);setInterval(()=>{},1000)`)} >/dev/null 2>&1 &`);
    assert.equal(background.exitCode, 0, background.output);
    await new Promise((resolve) => setTimeout(resolve, 1300));
    assert.equal(await exists(backgroundMarker), false, "sandbox worker must revoke background descendants before returning");

    const outsideTarget = join(outside, "blocked.txt");
    assert.notEqual((await execute(`printf blocked > ${JSON.stringify(outsideTarget)}`)).exitCode, 0);
    assert.equal(await exists(outsideTarget), false);

    assert.notEqual((await execute("test -r sensitive/secret.txt")).exitCode, 0);

    const protectedTarget = join(canonicalProtectedDirectory, "config.toml");
    assert.notEqual((await execute(`printf blocked > ${JSON.stringify(protectedTarget)}`)).exitCode, 0);
    assert.equal(await exists(protectedTarget), false);

    const protectedApproval = await execute(`printf approved > ${JSON.stringify(protectedTarget)}`, [canonicalProtectedDirectory]);
    assert.equal(protectedApproval.exitCode, 0, protectedApproval.output);
    assert.equal(await exists(protectedTarget), true);
    await rm(protectedTarget);

    assert.notEqual((await execute(`printf blocked-again > ${JSON.stringify(protectedTarget)}`)).exitCode, 0);
    assert.equal(await exists(protectedTarget), false);

    const gitHead = join(canonicalGitDirectory, "HEAD");
    const approvedGitHead = await execute(`printf 'ref: refs/heads/approved\\n' > ${JSON.stringify(gitHead)}`, [canonicalGitDirectory]);
    assert.equal(approvedGitHead.exitCode, 0, approvedGitHead.output);
    assert.equal(await readFile(gitHead, "utf8"), "ref: refs/heads/approved\n");

    const gitConfig = join(canonicalGitDirectory, "config");
    const originalGitConfig = await readFile(gitConfig, "utf8");
    assert.notEqual(
      (await execute(`printf malicious > ${JSON.stringify(gitConfig)}`, [canonicalGitDirectory])).exitCode,
      0,
      ".git/config must remain mandatory-denied after approving the .git root",
    );
    assert.equal(await readFile(gitConfig, "utf8"), originalGitConfig);

    const gitHook = join(canonicalGitDirectory, "hooks", "pre-commit");
    const originalGitHook = await readFile(gitHook, "utf8");
    assert.notEqual(
      (await execute(`printf malicious > ${JSON.stringify(gitHook)}`, [canonicalGitDirectory])).exitCode,
      0,
      ".git/hooks must remain mandatory-denied after approving the .git root",
    );
    assert.equal(await readFile(gitHook, "utf8"), originalGitHook);
  } finally {
    await resetSandbox().catch(() => undefined);
    await rm(workspace, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  }
});

test("ephemeral direct network does not expand the baseline worker and preserves filesystem policy", async (context) => {
  if (process.platform !== "darwin" && process.platform !== "linux") {
    context.skip(`sandbox integration is unavailable on ${process.platform}`);
    return;
  }
  const workspace = await mkdtemp(join(tmpdir(), "pi-guard-network-workspace-"));
  const sensitive = join(workspace, "sensitive");
  await mkdir(sensitive);
  await writeFile(join(sensitive, "secret.txt"), "secret\n");
  const paths = await prepareGuardPaths(workspace, [sensitive], [], undefined, undefined, [], true);
  const sessionId = `network-baseline-${randomUUID()}`;
  const network = { networkMode: "off" as const, allowDomains: [], denyDomains: [], allowLocalBinding: false };
  const server = createServer((socket) => socket.end("ok"));
  await new Promise<void>((resolve, reject) => server.listen(0, "127.0.0.1", resolve).once("error", reject));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const command = `node -e ${JSON.stringify(`const n=require('net').connect(${address.port},'127.0.0.1');n.on('data',d=>process.stdout.write(d));n.on('error',e=>{console.error(e.code||e.message);process.exit(2)})`)}`;
  const execute = async (operations: ReturnType<typeof createSandboxedBashOperations>) => {
    let output = "";
    const result = await operations.exec(command, workspace, {
      env: process.env,
      timeout: 10,
      onData(chunk) { output += String(chunk); },
    });
    return { result, output };
  };
  try {
    try { await initializeSandbox(paths, network, sessionId); }
    catch (error) {
      context.skip(`sandbox runtime dependencies unavailable: ${error instanceof Error ? error.message : String(error)}`);
      return;
    }
    const blocked = await execute(createSandboxedBashOperations(paths, [], sessionId));
    assert.notEqual(blocked.result.exitCode, 0);
    assert.match(blocked.output, /pi-guard network policy diagnostic/);

    const approved = await execute(createEphemeralNetworkBashOperations(paths, network, {
      protocolClass: "raw-direct",
      hosts: [],
      rawTargets: [`127.0.0.1:${address.port}`],
      commandDigest: "a".repeat(64),
    }));
    assert.equal(approved.result.exitCode, 0, approved.output);
    assert.match(approved.output, /ok/);

    const filesystemCheck = await createEphemeralNetworkBashOperations(paths, network, {
      protocolClass: "raw-direct", hosts: [], rawTargets: [`127.0.0.1:${address.port}`], commandDigest: "b".repeat(64),
    }).exec("test -r sensitive/secret.txt", workspace, { env: process.env, timeout: 10, onData() {} });
    assert.notEqual(filesystemCheck.exitCode, 0, "network approval must retain sensitive filesystem denial");

    const blockedAgain = await execute(createSandboxedBashOperations(paths, [], sessionId));
    assert.notEqual(blockedAgain.result.exitCode, 0, "ephemeral approval must not mutate the baseline worker");
  } finally {
    server.close();
    await resetSandbox(sessionId).catch(() => undefined);
    await rm(workspace, { recursive: true, force: true });
  }
});

test("local-service approval reaches an approved *.localhost HTTP service through the per-call broker", async (context) => {
  if (process.platform !== "darwin" && process.platform !== "linux") {
    context.skip(`sandbox integration is unavailable on ${process.platform}`);
    return;
  }
  if (spawnSync("sh", ["-c", "command -v curl"], { stdio: "ignore" }).status !== 0) {
    context.skip("curl is unavailable");
    return;
  }
  const workspace = await mkdtemp(join(tmpdir(), "pi-guard-local-service-"));
  const paths = await prepareGuardPaths(workspace, [], [], undefined, undefined, [], true);
  const server = createServer((socket) => socket.end("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nlocal-ok"));
  await new Promise<void>((resolve, reject) => server.listen(0, "127.0.0.1", resolve).once("error", reject));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  let output = "";
  try {
    const result = await createEphemeralNetworkBashOperations(
      paths,
      { networkMode: "off", allowDomains: [], denyDomains: [], allowLocalBinding: false },
      {
        protocolClass: "local-service",
        hosts: ["review.localhost"],
        rawTargets: [],
        commandDigest: "c".repeat(64),
      },
    ).exec(`curl --fail --silent --show-error http://review.localhost:${address.port}/probe`, workspace, {
      env: process.env,
      timeout: 15,
      onData(chunk) { output += String(chunk); },
    });
    assert.equal(result.exitCode, 0, output);
    assert.match(output, /local-ok/);
  } catch (error) {
    if (/sandbox-runtime|sandbox worker.*initial/i.test(error instanceof Error ? error.message : String(error))) {
      context.skip(`sandbox runtime dependencies unavailable: ${error instanceof Error ? error.message : String(error)}`);
      return;
    }
    throw error;
  } finally {
    server.close();
    await rm(workspace, { recursive: true, force: true });
  }
});

test("concurrent session sandbox workers isolate write roots and teardown independently", async (context) => {
  if (process.platform !== "darwin" && process.platform !== "linux") {
    context.skip(`sandbox integration is unavailable on ${process.platform}`);
    return;
  }
  const parent = dirname(process.cwd());
  const workspaceA = await mkdtemp(join(parent, ".pi-guard-worker-a-"));
  const workspaceB = await mkdtemp(join(parent, ".pi-guard-worker-b-"));
  const sessionA = `sandbox-a-${randomUUID()}`;
  const sessionB = `sandbox-b-${randomUUID()}`;
  const pathsA = await prepareGuardPaths(workspaceA, [], [], undefined, undefined, [], true);
  const pathsB = await prepareGuardPaths(workspaceB, [], [], undefined, undefined, [], true);
  const network = { networkMode: "off" as const, allowDomains: [], denyDomains: [], allowLocalBinding: false };
  const run = async (sessionId: string, paths: typeof pathsA, cwd: string, command: string) => {
    let output = "";
    const result = await createSandboxedBashOperations(paths, [], sessionId).exec(command, cwd, {
      env: process.env,
      timeout: 10,
      onData(chunk) { output += String(chunk); },
    });
    return { result, output };
  };
  try {
    try {
      await Promise.all([
        initializeSandbox(pathsA, network, sessionA),
        initializeSandbox(pathsB, network, sessionB),
      ]);
    } catch (error) {
      context.skip(`sandbox runtime dependencies unavailable: ${error instanceof Error ? error.message : String(error)}`);
      return;
    }
    assert.equal((await run(sessionA, pathsA, workspaceA, "printf a > own-a.txt")).result.exitCode, 0);
    assert.equal((await run(sessionB, pathsB, workspaceB, "printf b > own-b.txt")).result.exitCode, 0);
    assert.notEqual(
      (await run(sessionA, pathsA, workspaceA, `printf crossed > ${JSON.stringify(join(workspaceB, "from-a.txt"))}`)).result.exitCode,
      0,
    );
    assert.equal(await exists(join(workspaceB, "from-a.txt")), false);

    await resetSandbox(sessionA);
    assert.equal(
      (await run(sessionB, pathsB, workspaceB, "printf still-alive > after-a-reset.txt")).result.exitCode,
      0,
      "stopping A must not reset B's SandboxManager/proxy",
    );
  } finally {
    await Promise.all([resetSandbox(sessionA), resetSandbox(sessionB)]).catch(() => undefined);
    await Promise.all([
      rm(workspaceA, { recursive: true, force: true }),
      rm(workspaceB, { recursive: true, force: true }),
    ]);
  }
});
