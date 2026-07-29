import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdtemp, mkdir, symlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
// The production CLI intentionally stays plain ESM so it can run before a TS loader exists.
// @ts-expect-error no declaration file is shipped for the executable module
import { main, parseCliArgs } from "../bin/pi-guard.mjs";
import { analyzeBash } from "../src/bash-parser.ts";
import { loadConfig } from "../src/config.ts";
import { resolveMode } from "../src/mode.ts";
import { checkWorkspacePath, isSensitivePath, resolveWorkspace } from "../src/paths.ts";
import { decideBash, decideTool } from "../src/policy.ts";
import { createDeniedBashOperations } from "../src/sandbox.ts";
import { startGuardSession } from "../src/session.ts";

const fixture = async () => mkdtemp(join(tmpdir(), "pi-guard-test-"));

test("root mode priority and mutual exclusion", () => {
  assert.equal(resolveMode({ child: false, envMode: "safe", defaultMode: "full-auto", flags: { yolo: true } }), "yolo");
  assert.equal(resolveMode({ child: false, defaultMode: "full-auto" }), "full-auto");
  assert.throws(() => resolveMode({ child: false, flags: { safe: true, yolo: true } }), /mutually exclusive/);
});

test("child only accepts inherited mode and does not consult flags/default", () => {
  assert.equal(resolveMode({ child: true, envMode: "safe", defaultMode: "yolo", flags: { yolo: true } }), "safe");
  assert.throws(() => resolveMode({ child: true, defaultMode: "full-auto" }), /inherited/);
});

test("root session owns env and cleanup restores it; child does not mutate", () => {
  const env: NodeJS.ProcessEnv = { PI_GUARD_MODE: "safe" };
  const root = startGuardSession("full-auto", env, () => "session-1");
  assert.deepEqual([env.PI_GUARD_MODE, env.PI_GUARD_SESSION_ID], ["full-auto", "session-1"]);
  root.cleanup(); assert.equal(env.PI_GUARD_MODE, "safe"); assert.equal(env.PI_GUARD_SESSION_ID, undefined);
  const childEnv: NodeJS.ProcessEnv = { PI_SUBAGENT_CHILD: "1", PI_GUARD_MODE: "safe", PI_GUARD_SESSION_ID: "parent" };
  const child = startGuardSession("safe", childEnv); child.cleanup(); assert.equal(childEnv.PI_GUARD_SESSION_ID, "parent");
  assert.throws(() => startGuardSession("safe", { PI_SUBAGENT_CHILD: "1", PI_GUARD_MODE: "safe" }), /SESSION_ID/);

  const changedEnv: NodeJS.ProcessEnv = {};
  const changed = startGuardSession("safe", changedEnv, () => "owned");
  changedEnv.PI_GUARD_MODE = "yolo";
  changed.cleanup();
  assert.equal(changedEnv.PI_GUARD_MODE, "yolo", "cleanup must not overwrite a later owner");
});

test("workspace path canonicalization blocks traversal and symlink escapes", async () => {
  const root = await fixture(); const outside = await fixture(); await mkdir(join(root, "inside")); await writeFile(join(outside, "secret"), "x");
  await symlink(outside, join(root, "escape")); const workspace = await resolveWorkspace(root);
  assert.equal((await checkWorkspacePath("inside/new.txt", root, workspace)).allowed, true);
  assert.equal((await checkWorkspacePath("../elsewhere", root, workspace)).allowed, false);
  assert.equal((await checkWorkspacePath("escape/secret", root, workspace)).allowed, false);
});

test("sensitive read detects direct and symlink paths", async () => {
  const home = await fixture(); const cwd = await fixture(); await mkdir(join(home, ".ssh")); await writeFile(join(home, ".ssh", "id"), "x"); await symlink(join(home, ".ssh"), join(cwd, "keys"));
  assert.equal(await isSensitivePath(join(home, ".ssh", "id"), cwd, home), true);
  assert.equal(await isSensitivePath("keys/id", cwd, home), true);
});

test("tree-sitter validates syntax and enumerates nested commands", async () => {
  const analysis = await analyzeBash("echo ok && (git status; rm -rf build)");
  assert.deepEqual(analysis.commands.map((item) => item.name), ["echo", "git", "rm"]);
  await assert.rejects(() => analyzeBash("echo $("), /invalid Bash syntax/);
});

test("hard deny applies in non-yolo and yolo bypasses it", async () => {
  const workspace = await fixture();
  for (const command of ["sudo echo x", "env sudo echo x", "command doas true", "shutdown -h now", "reboot", "mount /dev/x /mnt", "umount /mnt", "rm -fr build", "rm --recursive --force build", `touch ${join(homedir(), "pi-guard-outside")}`, "echo x > ~/.bashrc"]) {
    assert.equal((await decideBash(command, "full-auto", workspace)).action, "deny", command);
  }
  assert.equal((await decideBash(`touch ${join(tmpdir(), "pi-guard-allowed")}`, "full-auto", workspace)).action, "allow");
  assert.equal((await decideBash("sudo rm -rf /", "yolo", workspace)).action, "allow");
});

test("safe confirms, full-auto allows, and path gates remain hard", async () => {
  const workspace = await resolveWorkspace(await fixture());
  assert.equal((await decideBash("echo ok", "safe", workspace)).action, "confirm");
  assert.equal((await decideBash("echo ok", "full-auto", workspace)).action, "allow");
  assert.equal((await decideTool({ toolName: "write", input: { path: "a" }, mode: "safe", cwd: workspace, workspace })).action, "confirm");
  assert.equal((await decideTool({ toolName: "edit", input: { path: "../a" }, mode: "full-auto", cwd: workspace, workspace })).action, "deny");
  assert.equal((await decideTool({ toolName: "read", input: { path: "../outside" }, mode: "safe", cwd: workspace, workspace })).action, "confirm");
  assert.equal((await decideTool({ toolName: "custom", input: { targetPath: "../a" }, mode: "full-auto", cwd: workspace, workspace })).action, "deny");
  assert.equal((await decideTool({ toolName: "custom", input: { query: "ordinary" }, mode: "full-auto", cwd: workspace, workspace })).action, "allow");
});

test("global config validates values and falls back only for ENOENT", async () => {
  const root = await fixture();
  assert.deepEqual(await loadConfig(join(root, "missing.json")), { defaultMode: "full-auto", allowDomains: [] });
  const valid = join(root, "valid.json");
  await writeFile(valid, JSON.stringify({ defaultMode: "safe", allowDomains: ["example.com"] }));
  assert.deepEqual(await loadConfig(valid), { defaultMode: "safe", allowDomains: ["example.com"] });
  const invalid = join(root, "invalid.json");
  await writeFile(invalid, "{");
  await assert.rejects(() => loadConfig(invalid), /invalid JSON/);
});

test("denied Bash operations fail closed", async () => {
  await assert.rejects(() => createDeniedBashOperations("not ready").exec("echo unsafe", process.cwd(), { onData() {} }), /not ready/);
});

test("CLI mode parsing and main inject the selected session mode", async () => {
  assert.deepEqual(parseCliArgs(["--safe", "-p", "hello"]), { mode: "safe", piArgs: ["-p", "hello"] });
  assert.deepEqual(parseCliArgs(["--", "--yolo"]), { mode: undefined, piArgs: ["--", "--yolo"] });
  assert.throws(() => parseCliArgs(["--safe", "--yolo"]), /mutually exclusive/);

  let childEnv: NodeJS.ProcessEnv | undefined;
  const fakeSpawn = (_command: string, _args: string[], options: { env: NodeJS.ProcessEnv }) => {
    childEnv = options.env;
    const child = new EventEmitter() as EventEmitter & { kill(signal?: NodeJS.Signals): boolean };
    child.kill = () => true;
    process.nextTick(() => child.emit("exit", 0, null));
    return child;
  };
  assert.equal(await main(["--safe", "-p", "hello"], { spawn: fakeSpawn, piCommand: "pi" }), 0);
  assert.equal(childEnv?.PI_GUARD_MODE, "safe");
});
