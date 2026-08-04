import assert from "node:assert/strict";
import { rm } from "node:fs/promises";
import { spawnSync } from "node:child_process";
const packed = spawnSync("npm", ["pack", "--json", "--ignore-scripts"], { cwd: process.cwd(), encoding: "utf8" });
assert.equal(packed.status, 0, packed.stderr);
const info = JSON.parse(packed.stdout)[0];
try {
  const paths = info.files.map((file: { path: string }) => file.path);
  for (const required of ["package.json", "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "bin/pi-guard.mjs", "bin/pi-guard-child.mjs", "extensions/pi-guard.ts", "src/child-launcher.ts", "src/policy-snapshot.ts"]) assert(paths.includes(required), `missing ${required}`);
  assert(paths.every((path: string) => !path.startsWith("tests/") && !path.startsWith("node_modules/") && !path.endsWith(".tgz")), `unexpected packed file: ${paths.find((path: string) => path.startsWith("tests/") || path.startsWith("node_modules/") || path.endsWith(".tgz"))}`);
  console.log(`pack contains ${paths.length} intended files (${info.size} bytes)`);
} finally { await rm(info.filename, { force: true }); }
