import assert from "node:assert/strict";
import { mkdtemp, mkdir, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { auditSubagentCoverage } from "../src/subagent-audit.ts";

async function writeAgent(path: string, frontmatter: string): Promise<void> {
  await mkdir(join(path, ".."), { recursive: true });
  await writeFile(path, `---\nname: ${path.split("/").at(-1)?.replace(/\.md$/, "")}\ndescription: test agent\n${frontmatter}\n---\nbody\n`);
}

test("subagent audit classifies explicit, child-only, tool-path, and ambient extension coverage", async () => {
  const root = await mkdtemp(join(tmpdir(), "pi-guard-subagent-audit-"));
  const workspace = join(root, "workspace");
  const agents = join(root, "agents");
  const guard = join(root, "pi-guard.ts");
  await mkdir(workspace, { recursive: true });
  await writeFile(guard, "export default {}\n");
  await writeAgent(join(agents, "covered-extension.md"), `extensions: ${guard}`);
  await writeAgent(join(agents, "covered-child.md"), `extensions:\nsubagentOnlyExtensions:\n  - ${guard}`);
  await writeAgent(join(agents, "covered-tool.md"), "tools: ../pi-guard.ts");
  await writeAgent(join(agents, "uncovered.md"), "extensions:\nsubagentOnlyExtensions: /tmp/other.ts");
  await writeAgent(join(agents, "ambient.md"), "tools: read, bash");
  await writeFile(join(agents, "ignored.chain.md"), "---\nname: ignored\ndescription: chain\nextensions:\n---\n");
  await writeFile(join(agents, "invalid.md"), "---\nname: invalid\nextensions:\n---\n");

  const report = await auditSubagentCoverage({
    workspace,
    guardExtensionPath: guard,
    agentRoots: [agents],
  });
  assert.equal(report.covered, 3);
  assert.equal(report.uncovered, 1);
  assert.equal(report.ambientDependent, 1);
  assert.equal(report.scanErrors.length, 0);
  assert.deepEqual(
    Object.fromEntries(report.definitions.map(({ name, status }) => [name, status])),
    {
      ambient: "ambient-dependent",
      "covered-child": "covered",
      "covered-extension": "covered",
      "covered-tool": "covered",
      uncovered: "uncovered",
    },
  );
});

test("subagent audit deduplicates symlinked definitions and reports bounded scan failures", async () => {
  const root = await mkdtemp(join(tmpdir(), "pi-guard-subagent-bounds-"));
  const agents = join(root, "agents");
  const guard = join(root, "guard.ts");
  await mkdir(agents, { recursive: true });
  await writeFile(guard, "");
  const agent = join(agents, "agent.md");
  await writeAgent(agent, "extensions:");
  await symlink(agent, join(agents, "alias.md"));
  await writeFile(join(agents, "oversized.md"), `---\nname: oversized\ndescription: test\n---\n${"x".repeat(2048)}`);

  const report = await auditSubagentCoverage({
    workspace: root,
    guardExtensionPath: guard,
    agentRoots: [agents, agents],
    maxFileBytes: 1024,
  });
  assert.equal(report.definitions.length, 1);
  assert.equal(report.uncovered, 1);
  assert.match(report.scanErrors.join("\n"), /oversized agent definition/);
});

test("subagent audit discovers the nearest project agent root from a nested workspace", async () => {
  const root = await mkdtemp(join(tmpdir(), "pi-guard-subagent-project-"));
  const fakeHome = join(root, "home");
  const project = join(root, "project");
  const workspace = join(project, "src", "nested");
  const guard = join(root, "guard.ts");
  await mkdir(workspace, { recursive: true });
  await mkdir(join(project, ".pi", "agents"), { recursive: true });
  await writeFile(guard, "");
  await writeAgent(join(project, ".pi", "agents", "project-agent.md"), "extensions:");

  const report = await auditSubagentCoverage({
    workspace,
    guardExtensionPath: guard,
    homeDirectory: fakeHome,
  });
  assert.equal(report.uncovered, 1);
  assert.equal(report.definitions[0]?.name, "project-agent");
});
