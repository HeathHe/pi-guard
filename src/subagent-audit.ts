import { readdir, readFile, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, normalize, resolve } from "node:path";

export type SubagentCoverageStatus = "covered" | "uncovered" | "ambient-dependent";

export interface SubagentCoverageEntry {
  name: string;
  file: string;
  status: SubagentCoverageStatus;
  reason: string;
}

export interface SubagentCoverageReport {
  guardExtensionPath: string;
  definitions: SubagentCoverageEntry[];
  covered: number;
  uncovered: number;
  ambientDependent: number;
  scanErrors: string[];
}

export interface SubagentAuditOptions {
  workspace: string;
  guardExtensionPath: string;
  homeDirectory?: string;
  agentRoots?: string[];
  maxFiles?: number;
  maxFileBytes?: number;
}

const PRUNED_DIRECTORIES = new Set([".git", "node_modules", "skills"]);

function parseFrontmatter(content: string): Record<string, string> {
  const frontmatter: Record<string, string> = {};
  const normalizedContent = content.replace(/\r\n/g, "\n");
  if (!normalizedContent.startsWith("---")) return frontmatter;
  const endIndex = normalizedContent.indexOf("\n---", 3);
  if (endIndex === -1) return frontmatter;

  let currentKey: string | undefined;
  for (const line of normalizedContent.slice(4, endIndex).split("\n")) {
    const match = line.match(/^([\w-]+):\s*(.*)$/);
    if (match) {
      currentKey = match[1];
      const raw = match[2].trim();
      const quoted = (raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"));
      frontmatter[currentKey] = quoted ? raw.slice(1, -1) : raw;
      continue;
    }
    if (!currentKey || !/^\s+/.test(line)) continue;
    const value = line.trim();
    if (!value || value.startsWith("#")) continue;
    frontmatter[currentKey] = `${frontmatter[currentKey]}${frontmatter[currentKey] ? "\n" : ""}${value}`;
  }
  return frontmatter;
}

function parseFrontmatterList(raw: string | undefined): string[] | undefined {
  if (raw === undefined) return undefined;
  return raw
    .split("\n")
    .flatMap((line) => {
      const value = line.trim();
      const listItem = value.match(/^-\s+(.+)$/);
      return (listItem?.[1] ?? value).split(",");
    })
    .map((value) => value.trim())
    .filter(Boolean);
}

function isPathLikeTool(value: string): boolean {
  return value.includes("/") || value.endsWith(".ts") || value.endsWith(".js");
}

async function canonicalPath(path: string): Promise<string> {
  const absolute = normalize(resolve(path));
  return realpath(absolute).catch(() => absolute);
}

async function isDirectory(path: string): Promise<boolean> {
  return stat(path).then((metadata) => metadata.isDirectory(), () => false);
}

async function findNearestProjectRoot(workspace: string): Promise<string | undefined> {
  let current = normalize(resolve(workspace));
  for (;;) {
    if (await isDirectory(join(current, ".pi")) || await isDirectory(join(current, ".agents"))) return current;
    const parent = dirname(current);
    if (parent === current) return undefined;
    current = parent;
  }
}

async function listAgentFiles(root: string, files: string[], errors: string[], maxFiles: number): Promise<void> {
  if (files.length >= maxFiles) return;
  let entries;
  try {
    entries = await readdir(root, { withFileTypes: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") errors.push(`cannot scan ${root}: ${String(error)}`);
    return;
  }
  entries.sort((left, right) => left.name.localeCompare(right.name));
  for (const entry of entries) {
    if (files.length >= maxFiles) return;
    const path = join(root, entry.name);
    if (entry.isDirectory()) {
      if (!PRUNED_DIRECTORIES.has(entry.name)) await listAgentFiles(path, files, errors, maxFiles);
      continue;
    }
    if ((!entry.isFile() && !entry.isSymbolicLink()) || !entry.name.endsWith(".md") || entry.name.endsWith(".chain.md")) continue;
    files.push(path);
  }
}

function emptyReport(guardExtensionPath: string, scanErrors: string[] = []): SubagentCoverageReport {
  return { guardExtensionPath, definitions: [], covered: 0, uncovered: 0, ambientDependent: 0, scanErrors };
}

export async function auditSubagentCoverage(options: SubagentAuditOptions): Promise<SubagentCoverageReport> {
  const home = options.homeDirectory ?? homedir();
  const projectRoot = options.agentRoots ? undefined : await findNearestProjectRoot(options.workspace);
  const roots = options.agentRoots ?? [
    join(home, ".pi", "agent", "agents"),
    join(home, ".agents"),
    ...(projectRoot ? [join(projectRoot, ".agents"), join(projectRoot, ".pi", "agents")] : []),
  ];
  const maxFiles = options.maxFiles ?? 1024;
  const maxFileBytes = options.maxFileBytes ?? 512 * 1024;
  const scanErrors: string[] = [];
  const files: string[] = [];
  for (const root of [...new Set(roots.map((path) => normalize(resolve(path))))]) {
    await listAgentFiles(root, files, scanErrors, maxFiles);
  }
  if (files.length >= maxFiles) scanErrors.push(`agent definition scan stopped at the ${maxFiles}-file safety limit`);

  const guardExtensionPath = await canonicalPath(options.guardExtensionPath);
  const definitions: SubagentCoverageEntry[] = [];
  const seenFiles = new Set<string>();
  for (const file of files) {
    const canonicalFile = await canonicalPath(file);
    if (seenFiles.has(canonicalFile)) continue;
    seenFiles.add(canonicalFile);
    try {
      const metadata = await stat(canonicalFile);
      if (!metadata.isFile()) continue;
      if (metadata.size > maxFileBytes) {
        scanErrors.push(`skipped oversized agent definition ${canonicalFile}`);
        continue;
      }
      const frontmatter = parseFrontmatter(await readFile(canonicalFile, "utf8"));
      if (!frontmatter.name || !frontmatter.description) continue;
      const extensions = parseFrontmatterList(frontmatter.extensions) ?? [];
      const subagentOnlyExtensions = parseFrontmatterList(frontmatter.subagentOnlyExtensions) ?? [];
      const toolExtensions = (parseFrontmatterList(frontmatter.tools) ?? []).filter(isPathLikeTool);
      const references = [...extensions, ...subagentOnlyExtensions, ...toolExtensions];
      let covered = false;
      for (const reference of references) {
        const referencePath = isAbsolute(reference) ? reference : resolve(options.workspace, reference);
        if (await canonicalPath(referencePath) === guardExtensionPath) {
          covered = true;
          break;
        }
      }
      const hasExplicitExtensions = Object.hasOwn(frontmatter, "extensions");
      definitions.push(covered
        ? {
            name: frontmatter.name,
            file: canonicalFile,
            status: "covered",
            reason: "pi-guard is explicitly included in extensions, subagentOnlyExtensions, or path-like tools",
          }
        : hasExplicitExtensions
          ? {
              name: frontmatter.name,
              file: canonicalFile,
              status: "uncovered",
              reason: "extensions is explicit, so ambient extensions are disabled and pi-guard is not added back",
            }
          : {
              name: frontmatter.name,
              file: canonicalFile,
              status: "ambient-dependent",
              reason: "extensions is omitted; coverage depends on ambient/default extension settings at launch time",
            });
    } catch (error) {
      scanErrors.push(`cannot inspect ${canonicalFile}: ${String(error)}`);
    }
  }

  definitions.sort((left, right) => left.name.localeCompare(right.name) || left.file.localeCompare(right.file));
  if (definitions.length === 0) return emptyReport(guardExtensionPath, scanErrors);
  return {
    guardExtensionPath,
    definitions,
    covered: definitions.filter(({ status }) => status === "covered").length,
    uncovered: definitions.filter(({ status }) => status === "uncovered").length,
    ambientDependent: definitions.filter(({ status }) => status === "ambient-dependent").length,
    scanErrors,
  };
}

export function createEmptySubagentCoverageReport(guardExtensionPath = "pi-guard.ts"): SubagentCoverageReport {
  return emptyReport(guardExtensionPath);
}
