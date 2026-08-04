import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import type { BashAnalysis, BashCommand } from "./bash-parser.ts";

export type NetworkProtocolClass = "proxy-http" | "local-service" | "raw-direct";

export type NetworkIntent =
  | { kind: "none" }
  | { kind: "http"; hosts: string[]; local: boolean }
  | { kind: "raw"; protocol: "tcp" | "udp" | "unknown"; targets: string[] }
  | { kind: "unknown-network"; reason: string };

export interface ApprovedNetworkProfile {
  protocolClass: NetworkProtocolClass;
  hosts: string[];
  rawTargets: string[];
  commandDigest: string;
}

const httpClients = new Set(["curl", "wget", "http", "https"]);
const rawClients = new Set(["ssh", "scp", "sftp", "mysql", "psql", "pg_isready", "redis-cli", "nc", "ncat", "netcat", "telnet", "ping", "dig", "host", "nslookup"]);
const wrappers = new Set(["command", "exec", "env", "nohup"]);

function unquote(value: string): string {
  return value.length >= 2 && ((value.startsWith("\"") && value.endsWith("\"")) || (value.startsWith("'") && value.endsWith("'")))
    ? value.slice(1, -1)
    : value;
}

function baseName(value: string): string {
  return value.split("/").at(-1) ?? value;
}

function normalizedCommand(command: BashCommand): { name: string; words: string[] } {
  let name = baseName(unquote(command.name));
  let words = command.words.map(unquote);
  if (words[0] === unquote(command.name)) words = words.slice(1);
  while (wrappers.has(name) && words.length > 0) {
    const index = words.findIndex((word) => word === "--" || !word.startsWith("-") && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(word));
    if (index < 0) break;
    const next = words[index] === "--" ? index + 1 : index;
    if (!words[next]) break;
    name = baseName(words[next]);
    words = words.slice(next + 1);
  }
  return { name, words };
}

export function canonicalNetworkHost(value: string): string | undefined {
  let host = value.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  host = host.replace(/\.$/, "");
  if (!host || host.includes("\0") || /\s/.test(host)) return undefined;
  if (isIP(host)) return host;
  const ascii = domainToASCII(host);
  return ascii && ascii.length <= 253 ? ascii.toLowerCase() : undefined;
}

export function isLocalServiceHost(host: string): boolean {
  const value = host.toLowerCase();
  return value === "localhost" || value.endsWith(".localhost") || value === "::1"
    || value.startsWith("127.") || value.startsWith("::ffff:127.");
}

export function isPrivateOrSpecialAddress(host: string): boolean {
  if (isIP(host) === 4) {
    const [a, b] = host.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224;
  }
  if (isIP(host) === 6) {
    const normalized = host.toLowerCase();
    return normalized === "::" || normalized === "::1" || normalized.startsWith("fc") || normalized.startsWith("fd")
      || /^fe[89ab]/.test(normalized) || normalized.startsWith("ff") || normalized.startsWith("::ffff:");
  }
  return false;
}

function literal(value: string): boolean {
  return value.length > 0 && !/[\$`*?\[\]{}]/.test(value);
}

function urlHost(value: string): string | undefined {
  if (!value || /[\$`*\[\]{}]/.test(value)) return undefined;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return undefined;
    return canonicalNetworkHost(parsed.hostname);
  } catch {
    return undefined;
  }
}

function gitHttpHosts(words: string[]): string[] {
  return words.map(urlHost).filter((host): host is string => Boolean(host));
}

function optionValue(words: string[], shortName: string, longName: string): string | undefined {
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];
    if (word === shortName || word === longName) return words[index + 1];
    if (word.startsWith(`${longName}=`)) return word.slice(longName.length + 1);
    if (shortName.length === 2 && word.startsWith(shortName) && word.length > 2) return word.slice(2);
  }
  return undefined;
}

function positional(words: string[]): string[] {
  const optionsWithValues = new Set(["-h", "--host", "-p", "--port", "-P", "-U", "--username", "-u", "--user", "-i", "-o", "-F", "-c", "--command"]);
  const values: string[] = [];
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];
    if (optionsWithValues.has(word)) { index += 1; continue; }
    if (word.startsWith("-")) continue;
    values.push(word);
  }
  return values;
}

function rawTarget(name: string, words: string[]): { protocol: "tcp" | "udp" | "unknown"; target?: string; dynamic: boolean } {
  let host: string | undefined;
  let port: string | undefined;
  let protocol: "tcp" | "udp" | "unknown" = "tcp";
  if (name === "mysql") {
    host = optionValue(words, "-h", "--host");
    port = optionValue(words, "-P", "--port") ?? "3306";
  } else if (name === "psql" || name === "pg_isready") {
    host = optionValue(words, "-h", "--host");
    port = optionValue(words, "-p", "--port") ?? "5432";
  } else if (name === "redis-cli") {
    host = optionValue(words, "-h", "--host");
    port = optionValue(words, "-p", "--port") ?? "6379";
  } else if (["ssh", "scp", "sftp"].includes(name)) {
    const first = positional(words)[0];
    host = first?.includes("@") ? first.slice(first.lastIndexOf("@") + 1).split(":", 1)[0] : first?.split(":", 1)[0];
    port = optionValue(words, "-p", "--port") ?? "22";
  } else if (["nc", "ncat", "netcat", "telnet"].includes(name)) {
    const values = positional(words);
    host = values[0];
    port = values[1];
    if (words.includes("-u") || words.includes("--udp")) protocol = "udp";
  } else {
    host = positional(words)[0];
    protocol = name === "ping" ? "unknown" : "udp";
  }
  const dynamic = !host || !literal(host) || (port !== undefined && !literal(port));
  const canonical = host && literal(host) ? canonicalNetworkHost(host) : undefined;
  const formattedHost = canonical && isIP(canonical) === 6 ? `[${canonical}]` : canonical;
  return { protocol, target: formattedHost ? `${formattedHost}${port ? `:${port}` : ""}` : undefined, dynamic };
}

export function detectNetworkIntent(analysis: BashAnalysis): NetworkIntent {
  const httpHosts = new Set<string>();
  const rawTargets = new Set<string>();
  let rawProtocol: "tcp" | "udp" | "unknown" = "tcp";
  let sawUnknownNetwork = false;
  for (const sourceCommand of analysis.commands) {
    const { name, words } = normalizedCommand(sourceCommand);
    if (httpClients.has(name)) {
      const urls = words.filter((word) => /^https?:\/\//i.test(word));
      const hosts = urls.map(urlHost).filter((host): host is string => Boolean(host));
      if (hosts.length === 0) sawUnknownNetwork = true;
      for (const host of hosts) httpHosts.add(host);
      continue;
    }
    if (name === "git") {
      const hosts = gitHttpHosts(words);
      for (const host of hosts) httpHosts.add(host);
      if (hosts.length === 0 && words.some((word) => ["clone", "fetch", "pull", "push", "ls-remote", "submodule"].includes(word))) {
        sawUnknownNetwork = true;
      }
      continue;
    }
    if (rawClients.has(name)) {
      const target = rawTarget(name, words);
      if (target.dynamic || !target.target) sawUnknownNetwork = true;
      else rawTargets.add(target.target);
      if (target.protocol !== "tcp") rawProtocol = target.protocol;
    }
  }
  if (rawTargets.size > 0) return { kind: "raw", protocol: rawProtocol, targets: [...rawTargets].sort() };
  if (httpHosts.size > 0) {
    const hosts = [...httpHosts].sort();
    return { kind: "http", hosts, local: hosts.some(isLocalServiceHost) };
  }
  if (sawUnknownNetwork) return { kind: "unknown-network", reason: "network destination is dynamic or loaded from external configuration" };
  return { kind: "none" };
}

function globPattern(pattern: string): RegExp {
  let source = "";
  for (let index = 0; index < pattern.length; index += 1) {
    const character = pattern[index];
    if (character === "*") {
      if (pattern[index + 1] === "*") { source += ".*"; index += 1; }
      else source += "[^.]*";
    } else {
      source += character.replace(/[|\\{}()[\]^$+?.]/g, "\\$&");
    }
  }
  return new RegExp(`^${source}$`, "i");
}

export function domainPatternMatches(host: string, pattern: string): boolean {
  const canonical = canonicalNetworkHost(host);
  const normalizedPattern = pattern.trim().toLowerCase().replace(/\.$/, "");
  if (!canonical || !normalizedPattern) return false;
  try { return globPattern(normalizedPattern).test(canonical); } catch { return false; }
}

export function commandDigest(source: string): string {
  return createHash("sha256").update(source).digest("hex");
}

export const NETWORK_POLICY_DIAGNOSTIC = "\n[pi-guard network policy diagnostic]\nThis command ran with outbound networking restricted. The observed DNS/socket failure is consistent with sandbox policy denial and does not establish that the VPN, DNS resolver, database, or remote service is broken. pi-guard did not automatically replay the command; an explicit retry of this exact command will request network approval.\n";

export const DYNAMIC_PACKAGE_NETWORK_POLICY_DIAGNOSTIC = "\n[pi-guard dynamic package-network diagnostic]\nThis recognized package-manager network operation failed while outbound networking was restricted. The failure may be sandbox policy, package metadata, authentication, registry configuration, or another package-manager error. pi-guard did not automatically replay the command; an explicit retry of this exact command will request a clearly disclosed temporary network approval.\n";

/** Package-manager operations whose destinations may come from config/lockfiles. */
export function looksLikeDynamicPackageNetworkCommand(source: string): boolean {
  const command = source.trim();
  if (/[;&|\n]/.test(command) || /(?:^|\s)--offline(?:=true)?(?:\s|$)/i.test(command)) return false;
  return /^(?:(?:command|exec)\s+|env(?:\s+[A-Za-z_][A-Za-z0-9_]*=[^\s]+)*\s+)*(?:\S*\/)?(?:pnpm|npm|yarn|bun)\s+(?:install|i|add|update|up|upgrade|view|info|outdated|audit|publish|pack|fetch|dlx|create)\b/i.test(command)
    || /^(?:(?:command|exec)\s+|env(?:\s+[A-Za-z_][A-Za-z0-9_]*=[^\s]+)*\s+)*(?:\S*\/)?(?:npx|pnpx)\b/i.test(command)
    || /^(?:(?:command|exec)\s+|env(?:\s+[A-Za-z_][A-Za-z0-9_]*=[^\s]+)*\s+)*(?:\S*\/)?(?:corepack)\s+(?:prepare|install|use|up)\b/i.test(command);
}

export function looksLikeSandboxNetworkDenial(stderr: string): boolean {
  return /(?:operation not permitted|\bEPERM\b|\bENOTFOUND\b|could not resolve host|temporary failure in name resolution|network is unreachable|HTTP\s*000)/i.test(stderr);
}
