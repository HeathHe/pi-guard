import { randomBytes, timingSafeEqual } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { createServer, request as httpRequest, type IncomingMessage, type RequestOptions, type ServerResponse } from "node:http";
import { connect as netConnect, isIP, type LookupFunction } from "node:net";
import type { Duplex } from "node:stream";
import { canonicalNetworkHost, isPrivateOrSpecialAddress, type ApprovedNetworkProfile } from "./network.ts";

export interface NetworkBroker {
  proxyUrl: string;
  close(): Promise<void>;
}

export interface BrokerLookupAddress {
  address: string;
  family: number;
}

export type BrokerLookup = (host: string) => Promise<BrokerLookupAddress[]>;

interface BrokerOptions {
  lookup?: BrokerLookup;
}

function isLoopback(address: string): boolean {
  if (isIP(address) === 4) return address.startsWith("127.");
  const value = address.toLowerCase();
  return value === "::1" || value.startsWith("::ffff:127.");
}

async function defaultLookup(host: string): Promise<BrokerLookupAddress[]> {
  if (isIP(host)) return [{ address: host, family: isIP(host) }];
  return dnsLookup(host, { all: true, verbatim: true });
}

async function resolveBrokerDestinations(
  profile: ApprovedNetworkProfile,
  host: string,
  lookup: BrokerLookup = defaultLookup,
): Promise<BrokerLookupAddress[]> {
  const canonical = canonicalNetworkHost(host);
  if (!canonical || !profile.hosts.includes(canonical)) throw new Error(`destination is outside the approved network capability: ${host}`);
  const addresses = await lookup(canonical);
  if (addresses.length === 0) throw new Error(`destination did not resolve: ${canonical}`);
  for (const candidate of addresses) {
    const actualFamily = isIP(candidate.address);
    if (!actualFamily || candidate.family !== actualFamily) throw new Error(`resolver returned an invalid address for ${canonical}`);
    if (profile.protocolClass === "local-service") {
      if (!isLoopback(candidate.address)) throw new Error(`local-service destination resolved outside loopback: ${canonical} -> ${candidate.address}`);
    } else if (isPrivateOrSpecialAddress(candidate.address)) {
      throw new Error(`remote destination resolved to a private or special address: ${canonical} -> ${candidate.address}`);
    }
  }
  return addresses;
}

export async function resolveBrokerDestination(
  profile: ApprovedNetworkProfile,
  host: string,
  lookup: BrokerLookup = defaultLookup,
): Promise<BrokerLookupAddress> {
  return (await resolveBrokerDestinations(profile, host, lookup))[0]!;
}

function pinnedLookup(addresses: readonly BrokerLookupAddress[]): LookupFunction {
  return (_hostname, options, callback) => {
    if (options.all) callback(null, addresses.map(({ address, family }) => ({ address, family })));
    else callback(null, addresses[0]!.address, addresses[0]!.family);
  };
}

function authority(value: string, fallbackPort: number): { host: string; port: number } {
  const url = new URL(`http://${value}`);
  const host = canonicalNetworkHost(url.hostname);
  const port = url.port ? Number(url.port) : fallbackPort;
  if (!host || !Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error("invalid proxy destination authority");
  return { host, port };
}

function proxyAuthorized(header: string | string[] | undefined, expected: Buffer): boolean {
  if (typeof header !== "string") return false;
  const actual = Buffer.from(header);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function refuse(response: ServerResponse, status: number, message: string): void {
  response.writeHead(status, { "content-type": "text/plain; charset=utf-8", connection: "close" });
  response.end(`${message}\n`);
}

/** Per-call host-side proxy that resolves, validates, and pins every connection. */
export async function startNetworkBroker(profile: ApprovedNetworkProfile, options: BrokerOptions = {}): Promise<NetworkBroker> {
  if (profile.protocolClass === "raw-direct") throw new Error("raw-direct profiles cannot use the HTTP network broker");
  const token = randomBytes(32).toString("base64url");
  const expectedAuthorization = Buffer.from(`Basic ${Buffer.from(`pi-guard:${token}`).toString("base64")}`);
  const activeSockets = new Set<Duplex>();
  const track = <T extends Duplex>(socket: T): T => {
    activeSockets.add(socket);
    socket.once("close", () => activeSockets.delete(socket));
    return socket;
  };

  const server = createServer((request, response) => {
    void (async () => {
      if (!proxyAuthorized(request.headers["proxy-authorization"], expectedAuthorization)) {
        response.writeHead(407, { "proxy-authenticate": 'Basic realm="pi-guard"', connection: "close" });
        response.end();
        return;
      }
      const target = request.url?.startsWith("http://")
        ? new URL(request.url)
        : new URL(request.url ?? "/", `http://${request.headers.host ?? "invalid"}`);
      if (target.protocol !== "http:") throw new Error("plain proxy requests must use HTTP; HTTPS requires CONNECT");
      const host = canonicalNetworkHost(target.hostname);
      const port = target.port ? Number(target.port) : 80;
      if (!host || !Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error("invalid HTTP proxy destination");
      const pinned = await resolveBrokerDestinations(profile, host, options.lookup);
      const headers: Record<string, string | string[] | undefined> = { ...request.headers, host: target.host };
      delete headers["proxy-authorization"];
      delete headers["proxy-connection"];
      const upstreamOptions: RequestOptions & { autoSelectFamily?: boolean } = {
        host,
        lookup: pinnedLookup(pinned),
        autoSelectFamily: pinned.length > 1,
        port,
        method: request.method,
        path: `${target.pathname}${target.search}`,
        headers,
      };
      const upstream = httpRequest(upstreamOptions, (upstreamResponse: IncomingMessage) => {
        response.writeHead(upstreamResponse.statusCode ?? 502, upstreamResponse.headers);
        upstreamResponse.pipe(response);
      });
      upstream.once("socket", track);
      upstream.once("error", (error) => {
        if (!response.headersSent) refuse(response, 502, error.message);
        else response.destroy(error);
      });
      request.pipe(upstream);
    })().catch((error) => refuse(response, 403, error instanceof Error ? error.message : String(error)));
  });
  server.on("connection", track);

  server.on("connect", (request, client, head) => {
    void (async () => {
      track(client);
      if (!proxyAuthorized(request.headers["proxy-authorization"], expectedAuthorization)) {
        client.end("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"pi-guard\"\r\nConnection: close\r\n\r\n");
        return;
      }
      const target = authority(request.url ?? "", 443);
      const pinned = await resolveBrokerDestinations(profile, target.host, options.lookup);
      const upstream = track(netConnect({
        host: target.host,
        port: target.port,
        lookup: pinnedLookup(pinned),
        autoSelectFamily: pinned.length > 1,
      }));
      upstream.setTimeout(30_000, () => upstream.destroy(new Error("network broker connect timeout")));
      upstream.once("connect", () => {
        upstream.setTimeout(0);
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) upstream.write(head);
        client.pipe(upstream);
        upstream.pipe(client);
      });
      upstream.once("error", () => client.destroy());
    })().catch(() => client.destroy());
  });

  await new Promise<void>((resolve, reject) => {
    server.listen(0, "127.0.0.1", resolve);
    server.once("error", reject);
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("network broker did not bind a TCP port");
  return {
    proxyUrl: `http://pi-guard:${encodeURIComponent(token)}@127.0.0.1:${address.port}`,
    async close() {
      for (const socket of activeSockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
