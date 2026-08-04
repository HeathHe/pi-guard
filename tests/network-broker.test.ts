import assert from "node:assert/strict";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { createServer as createNetServer, connect as netConnect } from "node:net";
import test from "node:test";
import { resolveBrokerDestination, startNetworkBroker, type BrokerLookup } from "../src/network-broker.ts";
import type { ApprovedNetworkProfile } from "../src/network.ts";

const remoteProfile: ApprovedNetworkProfile = {
  protocolClass: "proxy-http",
  hosts: ["api.example.com"],
  rawTargets: [],
  commandDigest: "a".repeat(64),
};

const localProfile: ApprovedNetworkProfile = {
  protocolClass: "local-service",
  hosts: ["review.localhost"],
  rawTargets: [],
  commandDigest: "b".repeat(64),
};

test("network broker rejects DNS rebinding and enforces protocol-class address boundaries", async () => {
  const lookup = (addresses: string[]): BrokerLookup => async () => addresses.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
  for (const addresses of [
    ["127.0.0.1"],
    ["169.254.169.254"],
    ["10.0.0.8"],
    ["93.184.216.34", "192.168.1.5"],
  ]) {
    await assert.rejects(
      () => resolveBrokerDestination(remoteProfile, "api.example.com", lookup(addresses)),
      /private or special address/,
    );
  }
  assert.deepEqual(
    await resolveBrokerDestination(remoteProfile, "api.example.com", lookup(["93.184.216.34"])),
    { address: "93.184.216.34", family: 4 },
  );
  assert.deepEqual(
    await resolveBrokerDestination(localProfile, "review.localhost", lookup(["127.0.0.1"])),
    { address: "127.0.0.1", family: 4 },
  );
  await assert.rejects(
    () => resolveBrokerDestination(localProfile, "review.localhost", lookup(["93.184.216.34"])),
    /outside loopback/,
  );
  await assert.rejects(
    () => resolveBrokerDestination(localProfile, "other.localhost", lookup(["127.0.0.1"])),
    /outside the approved network capability/,
  );
});

function proxyAuthorization(proxyUrl: string): { proxy: URL; authorization: string } {
  const proxy = new URL(proxyUrl);
  const credentials = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`;
  return { proxy, authorization: `Basic ${Buffer.from(credentials).toString("base64")}` };
}

async function requestThroughProxy(proxyUrl: string, target: string): Promise<{ status: number; body: string }> {
  const { proxy, authorization } = proxyAuthorization(proxyUrl);
  const targetUrl = new URL(target);
  return new Promise((resolve, reject) => {
    const request = httpRequest({
      host: proxy.hostname,
      port: Number(proxy.port),
      method: "GET",
      path: target,
      headers: { host: targetUrl.host, "proxy-authorization": authorization },
    }, (response) => {
      let body = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { body += chunk; });
      response.on("end", () => resolve({ status: response.statusCode ?? 0, body }));
    });
    request.once("error", reject);
    request.end();
  });
}

test("per-call broker pins approved local HTTP and refuses hosts outside the capability", async (t) => {
  let received = 0;
  const service = createHttpServer((_request, response) => { received += 1; response.end("local-ok"); });
  await new Promise<void>((resolve, reject) => service.listen(0, "127.0.0.1", resolve).once("error", reject));
  t.after(() => service.close());
  const address = service.address();
  assert.ok(address && typeof address === "object");
  const broker = await startNetworkBroker(localProfile, {
    lookup: async () => [{ address: "127.0.0.1", family: 4 }],
  });
  t.after(() => broker.close());

  const allowed = await requestThroughProxy(broker.proxyUrl, `http://review.localhost:${address.port}/probe`);
  assert.deepEqual(allowed, { status: 200, body: "local-ok" });
  assert.equal(received, 1);

  const denied = await requestThroughProxy(broker.proxyUrl, `http://other.localhost:${address.port}/probe`);
  assert.equal(denied.status, 403);
  assert.match(denied.body, /outside the approved network capability/);
  assert.equal(received, 1);
});

test("closing a broker revokes an active CONNECT tunnel", async (t) => {
  const upstream = createNetServer(() => {});
  await new Promise<void>((resolve, reject) => upstream.listen(0, "127.0.0.1", resolve).once("error", reject));
  t.after(() => upstream.close());
  const address = upstream.address();
  assert.ok(address && typeof address === "object");
  const broker = await startNetworkBroker(localProfile, {
    lookup: async () => [{ address: "127.0.0.1", family: 4 }],
  });
  const { proxy, authorization } = proxyAuthorization(broker.proxyUrl);
  const client = netConnect({ host: proxy.hostname, port: Number(proxy.port) });
  const closed = new Promise<void>((resolve) => client.once("close", () => resolve()));
  await new Promise<void>((resolve, reject) => {
    client.once("connect", resolve);
    client.once("error", reject);
  });
  client.write([
    `CONNECT review.localhost:${address.port} HTTP/1.1`,
    `Host: review.localhost:${address.port}`,
    `Proxy-Authorization: ${authorization}`,
    "",
    "",
  ].join("\r\n"));
  const response = await new Promise<string>((resolve, reject) => {
    client.once("data", (chunk) => resolve(String(chunk)));
    client.once("error", reject);
  });
  assert.match(response, /200 Connection Established/);
  await broker.close();
  await closed;
});
