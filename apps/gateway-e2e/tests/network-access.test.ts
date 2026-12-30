import { describe, expect } from "vitest";

import { throughMitm } from "../src/mitm.js";
import { throughProxy } from "../src/proxy.js";
import { scenario, type Cx } from "../src/scenario.js";
import { connectTunnel } from "../src/tunnel.js";
import { websocketUpgrade } from "../src/websocket.js";

/**
 * Network access control: the organization's mode and site entries, as the
 * gateway enforces them on every lane. Every scenario clears the operator
 * allowlist (the harness otherwise opens the stub's `127.0.0.1`), so an
 * internal address is reached only through the policy's own grant.
 */
const STRICT = { env: { GATEWAY_ALLOW_PRIVATE_DESTINATIONS: "" } };

/** STRICT, with the stub's self-signed certificate accepted under the name
 * `localhost` too (the harness exempts only `127.0.0.1`): a request by name
 * goes through a pinned client, which must honor the same exemption. */
const STRICT_BY_NAME = {
  env: {
    GATEWAY_ALLOW_PRIVATE_DESTINATIONS: "",
    GATEWAY_SKIP_VERIFY_HOSTS: "127.0.0.1,localhost",
  },
};

const orgMode = async (cx: Cx, mode: "all" | "none") => {
  await cx.db.prisma.orgNetworkPolicy.create({
    data: { organizationId: cx.ids.org, mode },
  });
};

const orgEntry = async (
  cx: Cx,
  pattern: string,
  kind: "host" | "suffix" | "ip" | "cidr",
  action: "allow" | "remove" = "allow",
) => {
  await cx.db.prisma.networkSiteEntry.create({
    data: { organizationId: cx.ids.org, pattern, kind, action },
  });
};

describe("network access", () => {
  scenario("org mode none refuses a site before dialing", async (cx) => {
    const upstream = await cx.upstream();
    await cx.seed();
    await orgMode(cx, "none");
    // The operator allowlist opens the stub: only the policy refuses here.
    const gw = await cx.startGateway();

    const res = await throughProxy(gw.origin, {
      url: `http://127.0.0.1:${upstream.port}/blocked`,
      token: cx.ids.sessionToken,
    });
    expect(res.status).toBe(403);
    expect(res.header("x-onecli-decision")).toBe("blocked");
    expect(res.json()).toMatchObject({ error: "network_blocked" });
    expect(upstream.requests()).toHaveLength(0);
  });

  scenario(
    "a granted internal address is reached on the HTTP proxy",
    async (cx) => {
      const upstream = await cx.upstream();
      await cx.seed();
      await orgEntry(cx, "127.0.0.1", "ip");
      const gw = await cx.startGateway(STRICT);

      const granted = await throughProxy(gw.origin, {
        url: `http://127.0.0.1:${upstream.port}/granted`,
        token: cx.ids.sessionToken,
      });
      expect(granted.status).toBe(200);
      // By name: `localhost` resolves to the granted address, and is
      // dialed there (pinned), never through the operator-only resolver.
      const byName = await throughProxy(gw.origin, {
        url: `http://localhost:${upstream.port}/by-name`,
        token: cx.ids.sessionToken,
      });
      expect(byName.status).toBe(200);
      // Another internal address is still refused.
      const other = await throughProxy(gw.origin, {
        url: `http://127.0.0.2:${upstream.port}/other`,
        token: cx.ids.sessionToken,
      });
      expect(other.status).toBe(403);
      expect(other.json()).toMatchObject({ error: "destination_not_allowed" });

      const seen = await upstream.waitForRequests(2);
      expect(seen.map((r) => r.url).sort()).toEqual(["/by-name", "/granted"]);
    },
  );

  scenario("a granted internal address is reached inside MITM", async (cx) => {
    const upstream = await cx.upstreamTls();
    await cx.seed();
    await orgEntry(cx, "localhost", "host");
    const gw = await cx.startGateway(STRICT_BY_NAME);

    const res = await throughMitm(gw.origin, {
      authority: `localhost:${upstream.port}`,
      path: "/inside",
      token: cx.ids.sessionToken,
      caPath: gw.caPath,
    });
    expect(res.status).toBe(200);
    const seen = await upstream.waitForRequests(1);
    expect(seen[0]?.url).toBe("/inside");
  });

  scenario("a granted internal address opens a WebSocket", async (cx) => {
    const upstream = await cx.upstreamWs();
    await cx.seed();
    await orgEntry(cx, "localhost", "host");
    const gw = await cx.startGateway(STRICT_BY_NAME);

    const res = await websocketUpgrade(gw.origin, {
      authority: `localhost:${upstream.port}`,
      path: "/ws",
      token: cx.ids.sessionToken,
      caPath: gw.caPath,
    });
    expect(res.status).toBe(101);
  });

  scenario("the open tunnel lane honors the grant", async (cx) => {
    const upstream = await cx.upstreamTls();
    await cx.seed();
    const gw = await cx.startGateway(STRICT);

    const refused = await connectTunnel(gw.origin, {
      authority: upstream.authority,
      user: "open",
      token: cx.ids.sessionToken,
    });
    expect(refused.kind).toBe("refused");
    await gw.terminate();

    await orgEntry(cx, "127.0.0.1", "ip");
    const gw2 = await cx.startGateway(STRICT);
    const open = await connectTunnel(gw2.origin, {
      authority: upstream.authority,
      user: "open",
      token: cx.ids.sessionToken,
    });
    expect(open.kind).toBe("open");
    if (open.kind === "open") open.tunnel.close();
  });
});
