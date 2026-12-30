import { describe, expect, vi } from "vitest";

import { flushVaultCache } from "../src/control.js";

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

  scenario(
    "org none refuses CONNECT on both lanes before dialing",
    async (cx) => {
      const upstream = await cx.upstreamTls();
      await cx.seed();
      await orgMode(cx, "none");
      // The operator allowlist opens the stub: only the policy refuses here.
      const gw = await cx.startGateway();

      for (const user of ["x", "open"]) {
        const res = await connectTunnel(gw.origin, {
          authority: upstream.authority,
          user,
          token: cx.ids.sessionToken,
        });
        if (res.kind !== "refused") {
          res.tunnel.close();
          throw new Error(`CONNECT as ${user} opened under org none`);
        }
        expect(res.reply.status).toBe(403);
        expect(res.reply.json()).toMatchObject({ error: "network_blocked" });
      }
      expect(upstream.acceptedConnections()).toBe(0);
      await gw.terminate();

      // An allow for the stub opens the MITM lane; the open lane stays
      // refused under any policy but the default (the gateway sees nothing
      // inside it, so a Host or SNI could name another site).
      await orgEntry(cx, "127.0.0.1", "ip");
      const gw2 = await cx.startGateway();
      const viaMitm = await throughMitm(gw2.origin, {
        authority: upstream.authority,
        path: "/mitm",
        token: cx.ids.sessionToken,
        caPath: gw2.caPath,
      });
      expect(viaMitm.status).toBe(200);
      const before = upstream.acceptedConnections();
      const open = await connectTunnel(gw2.origin, {
        authority: upstream.authority,
        user: "open",
        token: cx.ids.sessionToken,
      });
      if (open.kind !== "refused") {
        open.tunnel.close();
        throw new Error("the open lane opened under a network policy");
      }
      expect(open.reply.status).toBe(403);
      expect(open.reply.json()).toMatchObject({ error: "network_blocked" });
      expect(open.reply.body).toContain("open lane");
      expect(upstream.acceptedConnections()).toBe(before);
    },
  );

  scenario("the open lane is untouched with no policy", async (cx) => {
    const upstream = await cx.upstreamTls();
    await cx.seed();
    // An org row on the default (all, no entries) is no policy either.
    await orgMode(cx, "all");
    const gw = await cx.startGateway();

    const open = await connectTunnel(gw.origin, {
      authority: upstream.authority,
      user: "open",
      token: cx.ids.sessionToken,
    });
    expect(open.kind).toBe("open");
    if (open.kind === "open") open.tunnel.close();
    await gw.terminate();

    // Without the operator allowlist the destination guard refuses, as
    // upstream does: not the network policy.
    const strict = await cx.startGateway(STRICT);
    const refused = await connectTunnel(strict.origin, {
      authority: upstream.authority,
      user: "open",
      token: cx.ids.sessionToken,
    });
    if (refused.kind !== "refused") {
      refused.tunnel.close();
      throw new Error("the open lane opened to an internal address");
    }
    expect(refused.reply.status).toBe(403);
    expect(refused.reply.json()).toMatchObject({
      error: "destination_not_allowed",
    });
  });

  scenario(
    "an open-lane tunnel closes once a network policy is set",
    async (cx) => {
      const upstream = await cx.upstreamTls();
      await cx.seed({ withApiKey: true });
      const gw = await cx.startGateway();

      const res = await connectTunnel(gw.origin, {
        authority: upstream.authority,
        user: "open",
        token: cx.ids.sessionToken,
      });
      if (res.kind !== "open") {
        throw new Error(`the CONNECT did not open: ${res.reply.body}`);
      }
      const { tunnel } = res;
      await vi.waitFor(() => expect(upstream.openConnections()).toBe(1));
      const closed = new Promise<void>((done) => {
        tunnel.socket.once("close", () => done());
      });

      // As the API does: write the policy, then flush (an org write flushes
      // every vault of the organization; this one is the session's).
      await orgMode(cx, "none");
      await flushVaultCache(gw.origin, cx.ids.apiKey);
      await Promise.race([
        closed,
        new Promise((_, fail) =>
          setTimeout(
            () => fail(new Error("the tunnel was still open at the bound")),
            10_000,
          ),
        ),
      ]);
      await vi.waitFor(() => expect(upstream.openConnections()).toBe(0));
      tunnel.close();
    },
  );
});
