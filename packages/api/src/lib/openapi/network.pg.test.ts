import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

import {
  backendPid,
  deferred,
  proofDatabaseUrl,
  waitForBlockedBy,
} from "../../testing/pg-proof.js";

// Every write's flush to the gateway, by scope: recorded, never sent.
const flush = vi.hoisted(() => ({ calls: vi.fn() }));
vi.mock("../gateway-invalidate", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../gateway-invalidate")>()),
  flushGatewayCache: flush.calls,
}));
import { useOwnPool } from "../../testing/pg-own-pool.js";

/**
 * `/v2` network access on a real PostgreSQL, through the app: the
 * organization's mode and entries (admins only), a machine's (its vault's
 * users read, its managers change), the grammar and duplicate refusals,
 * the fences between organizations, and an audit row for every write.
 *
 *   POLICY_PROOF_DATABASE_URL=postgresql://... pnpm --filter @onecli/api test
 */

const PROOF_URL = proofDatabaseUrl();

type Db = typeof import("@onecli/db").db;
let db: Db;
let release: () => Promise<void> = async () => {};
let app: Awaited<ReturnType<typeof import("../../app.js").createApiApp>>;

const P = "netroute-";
const ORG = `${P}org`;
const OTHER_ORG = `${P}other-org`;
const ORGS = [ORG, OTHER_ORG];
const VAULT = `${P}vault`;
const OTHER_VAULT = `${P}other-vault`;
const OWNER = `${P}owner`;
const MANAGER = `${P}manager`;
const MEMBER = `${P}member`;
const OTHER_USER = `${P}other-user`;
const USERS = [OWNER, MANAGER, MEMBER, OTHER_USER];
const MACHINE = `${P}machine`;
const OTHER_MACHINE = `${P}other-machine`;

const as = (userId: string, organizationId = ORG) => ({
  authorization: `Bearer person-${userId}`,
  "x-organization-id": organizationId,
  "content-type": "application/json",
});

interface Answer {
  status: number;
  json: Record<string, unknown>;
}

const call = async (
  headers: Record<string, string>,
  method: string,
  path: string,
  body?: unknown,
): Promise<Answer> => {
  const res = await app.request(`/v2${path}`, {
    method,
    headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  return {
    status: res.status,
    json: text ? (JSON.parse(text) as Record<string, unknown>) : {},
  };
};

const issueOf = (answer: Answer): string | undefined =>
  (answer.json.error as { details?: { issue: string }[] } | undefined)
    ?.details?.[0]?.issue;

const auditRows = () =>
  db.auditLog.findMany({
    where: { organizationId: ORG, resource: "network" },
    orderBy: [{ createdAt: "asc" }, { id: "asc" }],
  });

const reset = async () => {
  const orgs = { in: ORGS };
  await db.auditLog.deleteMany({ where: { organizationId: orgs } });
  await db.networkSiteEntry.deleteMany({ where: { organizationId: orgs } });
  await db.machineNetworkPolicy.deleteMany({
    where: { organizationId: orgs },
  });
  await db.orgNetworkPolicy.deleteMany({ where: { organizationId: orgs } });
  await db.identity.deleteMany({ where: { organizationId: orgs } });
  await db.workspace.deleteMany({ where: { organizationId: orgs } });
  await db.accessProfile.deleteMany({ where: { organizationId: orgs } });
  await db.organizationMember.deleteMany({ where: { organizationId: orgs } });
  await db.organization.deleteMany({ where: { id: orgs } });
  await db.user.deleteMany({ where: { id: { in: USERS } } });
};

describe.skipIf(!PROOF_URL)("network routes (real PostgreSQL)", () => {
  beforeAll(async () => {
    process.env.CREDENTIAL_PEPPER_SECRET =
      "pg-proof-credential-pepper-0123456789ab";
    process.env.OAUTH_STATE_SECRET = "pg-proof".repeat(4);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("{}", { status: 200 })),
    );
    ({ db, release } = await useOwnPool(PROOF_URL ?? "", 3));
    const { createApiApp } = await import("../../app.js");
    const { initSessionEnforcer } =
      await import("../../providers/session-enforcer.js");
    const { membershipAccessCheck } =
      await import("../../testing/membership-access-check.js");
    initSessionEnforcer(async () => null);
    app = createApiApp(
      {
        getSession: async (request) => {
          const sent = request.headers.get("authorization") ?? "";
          const userId = USERS.find((id) => sent === `Bearer person-${id}`);
          return userId
            ? { id: `${userId}-auth`, email: `${userId}@example.com` }
            : null;
        },
      },
      { hooks: { accessCheck: membershipAccessCheck } },
    );
    await reset();
  });

  afterAll(async () => {
    vi.unstubAllGlobals();
    try {
      if (db) await reset();
    } finally {
      await release();
    }
  });

  beforeEach(async () => {
    await reset();
    const { vaultAccessProfileCreate } =
      await import("../../services/access-profile-service.js");
    const { shareVaults } =
      await import("../../testing/membership-access-check.js");
    for (const id of USERS) {
      await db.user.create({
        data: { id, email: `${id}@example.com`, externalAuthId: `${id}-auth` },
      });
    }
    for (const id of ORGS) {
      await db.organization.create({
        data: { id, name: id, slug: `${id}-slug` },
      });
    }
    for (const [organizationId, userId, role] of [
      [ORG, OWNER, "owner"],
      [ORG, MANAGER, "member"],
      [ORG, MEMBER, "member"],
      [OTHER_ORG, OTHER_USER, "owner"],
    ] as const) {
      await db.organizationMember.create({
        data: {
          organizationId,
          userId,
          userEmail: `${userId}@example.com`,
          role,
        },
      });
    }
    for (const [id, organizationId] of [
      [VAULT, ORG],
      [OTHER_VAULT, OTHER_ORG],
    ] as const) {
      await db.workspace.create({
        data: {
          id,
          name: id,
          slug: id,
          organizationId,
          accessProfile: vaultAccessProfileCreate(organizationId),
        },
      });
    }
    await shareVaults([
      { workspaceId: VAULT, userId: MANAGER, role: "owner" },
      { workspaceId: VAULT, userId: MEMBER, role: "member" },
    ]);
    for (const [id, organizationId, vaultId] of [
      [MACHINE, ORG, VAULT],
      [OTHER_MACHINE, OTHER_ORG, OTHER_VAULT],
    ] as const) {
      await db.identity.create({
        data: { id, organizationId, vaultId, name: id },
      });
    }
  });

  it("an organization with no policy reads as all access, nothing listed", async () => {
    const read = await call(as(OWNER), "GET", "/org/network");
    expect(read.status).toBe(200);
    expect(read.json).toEqual({ mode: "all", entries: [] });
  });

  it("sets the org mode and lists entries in canonical form", async () => {
    const set = await call(as(OWNER), "PUT", "/org/network", { mode: "none" });
    expect(set.status).toBe(200);
    expect(set.json.mode).toBe("none");

    const added = await call(as(OWNER), "POST", "/org/network/entries", {
      pattern: "*.Ubuntu.COM.",
      action: "allow",
      note: "updates",
    });
    expect(added.status).toBe(201);
    expect(added.json).toMatchObject({
      pattern: "*.ubuntu.com",
      kind: "suffix",
      action: "allow",
      note: "updates",
    });
    const cidr = await call(as(OWNER), "POST", "/org/network/entries", {
      pattern: "100.64.1.2/10",
      action: "allow",
    });
    expect(cidr.json).toMatchObject({ pattern: "100.64.0.0/10", kind: "cidr" });

    const read = await call(as(OWNER), "GET", "/org/network");
    expect(read.json.mode).toBe("none");
    expect(
      (read.json.entries as { pattern: string }[]).map((e) => e.pattern),
    ).toEqual(["*.ubuntu.com", "100.64.0.0/10"]);

    const gone = await call(
      as(OWNER),
      "DELETE",
      `/org/network/entries/${String(added.json.id)}`,
    );
    expect(gone.status).toBe(204);

    const rows = await auditRows();
    expect(rows.map((r) => r.action)).toEqual([
      "update",
      "create",
      "create",
      "delete",
    ]);
    expect(rows[0]?.metadata).toMatchObject({
      level: "organization",
      mode: "none",
      previousMode: "all",
    });
    expect(rows[3]?.metadata).toMatchObject({ pattern: "*.ubuntu.com" });
  });

  it("refuses a pattern the gateway would refuse, and a duplicate", async () => {
    for (const pattern of ["*", "*.com", "0.0.0.0/0", "a.*.com"]) {
      const bad = await call(as(OWNER), "POST", "/org/network/entries", {
        pattern,
        action: "allow",
      });
      expect(bad.status, pattern).toBe(422);
      expect(issueOf(bad), pattern).toBe("invalid_pattern");
    }
    const first = await call(as(OWNER), "POST", "/org/network/entries", {
      pattern: "pypi.org",
      action: "allow",
    });
    expect(first.status).toBe(201);
    const again = await call(as(OWNER), "POST", "/org/network/entries", {
      pattern: "PyPI.org.",
      action: "remove",
    });
    expect(again.status).toBe(409);
    expect(issueOf(again)).toBe("pattern_taken");
    // Only the one write that took was audited.
    expect(await auditRows()).toHaveLength(1);
  });

  it("the org routes are for admins only", async () => {
    const read = await call(as(MEMBER), "GET", "/org/network");
    expect(read.status).toBe(403);
    const write = await call(as(MEMBER), "PUT", "/org/network", {
      mode: "none",
    });
    expect(write.status).toBe(403);
    expect(
      await db.orgNetworkPolicy.count({ where: { organizationId: ORG } }),
    ).toBe(0);
  });

  it("a machine's network: read by its vault's users, changed only by org admins", async () => {
    const read = await call(as(MEMBER), "GET", `/machines/${MACHINE}/network`);
    expect(read.status).toBe(200);
    expect(read.json).toEqual({
      mode: "inherit",
      entries: [],
      org: { mode: "all", entries: [] },
    });

    const byMember = await call(
      as(MEMBER),
      "PUT",
      `/machines/${MACHINE}/network`,
      {
        mode: "none",
      },
    );
    expect(byMember.status).toBe(403);

    // A vault manager does not open sites for their own machines.
    const byManager = await call(
      as(MANAGER),
      "POST",
      `/machines/${MACHINE}/network/entries`,
      { pattern: "10.0.0.0/8", action: "allow" },
    );
    expect(byManager.status).toBe(403);
    expect(
      await db.networkSiteEntry.count({ where: { identityId: MACHINE } }),
    ).toBe(0);

    const set = await call(as(OWNER), "PUT", `/machines/${MACHINE}/network`, {
      mode: "none",
    });
    expect(set.status).toBe(200);
    expect(set.json.mode).toBe("none");

    const added = await call(
      as(OWNER),
      "POST",
      `/machines/${MACHINE}/network/entries`,
      { pattern: "fd7a:115c:a1e0::/48", action: "allow" },
    );
    expect(added.status).toBe(201);
    expect(added.json).toMatchObject({ kind: "cidr" });

    // The same pattern at the org level is another level: allowed.
    const atOrg = await call(as(OWNER), "POST", "/org/network/entries", {
      pattern: "fd7a:115c:a1e0::/48",
      action: "remove",
    });
    expect(atOrg.status).toBe(201);

    // The machine's entry is not deleted through the org route.
    const wrongLevel = await call(
      as(OWNER),
      "DELETE",
      `/org/network/entries/${String(added.json.id)}`,
    );
    expect(wrongLevel.status).toBe(404);

    const gone = await call(
      as(OWNER),
      "DELETE",
      `/machines/${MACHINE}/network/entries/${String(added.json.id)}`,
    );
    expect(gone.status).toBe(204);

    const rows = await auditRows();
    const machineRows = rows.filter(
      (r) => (r.metadata as { level?: string }).level === "machine",
    );
    expect(machineRows).toHaveLength(3);
    for (const row of machineRows) {
      expect(row.workspaceId).toBe(VAULT);
      expect(row.metadata).toMatchObject({ identityId: MACHINE });
    }
  });

  it("another organization's machine is 404, and so is its entry", async () => {
    const read = await call(
      as(OWNER),
      "GET",
      `/machines/${OTHER_MACHINE}/network`,
    );
    expect(read.status).toBe(404);
    const write = await call(
      as(OWNER),
      "POST",
      `/machines/${OTHER_MACHINE}/network/entries`,
      { pattern: "pypi.org", action: "allow" },
    );
    expect(write.status).toBe(404);

    const theirs = await call(
      as(OTHER_USER, OTHER_ORG),
      "POST",
      "/org/network/entries",
      {
        pattern: "pypi.org",
        action: "allow",
      },
    );
    expect(theirs.status).toBe(201);
    const cross = await call(
      as(OWNER),
      "DELETE",
      `/org/network/entries/${String(theirs.json.id)}`,
    );
    expect(cross.status).toBe(404);
    expect(
      await db.networkSiteEntry.count({ where: { organizationId: OTHER_ORG } }),
    ).toBe(1);
  });

  it("the level caps at 500, concurrently too", async () => {
    await db.networkSiteEntry.createMany({
      data: Array.from({ length: 499 }, (_, i) => ({
        organizationId: ORG,
        identityId: null,
        pattern: `seed-${String(i)}.example.com`,
        kind: "host",
        action: "allow",
      })),
    });
    const { addNetworkEntryInTx } =
      await import("../../services/network-policy-service.js");
    // One add holds its transaction open after its insert (the 500th)...
    const gate = deferred();
    const added = deferred();
    let holder = 0;
    const first = db.$transaction(async (tx) => {
      holder = await backendPid(tx);
      await addNetworkEntryInTx(tx, {
        organizationId: ORG,
        identityId: null,
        pattern: "one.example.com",
        action: "allow",
        note: null,
        createdByUserId: null,
      });
      added.release();
      await gate.promise;
    });
    await added.promise;
    // ...and another, of another pattern, waits for it, then counts 500.
    const second = call(as(OWNER), "POST", "/org/network/entries", {
      pattern: "two.example.com",
      action: "allow",
    });
    try {
      await waitForBlockedBy(db, holder, { timeoutMs: 2_000 });
    } finally {
      gate.release();
    }
    await first;
    const refused = await second;
    expect(refused.status).toBe(422);
    expect(
      String((refused.json.error as { message?: string }).message),
    ).toMatch(/At most 500/);
    expect(
      await db.networkSiteEntry.count({
        where: { organizationId: ORG, identityId: null },
      }),
    ).toBe(500);
  });

  it("concurrent identical adds give one 201 and one 409", async () => {
    const answers = await Promise.all(
      ["pypi.org", "PyPI.org."].map((pattern) =>
        call(as(OWNER), "POST", "/org/network/entries", {
          pattern,
          action: "allow",
        }),
      ),
    );
    expect(answers.map((a) => a.status).sort()).toEqual([201, 409]);
    expect(
      await db.networkSiteEntry.count({ where: { organizationId: ORG } }),
    ).toBe(1);
    expect(await auditRows()).toHaveLength(1);
  });

  it("concurrent deletes of one entry give one 204 and one 404", async () => {
    const added = await call(as(OWNER), "POST", "/org/network/entries", {
      pattern: "pypi.org",
      action: "allow",
    });
    expect(added.status).toBe(201);
    const path = `/org/network/entries/${String(added.json.id)}`;
    const answers = await Promise.all([
      call(as(OWNER), "DELETE", path),
      call(as(OWNER), "DELETE", path),
    ]);
    expect(answers.map((a) => a.status).sort()).toEqual([204, 404]);
    expect((await auditRows()).map((r) => r.action)).toEqual([
      "create",
      "delete",
    ]);
  });

  it("a vault manager cannot change mode or delete an entry", async () => {
    const added = await call(
      as(OWNER),
      "POST",
      `/machines/${MACHINE}/network/entries`,
      { pattern: "*.facebook.com", action: "remove" },
    );
    expect(added.status).toBe(201);
    const before = (await auditRows()).length;

    const mode = await call(
      as(MANAGER),
      "PUT",
      `/machines/${MACHINE}/network`,
      {
        mode: "all",
      },
    );
    expect(mode.status).toBe(403);
    const gone = await call(
      as(MANAGER),
      "DELETE",
      `/machines/${MACHINE}/network/entries/${String(added.json.id)}`,
    );
    expect(gone.status).toBe(403);

    expect(
      await db.networkSiteEntry.count({ where: { id: String(added.json.id) } }),
    ).toBe(1);
    expect(
      await db.machineNetworkPolicy.count({ where: { identityId: MACHINE } }),
    ).toBe(0);
    expect(await auditRows()).toHaveLength(before);
  });

  it("a member cannot add or delete org entries", async () => {
    const added = await call(as(OWNER), "POST", "/org/network/entries", {
      pattern: "pypi.org",
      action: "allow",
    });
    expect(added.status).toBe(201);
    const post = await call(as(MEMBER), "POST", "/org/network/entries", {
      pattern: "example.com",
      action: "allow",
    });
    expect(post.status).toBe(403);
    const del = await call(
      as(MEMBER),
      "DELETE",
      `/org/network/entries/${String(added.json.id)}`,
    );
    expect(del.status).toBe(403);
    expect(
      await db.networkSiteEntry.count({ where: { organizationId: ORG } }),
    ).toBe(1);
    expect(await auditRows()).toHaveLength(1);
  });

  it("every network write flushes its scope", async () => {
    const flushed = async (fn: () => Promise<Answer>) => {
      flush.calls.mockClear();
      const answer = await fn();
      return { answer, scopes: flush.calls.mock.calls.map((c) => c[0]) };
    };
    const org = [{ organizationId: ORG }];
    const vault = [{ workspaceId: VAULT }];

    let r = await flushed(() =>
      call(as(OWNER), "PUT", "/org/network", { mode: "none" }),
    );
    expect(r.scopes).toEqual(org);
    r = await flushed(() =>
      call(as(OWNER), "POST", "/org/network/entries", {
        pattern: "pypi.org",
        action: "allow",
      }),
    );
    expect(r.scopes).toEqual(org);
    r = await flushed(() =>
      call(
        as(OWNER),
        "DELETE",
        `/org/network/entries/${String(r.answer.json.id)}`,
      ),
    );
    expect(r.scopes).toEqual(org);

    r = await flushed(() =>
      call(as(OWNER), "PUT", `/machines/${MACHINE}/network`, { mode: "none" }),
    );
    expect(r.scopes).toEqual(vault);
    r = await flushed(() =>
      call(as(OWNER), "POST", `/machines/${MACHINE}/network/entries`, {
        pattern: "pypi.org",
        action: "allow",
      }),
    );
    expect(r.scopes).toEqual(vault);
    const machineEntry = String(r.answer.json.id);
    r = await flushed(() =>
      call(
        as(OWNER),
        "DELETE",
        `/machines/${MACHINE}/network/entries/${machineEntry}`,
      ),
    );
    expect(r.scopes).toEqual(vault);

    // Refused writes change nothing and flush nothing.
    for (const refused of [
      () => call(as(MEMBER), "PUT", "/org/network", { mode: "all" }),
      () =>
        call(as(MANAGER), "PUT", `/machines/${MACHINE}/network`, {
          mode: "all",
        }),
      () =>
        call(as(OWNER), "POST", "/org/network/entries", {
          pattern: "*",
          action: "allow",
        }),
      () => call(as(OWNER), "DELETE", `/org/network/entries/${machineEntry}`),
    ]) {
      r = await flushed(refused);
      expect(r.answer.status).toBeGreaterThanOrEqual(400);
      expect(r.scopes).toEqual([]);
    }
  });
});
