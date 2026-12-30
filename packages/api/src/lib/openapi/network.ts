import { z } from "@hono/zod-openapi";
import type { OpenAPIHono } from "@hono/zod-openapi";

import type { ApiEnv } from "../../types";
import type { AuthContext } from "../../providers/types";
import {
  AUDIT_ACTIONS,
  AUDIT_RESOURCES,
  AUDIT_SOURCE,
  viaKeyOf,
  withAuditTx,
} from "../../services/audit-service";
import {
  changeableMachine,
  readableMachine,
} from "../../services/identity-service";
import {
  MACHINE_NETWORK_MODES,
  MAX_NETWORK_NOTE_LENGTH,
  NETWORK_ACTIONS,
  ORG_NETWORK_MODES,
  addNetworkEntryInTx,
  conflictOnDuplicate,
  deleteNetworkEntryInTx,
  getMachineNetwork,
  getOrgNetwork,
  setMachineModeInTx,
  setOrgModeInTx,
  type NetworkEntryView,
} from "../../services/network-policy-service";
import { NETWORK_PATTERN_KINDS } from "../../validations/network-pattern";
import { errorJson, idParams } from "./errors";
import { v2Route } from "./route";
import { VAULT_AUTH } from "./vaults";

/**
 * `/v2` network access: which sites an agent session may reach through the
 * gateway. The organization sets a mode (`all` or `none`) and a list of
 * site entries that allow or remove a host, `*.suffix`, IP address or CIDR
 * range. A machine identity may have its own mode (`inherit` by default)
 * and entries on top. A host an agent session holds a credential for is
 * always reachable.
 *
 * Internal addresses (private, loopback, CGNAT/tailnet, link-local) are
 * never opened by a mode: only an `allow` entry that names them opens them.
 * Cloud metadata needs the exact IP.
 *
 * Every write is for the organization's admins. A machine's network is
 * read by whoever can use its vault.
 */

const ORG_AUTH = { requireWorkspace: false } as const;
const orgShared = {
  auth: "user",
  authOptions: ORG_AUTH,
  role: "admin",
} as const;

const entrySchema = z
  .object({
    id: z.string(),
    pattern: z.string().openapi({
      description: "In its canonical form: lowercase, masked, no trailing dot.",
      example: "*.ubuntu.com",
    }),
    kind: z.enum(NETWORK_PATTERN_KINDS),
    action: z.enum(NETWORK_ACTIONS).openapi({
      description:
        "allow: reachable even when the mode is none, and opens an internal address. remove: not reachable even when the mode is all.",
    }),
    note: z.string().nullable(),
    createdAt: z.string().openapi({ description: "ISO 8601." }),
  })
  .openapi("NetworkEntry");

const orgNetworkSchema = z
  .object({
    mode: z.enum(ORG_NETWORK_MODES),
    entries: z.array(entrySchema),
  })
  .openapi("OrgNetwork");

const machineNetworkSchema = z
  .object({
    mode: z.enum(MACHINE_NETWORK_MODES).openapi({
      description: "inherit: the organization's mode decides.",
    }),
    entries: z.array(entrySchema),
    org: orgNetworkSchema.openapi({
      description: "The organization's policy, which this machine builds on.",
    }),
  })
  .openapi("MachineNetwork");

const orgModeBodySchema = z
  .object({ mode: z.enum(ORG_NETWORK_MODES) })
  .strict()
  .openapi("SetOrgNetworkMode");

const machineModeBodySchema = z
  .object({ mode: z.enum(MACHINE_NETWORK_MODES) })
  .strict()
  .openapi("SetMachineNetworkMode");

const entryBodySchema = z
  .object({
    pattern: z.string().min(1).max(300).openapi({
      description:
        "A host (archive.ubuntu.com), *.suffix (*.ubuntu.com), IP address (100.101.102.103) or CIDR range (100.64.0.0/10).",
    }),
    action: z.enum(NETWORK_ACTIONS),
    note: z.string().trim().max(MAX_NETWORK_NOTE_LENGTH).optional(),
  })
  .strict()
  .openapi("NewNetworkEntry");

const idParam = (name: string, description: string) =>
  z
    .string()
    .min(1)
    .max(64)
    .openapi({ param: { name, in: "path" }, description });

const orgEntryParams = z.object({
  entryId: idParam("entryId", "The network entry's id."),
});
const machineEntryParams = z.object({
  id: idParam("id", "The machine identity's id."),
  entryId: idParam("entryId", "The network entry's id."),
});

const NO_MACHINE = "No such machine identity that you can reach.";
const MAY_NOT_CHANGE =
  "You can read this machine identity and may not change it.";
const BAD_PATTERN =
  "Not a pattern the gateway accepts (for example * alone, *.com, or a range wider than /8). The first detail's issue is invalid_pattern.";
const TAKEN =
  "This level already lists the pattern. The first detail's issue is pattern_taken.";

const toWire = (e: NetworkEntryView) => ({
  id: e.id,
  pattern: e.pattern,
  kind: e.kind,
  action: e.action,
  note: e.note,
  createdAt: e.createdAt.toISOString(),
});

const orgWire = async (organizationId: string) => {
  const org = await getOrgNetwork(organizationId);
  return { mode: org.mode, entries: org.entries.map(toWire) };
};

export const getOrgNetworkRoute = v2Route({
  method: "get",
  path: "/org/network",
  ...orgShared,
  summary: "Read the organization's network access",
  description: "Its mode and its site entries, oldest first.",
  responses: {
    200: {
      description: "The organization's network access.",
      content: { "application/json": { schema: orgNetworkSchema } },
    },
  },
});

export const setOrgNetworkModeRoute = v2Route({
  method: "put",
  path: "/org/network",
  ...orgShared,
  summary: "Set the organization's network mode",
  description:
    "all: every public site is reachable except what an entry removes. none: only sites an entry allows, and hosts an agent session holds a credential for. Applies to running agent sessions within a minute.",
  request: {
    body: {
      required: true,
      content: { "application/json": { schema: orgModeBodySchema } },
    },
  },
  responses: {
    200: {
      description: "The organization's network access, as it is now.",
      content: { "application/json": { schema: orgNetworkSchema } },
    },
  },
});

export const addOrgNetworkEntryRoute = v2Route({
  method: "post",
  path: "/org/network/entries",
  ...orgShared,
  summary: "Allow or remove a site for the organization",
  description: "Adds one site entry at the organization's level.",
  request: {
    body: {
      required: true,
      content: { "application/json": { schema: entryBodySchema } },
    },
  },
  responses: {
    201: {
      description: "The entry.",
      content: { "application/json": { schema: entrySchema } },
    },
    409: errorJson(TAKEN),
    422: errorJson(BAD_PATTERN),
  },
});

export const deleteOrgNetworkEntryRoute = v2Route({
  method: "delete",
  path: "/org/network/entries/{entryId}",
  ...orgShared,
  summary: "Delete a site entry of the organization",
  description: "The site falls back to the organization's mode.",
  request: { params: orgEntryParams },
  responses: {
    204: { description: "Deleted." },
    404: errorJson("No such network entry in the organization."),
  },
});

export const getMachineNetworkRoute = v2Route({
  method: "get",
  path: "/machines/{id}/network",
  auth: "user",
  authOptions: VAULT_AUTH,
  summary: "Read a machine identity's network access",
  description:
    "Its own mode and entries, and the organization's, which it builds on: a machine entry decides first, then an organization entry, then the machine's mode, then the organization's.",
  request: { params: idParams("The machine identity's id.") },
  responses: {
    200: {
      description: "The machine's network access.",
      content: { "application/json": { schema: machineNetworkSchema } },
    },
    404: errorJson(NO_MACHINE),
  },
});

export const setMachineNetworkModeRoute = v2Route({
  method: "put",
  path: "/machines/{id}/network",
  auth: "user",
  authOptions: VAULT_AUTH,
  // Network access is the organization's to set: a vault manager does
  // not open sites (or internal addresses) for their own machines.
  role: "admin",
  summary: "Set a machine identity's network mode",
  description:
    "all, none, or inherit (the organization's mode decides). For organization admins.",
  request: {
    params: idParams("The machine identity's id."),
    body: {
      required: true,
      content: { "application/json": { schema: machineModeBodySchema } },
    },
  },
  responses: {
    200: {
      description: "The machine's network access, as it is now.",
      content: { "application/json": { schema: machineNetworkSchema } },
    },
    403: errorJson(MAY_NOT_CHANGE),
    404: errorJson(NO_MACHINE),
  },
});

export const addMachineNetworkEntryRoute = v2Route({
  method: "post",
  path: "/machines/{id}/network/entries",
  auth: "user",
  authOptions: VAULT_AUTH,
  // Network access is the organization's to set: a vault manager does
  // not open sites (or internal addresses) for their own machines.
  role: "admin",
  summary: "Allow or remove a site for a machine identity",
  description:
    "Adds one site entry for this machine only. It decides before the organization's entries. For organization admins.",
  request: {
    params: idParams("The machine identity's id."),
    body: {
      required: true,
      content: { "application/json": { schema: entryBodySchema } },
    },
  },
  responses: {
    201: {
      description: "The entry.",
      content: { "application/json": { schema: entrySchema } },
    },
    403: errorJson(MAY_NOT_CHANGE),
    404: errorJson(NO_MACHINE),
    409: errorJson(TAKEN),
    422: errorJson(BAD_PATTERN),
  },
});

export const deleteMachineNetworkEntryRoute = v2Route({
  method: "delete",
  path: "/machines/{id}/network/entries/{entryId}",
  auth: "user",
  authOptions: VAULT_AUTH,
  // Network access is the organization's to set: a vault manager does
  // not open sites (or internal addresses) for their own machines.
  role: "admin",
  summary: "Delete a site entry of a machine identity",
  description: "For organization admins.",
  request: { params: machineEntryParams },
  responses: {
    204: { description: "Deleted." },
    403: errorJson(MAY_NOT_CHANGE),
    404: errorJson(
      "No such machine identity that you can reach, or no such entry.",
    ),
  },
});

const orgAudit = (auth: AuthContext) => ({
  organizationId: auth.organizationId,
  userId: auth.userId,
  userEmail: auth.userEmail,
  resource: AUDIT_RESOURCES.NETWORK,
  source: AUDIT_SOURCE.API,
});

export const registerNetworkRoutes = (app: OpenAPIHono<ApiEnv>) => {
  app.openapi(getOrgNetworkRoute, async (c) =>
    c.json(await orgWire(c.get("auth").organizationId), 200),
  );

  app.openapi(setOrgNetworkModeRoute, async (c) => {
    const auth = c.get("auth");
    const { mode } = c.req.valid("json");
    await withAuditTx(
      (tx) => setOrgModeInTx(tx, auth.organizationId, mode),
      (set) => ({
        ...orgAudit(auth),
        action: AUDIT_ACTIONS.UPDATE,
        metadata: {
          level: "organization",
          mode: set.mode,
          previousMode: set.previousMode,
          ...viaKeyOf(auth),
        },
      }),
    );
    return c.json(await orgWire(auth.organizationId), 200);
  });

  app.openapi(addOrgNetworkEntryRoute, async (c) => {
    const auth = c.get("auth");
    const body = c.req.valid("json");
    const entry = await conflictOnDuplicate(body.pattern, () =>
      withAuditTx(
        (tx) =>
          addNetworkEntryInTx(tx, {
            organizationId: auth.organizationId,
            identityId: null,
            pattern: body.pattern,
            action: body.action,
            note: body.note || null,
            createdByUserId: auth.userId,
          }),
        (made) => ({
          ...orgAudit(auth),
          action: AUDIT_ACTIONS.CREATE,
          metadata: {
            level: "organization",
            entryId: made.id,
            pattern: made.pattern,
            action: made.action,
            ...viaKeyOf(auth),
          },
        }),
      ),
    );
    return c.json(toWire(entry), 201);
  });

  app.openapi(deleteOrgNetworkEntryRoute, async (c) => {
    const auth = c.get("auth");
    const { entryId } = c.req.valid("param");
    await withAuditTx(
      (tx) => deleteNetworkEntryInTx(tx, auth.organizationId, null, entryId),
      (gone) => ({
        ...orgAudit(auth),
        action: AUDIT_ACTIONS.DELETE,
        metadata: {
          level: "organization",
          entryId: gone.id,
          pattern: gone.pattern,
          action: gone.action,
          ...viaKeyOf(auth),
        },
      }),
    );
    return c.body(null, 204);
  });

  const machineWire = async (organizationId: string, machineId: string) => {
    const own = await getMachineNetwork(organizationId, machineId);
    return {
      mode: own.mode,
      entries: own.entries.map(toWire),
      org: await orgWire(organizationId),
    };
  };

  /** A machine write's audit: on the machine's vault, so its flush reaches
   * the sessions the machine runs there. */
  const machineAudit = (
    auth: AuthContext,
    machine: { id: string; name: string; vaultId: string },
  ) => ({
    organizationId: auth.organizationId,
    workspaceId: machine.vaultId,
    userId: auth.userId,
    userEmail: auth.userEmail,
    resource: AUDIT_RESOURCES.NETWORK,
    source: AUDIT_SOURCE.API,
  });

  app.openapi(getMachineNetworkRoute, async (c) => {
    const auth = c.get("auth");
    const { id } = c.req.valid("param");
    const machine = await readableMachine(auth, id);
    return c.json(await machineWire(auth.organizationId, machine.id), 200);
  });

  app.openapi(setMachineNetworkModeRoute, async (c) => {
    const auth = c.get("auth");
    const { id } = c.req.valid("param");
    const { mode } = c.req.valid("json");
    const machine = await changeableMachine(auth, id);
    await withAuditTx(
      (tx) => setMachineModeInTx(tx, auth.organizationId, machine.id, mode),
      (set) => ({
        ...machineAudit(auth, machine),
        action: AUDIT_ACTIONS.UPDATE,
        metadata: {
          level: "machine",
          identityId: machine.id,
          identityName: machine.name,
          mode: set.mode,
          previousMode: set.previousMode,
          ...viaKeyOf(auth),
        },
      }),
    );
    return c.json(await machineWire(auth.organizationId, machine.id), 200);
  });

  app.openapi(addMachineNetworkEntryRoute, async (c) => {
    const auth = c.get("auth");
    const { id } = c.req.valid("param");
    const body = c.req.valid("json");
    const machine = await changeableMachine(auth, id);
    const entry = await conflictOnDuplicate(body.pattern, () =>
      withAuditTx(
        (tx) =>
          addNetworkEntryInTx(tx, {
            organizationId: auth.organizationId,
            identityId: machine.id,
            pattern: body.pattern,
            action: body.action,
            note: body.note || null,
            createdByUserId: auth.userId,
          }),
        (made) => ({
          ...machineAudit(auth, machine),
          action: AUDIT_ACTIONS.CREATE,
          metadata: {
            level: "machine",
            identityId: machine.id,
            identityName: machine.name,
            entryId: made.id,
            pattern: made.pattern,
            action: made.action,
            ...viaKeyOf(auth),
          },
        }),
      ),
    );
    return c.json(toWire(entry), 201);
  });

  app.openapi(deleteMachineNetworkEntryRoute, async (c) => {
    const auth = c.get("auth");
    const { id, entryId } = c.req.valid("param");
    const machine = await changeableMachine(auth, id);
    await withAuditTx(
      (tx) =>
        deleteNetworkEntryInTx(tx, auth.organizationId, machine.id, entryId),
      (gone) => ({
        ...machineAudit(auth, machine),
        action: AUDIT_ACTIONS.DELETE,
        metadata: {
          level: "machine",
          identityId: machine.id,
          identityName: machine.name,
          entryId: gone.id,
          pattern: gone.pattern,
          action: gone.action,
          ...viaKeyOf(auth),
        },
      }),
    );
    return c.body(null, 204);
  });
};
