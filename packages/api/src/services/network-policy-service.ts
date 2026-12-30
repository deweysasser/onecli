import { db, Prisma } from "@onecli/db";

import { ServiceError } from "./errors";
import {
  parseNetworkPattern,
  type NetworkPatternKind,
} from "../validations/network-pattern";

/**
 * Network access policy: what the gateway lets an agent session reach.
 *
 * The organization has a mode (`all` or `none`) and site entries; a machine
 * identity has a mode (`all`, `none`, or `inherit`, the default) and entries
 * of its own. The gateway reads them all at CONNECT (`db::load_network_policy`)
 * and decides: machine entry, then org entry, then machine mode, then org
 * mode. A missing row is the default: an organization that never set one
 * allows everything, as before.
 *
 * Every write is audited under `AUDIT_RESOURCES.NETWORK`; the audit's flush
 * tells the gateway (the organization for an org write, the machine's vault
 * for a machine write).
 */

export const ORG_NETWORK_MODES = ["all", "none"] as const;
export type OrgNetworkMode = (typeof ORG_NETWORK_MODES)[number];
export const MACHINE_NETWORK_MODES = ["all", "none", "inherit"] as const;
export type MachineNetworkMode = (typeof MACHINE_NETWORK_MODES)[number];
export const NETWORK_ACTIONS = ["allow", "remove"] as const;
export type NetworkAction = (typeof NETWORK_ACTIONS)[number];

/** The most site entries one level holds. */
export const MAX_NETWORK_ENTRIES = 500;
export const MAX_NETWORK_NOTE_LENGTH = 200;

/** The reason a 409 carries when the level already has the pattern. */
export const PATTERN_TAKEN_ISSUE = "pattern_taken";

export interface NetworkEntryView {
  id: string;
  pattern: string;
  kind: NetworkPatternKind;
  action: NetworkAction;
  note: string | null;
  createdAt: Date;
}

export interface NetworkLevelView<M extends string> {
  mode: M;
  entries: NetworkEntryView[];
}

const entrySelect = {
  id: true,
  pattern: true,
  kind: true,
  action: true,
  note: true,
  createdAt: true,
} as const;

type EntryRow = Prisma.NetworkSiteEntryGetPayload<{
  select: typeof entrySelect;
}>;

const toView = (row: EntryRow): NetworkEntryView => ({
  ...row,
  kind: row.kind as NetworkPatternKind,
  action: row.action as NetworkAction,
});

const patternTaken = (pattern: string): ServiceError => {
  const message = `${pattern} is already listed here. Delete it first to change its action.`;
  return new ServiceError("CONFLICT", message, [
    { field: "pattern", issue: PATTERN_TAKEN_ISSUE, message },
  ]);
};

const entryNotFound = (): ServiceError =>
  new ServiceError("NOT_FOUND", "No such network entry.");

const entries = async (
  client: Prisma.TransactionClient | typeof db,
  organizationId: string,
  identityId: string | null,
): Promise<NetworkEntryView[]> =>
  (
    await client.networkSiteEntry.findMany({
      where: { organizationId, identityId },
      select: entrySelect,
      orderBy: [{ createdAt: "asc" }, { id: "asc" }],
    })
  ).map(toView);

/** The organization's mode and entries. */
export const getOrgNetwork = async (
  organizationId: string,
): Promise<NetworkLevelView<OrgNetworkMode>> => {
  const row = await db.orgNetworkPolicy.findUnique({
    where: { organizationId },
    select: { mode: true },
  });
  return {
    mode: (row?.mode ?? "all") as OrgNetworkMode,
    entries: await entries(db, organizationId, null),
  };
};

/** A machine's own mode and entries. The machine was read by the caller's
 * guard (`readableMachine`), so it is in `organizationId`. */
export const getMachineNetwork = async (
  organizationId: string,
  identityId: string,
): Promise<NetworkLevelView<MachineNetworkMode>> => {
  const row = await db.machineNetworkPolicy.findUnique({
    where: { identityId },
    select: { mode: true, organizationId: true },
  });
  const mode =
    row && row.organizationId === organizationId ? row.mode : "inherit";
  return {
    mode: mode as MachineNetworkMode,
    entries: await entries(db, organizationId, identityId),
  };
};

export const setOrgModeInTx = async (
  tx: Prisma.TransactionClient,
  organizationId: string,
  mode: OrgNetworkMode,
): Promise<{ mode: OrgNetworkMode; previousMode: OrgNetworkMode }> => {
  const before = await tx.orgNetworkPolicy.findUnique({
    where: { organizationId },
    select: { mode: true },
  });
  await tx.orgNetworkPolicy.upsert({
    where: { organizationId },
    create: { organizationId, mode },
    update: { mode },
  });
  return { mode, previousMode: (before?.mode ?? "all") as OrgNetworkMode };
};

export const setMachineModeInTx = async (
  tx: Prisma.TransactionClient,
  organizationId: string,
  identityId: string,
  mode: MachineNetworkMode,
): Promise<{ mode: MachineNetworkMode; previousMode: MachineNetworkMode }> => {
  const before = await tx.machineNetworkPolicy.findUnique({
    where: { identityId },
    select: { mode: true },
  });
  await tx.machineNetworkPolicy.upsert({
    where: { identityId },
    create: { identityId, organizationId, mode },
    update: { mode },
  });
  return {
    mode,
    previousMode: (before?.mode ?? "inherit") as MachineNetworkMode,
  };
};

export interface NewNetworkEntry {
  organizationId: string;
  /** The machine the entry is for; `null` for the organization's own. */
  identityId: string | null;
  pattern: string;
  action: NetworkAction;
  note: string | null;
  createdByUserId: string | null;
}

/**
 * Add a site entry to a level. The pattern is parsed the way the gateway
 * reads it and stored in its canonical form, so `Archive.Ubuntu.COM.` and
 * `archive.ubuntu.com` are one entry. `UNPROCESSABLE` for a pattern the
 * gateway would refuse, `CONFLICT` (`pattern_taken`) for one the level
 * already lists.
 */
export const addNetworkEntryInTx = async (
  tx: Prisma.TransactionClient,
  input: NewNetworkEntry,
): Promise<NetworkEntryView> => {
  const { pattern, kind } = parseNetworkPattern(input.pattern);
  const where = {
    organizationId: input.organizationId,
    identityId: input.identityId,
  };
  // One add per level at a time, so two concurrent adds cannot both count
  // under the cap and both insert.
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`network-entries:${input.organizationId}:${input.identityId ?? ""}`}, 0))`;
  if (await tx.networkSiteEntry.findFirst({ where: { ...where, pattern } })) {
    throw patternTaken(pattern);
  }
  if ((await tx.networkSiteEntry.count({ where })) >= MAX_NETWORK_ENTRIES) {
    throw new ServiceError(
      "UNPROCESSABLE",
      `At most ${MAX_NETWORK_ENTRIES} network entries per level.`,
    );
  }
  const row = await tx.networkSiteEntry.create({
    data: {
      ...where,
      pattern,
      kind,
      action: input.action,
      note: input.note,
      createdByUserId: input.createdByUserId,
    },
    select: entrySelect,
  });
  return toView(row);
};

/** Delete one entry of a level. `NOT_FOUND` when the level has no such
 * entry: another organization's, or another machine's, is not this one. */
export const deleteNetworkEntryInTx = async (
  tx: Prisma.TransactionClient,
  organizationId: string,
  identityId: string | null,
  id: string,
): Promise<NetworkEntryView> => {
  const row = await tx.networkSiteEntry.findFirst({
    where: { id, organizationId, identityId },
    select: entrySelect,
  });
  if (!row) throw entryNotFound();
  // A concurrent delete of the same entry may have won since the read.
  const { count } = await tx.networkSiteEntry.deleteMany({
    where: { id, organizationId, identityId },
  });
  if (count === 0) throw entryNotFound();
  return toView(row);
};

/**
 * `fn`, with a unique-index loss (two writers adding the same pattern at
 * once, past the check in [`addNetworkEntryInTx`]) answered as the same
 * `pattern_taken` 409.
 */
export const conflictOnDuplicate = async <T>(
  pattern: string,
  fn: () => Promise<T>,
): Promise<T> => {
  try {
    return await fn();
  } catch (err) {
    if (
      err instanceof Prisma.PrismaClientKnownRequestError &&
      err.code === "P2002"
    ) {
      throw patternTaken(pattern.trim());
    }
    throw err;
  }
};
