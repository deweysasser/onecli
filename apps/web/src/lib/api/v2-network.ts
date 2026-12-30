import type { z } from "zod";
import type {
  addOrgNetworkEntryRoute,
  getMachineNetworkRoute,
  getOrgNetworkRoute,
} from "@onecli/api/lib/openapi/network";
import type { QueryKeys } from "./keys";
import { v2Delete, v2Get, v2Post, v2Put } from "./v2-client";

/**
 * `/v2` network access: which sites an agent session may reach through the
 * gateway. The organization has a mode (`all` or `none`) and site entries
 * that allow or remove a host, `*.suffix`, IP or CIDR range. A machine
 * identity may have its own mode (`inherit` by default) and entries on top.
 * Every write is for the organization's admins; a machine's network is read
 * by whoever can use its vault. The types come from the routes' own zod
 * schemas, as type imports: they stay out of the browser bundle.
 */
type JsonOf<Content> = Content extends {
  "application/json": { schema: infer S extends z.ZodType };
}
  ? z.infer<S>
  : never;

export type OrgNetwork = JsonOf<
  (typeof getOrgNetworkRoute)["responses"][200]["content"]
>;
export type MachineNetwork = JsonOf<
  (typeof getMachineNetworkRoute)["responses"][200]["content"]
>;
export type NetworkEntry = OrgNetwork["entries"][number];
export type NewNetworkEntry = JsonOf<
  (typeof addOrgNetworkEntryRoute)["request"]["body"]["content"]
>;
export type NetworkAction = NetworkEntry["action"];
export type OrgNetworkMode = OrgNetwork["mode"];
export type MachineNetworkMode = MachineNetwork["mode"];

/** Where an entry is written: the organization, or one machine. */
export type NetworkLevel =
  | { kind: "org" }
  | { kind: "machine"; machineId: string };

/** The longest note the API takes (`MAX_NETWORK_NOTE_LENGTH`). */
export const NETWORK_NOTE_MAX = 200;

/**
 * The keys of this module, under the organization's `/v2` root. A machine's
 * answer carries the organization's policy too, so every write asks the
 * whole root again.
 */
export const networkKeys = (queryKeys: QueryKeys) => {
  const root = () => [...queryKeys.v2.root(), "network"] as const;
  return {
    root,
    org: () => [...root(), "org"] as const,
    machine: (machineId: string) => [...root(), "machine", machineId] as const,
  };
};

const ORG = "/org/network";
const machineUrl = (machineId: string) =>
  `/machines/${encodeURIComponent(machineId)}/network`;
const entriesUrl = (level: NetworkLevel) =>
  `${level.kind === "org" ? ORG : machineUrl(level.machineId)}/entries`;

export const getOrg = (): Promise<OrgNetwork> => v2Get<OrgNetwork>(ORG);

export const setOrgMode = (mode: OrgNetworkMode): Promise<OrgNetwork> =>
  v2Put<OrgNetwork>(ORG, { mode });

export const getMachine = (machineId: string): Promise<MachineNetwork> =>
  v2Get<MachineNetwork>(machineUrl(machineId));

export const setMachineMode = (
  machineId: string,
  mode: MachineNetworkMode,
): Promise<MachineNetwork> =>
  v2Put<MachineNetwork>(machineUrl(machineId), { mode });

/** One site entry. 422 `invalid_pattern` and 409 `pattern_taken` carry a
 *  message to show as it is. */
export const addEntry = (
  level: NetworkLevel,
  entry: NewNetworkEntry,
): Promise<NetworkEntry> => v2Post<NetworkEntry>(entriesUrl(level), entry);

export const removeEntry = (
  level: NetworkLevel,
  entryId: string,
): Promise<void> =>
  v2Delete(`${entriesUrl(level)}/${encodeURIComponent(entryId)}`);
