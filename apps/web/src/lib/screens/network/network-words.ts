import { V2ApiError } from "@/lib/api/v2-client";
import type {
  MachineNetworkMode,
  NetworkAction,
  OrgNetworkMode,
} from "@/lib/api/v2-network";

/** One choice of a mode: its value, its name and one line on what it does. */
export interface NetworkModeOption<T extends string> {
  value: T;
  label: string;
  description: string;
}

/** The Settings > Network line. */
export const NETWORK_LINE =
  "Which sites agents can reach through the gateway. Hosts an agent holds a credential for are always reachable.";

export const MODE_LABEL: Record<OrgNetworkMode, string> = {
  all: "All access",
  none: "No access",
};

export const ORG_MODE_OPTIONS: readonly NetworkModeOption<OrgNetworkMode>[] = [
  {
    value: "all",
    label: MODE_LABEL.all,
    description: "Every public site, except the ones removed below.",
  },
  {
    value: "none",
    label: MODE_LABEL.none,
    description:
      "Only the sites allowed below, and hosts an agent holds a credential for.",
  },
];

/** A machine's choices: the organization's default (named as it is now),
 *  or a mode of its own. */
export const machineModeOptions = (
  orgMode: OrgNetworkMode,
): readonly NetworkModeOption<MachineNetworkMode>[] => [
  {
    value: "inherit",
    label: `Use org default (currently ${MODE_LABEL[orgMode]})`,
    description: "The organization's mode decides.",
  },
  {
    value: "all",
    label: MODE_LABEL.all,
    description: "Every public site, except the ones removed.",
  },
  {
    value: "none",
    label: MODE_LABEL.none,
    description:
      "Only the sites allowed, and hosts an agent holds a credential for.",
  },
];

export const ACTION_LABEL: Record<NetworkAction, string> = {
  allow: "Allow",
  remove: "Remove",
};

export const PATTERN_HINT =
  "A host (archive.ubuntu.com), *.suffix (*.ubuntu.com), IP address or CIDR range.";

export const INTERNAL_NOTE =
  "Internal addresses (private, loopback, tailnet 100.64.0.0/10 and fd7a:115c:a1e0::/48) are never opened by a mode, only by an Allow entry that names them.";

export const PRECEDENCE_NOTE =
  "This machine's entries decide first, then the organization's, then this machine's mode, then the organization's.";

export const ADMINS_ONLY_NOTE =
  "Only organization admins change network access.";

export const APPLIES_NOTE = "Changes reach running agents within a minute.";

export interface NetworkWriteProblem {
  message: string;
  /** To quote when asking for help. Only on a failure we cannot explain. */
  requestId: string | null;
}

/**
 * What to tell the person when a network write is refused. A 422 (a
 * pattern the gateway does not take) and a 409 (already listed) carry the
 * API's own words, which name what to fix.
 */
export const networkWriteProblem = (error: unknown): NetworkWriteProblem => {
  const failed = "Could not save. Nothing changed. Try again.";
  if (!(error instanceof V2ApiError))
    return { message: failed, requestId: null };
  switch (error.status) {
    case 403:
    case 404:
      return {
        message: "This is gone, or you can no longer change network access.",
        requestId: null,
      };
    case 409:
    case 422:
      return { message: error.message, requestId: null };
    default:
      return { message: failed, requestId: error.requestId };
  }
};
