"use client";

import { useId } from "react";
import { toast } from "sonner";
import { Skeleton } from "@onecli/ui/components/skeleton";
import { useMe } from "@/hooks/use-me";
import {
  useMachineNetwork,
  useSetMachineNetworkMode,
} from "@/hooks/use-v2-network";
import type { Machine } from "@/lib/api/v2-machines";
import { AddNetworkEntryForm } from "@/lib/screens/network/add-network-entry-form";
import { EditableNetworkEntries } from "@/lib/screens/network/editable-network-entries";
import { NetworkEntriesTable } from "@/lib/screens/network/network-entries-table";
import { NetworkModeSelect } from "@/lib/screens/network/network-mode-select";
import {
  ADMINS_ONLY_NOTE,
  APPLIES_NOTE,
  INTERNAL_NOTE,
  PRECEDENCE_NOTE,
  machineModeOptions,
  networkWriteProblem,
} from "@/lib/screens/network/network-words";
import { requestIdOf } from "@/lib/screens/refusals";
import { ScreenError } from "@/lib/screens/screen-error";

export interface MachineNetworkProps {
  orgId: string;
  machine: Pick<Machine, "id">;
}

/**
 * A machine's network access: its mode (or the organization's), its own
 * site entries, and the organization's below them, read-only. Whoever can
 * use the vault reads it; only an organization admin changes it, as the
 * API's writes require.
 */
export const MachineNetwork = ({ orgId, machine }: MachineNetworkProps) => {
  const headingId = useId();
  const network = useMachineNetwork(machine.id);
  const setMode = useSetMachineNetworkMode(machine.id);
  const role = useMe().data?.organizations.find((o) => o.id === orgId)?.role;
  const isAdmin = role === "owner" || role === "admin";
  const level = { kind: "machine", machineId: machine.id } as const;

  const body = () => {
    if (network.isPending)
      return (
        <div aria-busy="true" className="flex flex-col gap-2">
          <span className="sr-only">Loading network access</span>
          <Skeleton aria-hidden="true" className="h-16 w-full" />
          <Skeleton aria-hidden="true" className="h-12 w-full" />
        </div>
      );
    if (network.isError)
      return (
        <ScreenError
          title="Could not load this machine's network access"
          requestId={requestIdOf(network.error)}
          onRetry={() => void network.refetch()}
          retrying={network.isFetching}
        />
      );
    const { mode, entries, org } = network.data;
    return (
      <>
        {isAdmin ? null : (
          <p className="text-muted-foreground text-sm">{ADMINS_ONLY_NOTE}</p>
        )}
        <NetworkModeSelect
          label="This machine's network access"
          options={machineModeOptions(org.mode)}
          value={setMode.isPending ? setMode.variables : mode}
          disabled={!isAdmin || setMode.isPending}
          onChange={(next) => {
            if (next === mode) return;
            setMode.mutate(next, {
              onError: (error) =>
                toast.error(networkWriteProblem(error).message),
            });
          }}
        />
        <div className="flex flex-col gap-2">
          <h3 className="text-sm font-medium">This machine&apos;s sites</h3>
          {isAdmin ? (
            <>
              <EditableNetworkEntries
                level={level}
                entries={entries}
                empty="No sites of its own."
              />
              <AddNetworkEntryForm level={level} />
            </>
          ) : (
            <NetworkEntriesTable
              entries={entries}
              empty="No sites of its own."
            />
          )}
        </div>
        <div className="flex flex-col gap-2">
          <h3 className="text-sm font-medium">From the organization</h3>
          <NetworkEntriesTable
            entries={org.entries}
            empty="The organization allows or removes no sites."
          />
        </div>
        <p className="text-muted-foreground text-xs">
          {PRECEDENCE_NOTE} {INTERNAL_NOTE} {APPLIES_NOTE}
        </p>
      </>
    );
  };

  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <h2 id={headingId} className="text-base font-medium">
        Network access
      </h2>
      {body()}
    </section>
  );
};
