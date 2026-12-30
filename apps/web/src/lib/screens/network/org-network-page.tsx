"use client";

import { useId } from "react";
import { toast } from "sonner";
import { useOrgNetwork, useSetOrgNetworkMode } from "@/hooks/use-v2-network";
import { isNotYours, requestIdOf } from "@/lib/screens/refusals";
import { ScreenError } from "@/lib/screens/screen-error";
import { ScreenNotFound } from "@/lib/screens/screen-not-found";
import { SettingsLine } from "@/lib/screens/settings/settings-line";
import { AddNetworkEntryForm } from "./add-network-entry-form";
import { EditableNetworkEntries } from "./editable-network-entries";
import { NetworkListSkeleton } from "./network-list-skeleton";
import { NetworkModeSelect } from "./network-mode-select";
import {
  APPLIES_NOTE,
  INTERNAL_NOTE,
  NETWORK_LINE,
  ORG_MODE_OPTIONS,
  networkWriteProblem,
} from "./network-words";

const ORG_LEVEL = { kind: "org" } as const;

/**
 * Settings > Network, on `/v2/org/network`: the organization's mode and
 * its site entries. Who may see it is the API's answer: a person it
 * refuses sees "not found".
 */
export const OrgNetworkPage = () => {
  const modeId = useId();
  const sitesId = useId();
  const network = useOrgNetwork();
  const setMode = useSetOrgNetworkMode();

  if (network.isError && isNotYours(network.error)) return <ScreenNotFound />;

  const body = () => {
    if (network.isPending)
      return (
        <div aria-busy="true">
          <span className="sr-only">Loading network access</span>
          <NetworkListSkeleton />
        </div>
      );
    if (network.isError)
      return (
        <ScreenError
          title="Could not load network access"
          requestId={requestIdOf(network.error)}
          onRetry={() => void network.refetch()}
          retrying={network.isFetching}
        />
      );
    const { mode, entries } = network.data;
    return (
      <>
        <section aria-labelledby={modeId} className="flex flex-col gap-3">
          <h2 id={modeId} className="text-base font-medium">
            Default
          </h2>
          <NetworkModeSelect
            label="Default network access"
            options={ORG_MODE_OPTIONS}
            // The pick shows while it is sent.
            value={setMode.isPending ? setMode.variables : mode}
            disabled={setMode.isPending}
            onChange={(next) => {
              if (next === mode) return;
              setMode.mutate(next, {
                onError: (error) =>
                  toast.error(networkWriteProblem(error).message),
              });
            }}
          />
        </section>
        <section aria-labelledby={sitesId} className="flex flex-col gap-3">
          <h2 id={sitesId} className="text-base font-medium">
            Sites
          </h2>
          <EditableNetworkEntries
            level={ORG_LEVEL}
            entries={entries}
            empty="No sites are allowed or removed. The default decides."
          />
          <AddNetworkEntryForm level={ORG_LEVEL} />
          <p className="text-muted-foreground text-xs">
            {INTERNAL_NOTE} {APPLIES_NOTE}
          </p>
        </section>
      </>
    );
  };

  return (
    <div className="flex flex-1 flex-col gap-6">
      <SettingsLine>{NETWORK_LINE}</SettingsLine>
      {body()}
    </div>
  );
};
