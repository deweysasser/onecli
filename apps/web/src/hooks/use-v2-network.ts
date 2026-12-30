"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { useQueryKeys } from "@/hooks/use-query-keys";
import {
  addEntry,
  getMachine,
  getOrg,
  networkKeys,
  removeEntry,
  setMachineMode,
  setOrgMode,
  type MachineNetwork,
  type MachineNetworkMode,
  type NetworkEntry,
  type NetworkLevel,
  type NewNetworkEntry,
  type OrgNetwork,
  type OrgNetworkMode,
} from "@/lib/api/v2-network";
import { retryUnlessRefused } from "@/lib/screens/refusals";

type NetworkKeys = ReturnType<typeof networkKeys>;

const useNetworkKeys = (): NetworkKeys => networkKeys(useQueryKeys());

/** A write changes what both the organization's page and every machine's
 *  page show, so the whole module is asked for again. Run on settle, not
 *  success: a refused write (a 404 for an entry another tab deleted) means
 *  the list is stale too. */
const useAfterWrite = () => {
  const keys = useNetworkKeys();
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: keys.root() });
};

/** The organization's network access (`GET /v2/org/network`). Admins only:
 *  anyone else is refused. */
export const useOrgNetwork = () => {
  const keys = useNetworkKeys();
  return useQuery<OrgNetwork>({
    queryKey: keys.org(),
    queryFn: getOrg,
    retry: retryUnlessRefused,
  });
};

/** A machine's network access, with the organization's it builds on. */
export const useMachineNetwork = (machineId: string) => {
  const keys = useNetworkKeys();
  return useQuery<MachineNetwork>({
    queryKey: keys.machine(machineId),
    queryFn: () => getMachine(machineId),
    retry: retryUnlessRefused,
  });
};

/** The writes show a refusal where they were made, so none toasts an
 *  error here. */
export const useSetOrgNetworkMode = () => {
  const afterWrite = useAfterWrite();
  return useMutation<OrgNetwork, Error, OrgNetworkMode>({
    mutationFn: (mode) => setOrgMode(mode),
    onSuccess: () => {
      toast.success("Network access saved");
    },
    onSettled: afterWrite,
  });
};

export const useSetMachineNetworkMode = (machineId: string) => {
  const afterWrite = useAfterWrite();
  return useMutation<MachineNetwork, Error, MachineNetworkMode>({
    mutationFn: (mode) => setMachineMode(machineId, mode),
    onSuccess: () => {
      toast.success("Network access saved");
    },
    onSettled: afterWrite,
  });
};

export const useAddNetworkEntry = (level: NetworkLevel) => {
  const afterWrite = useAfterWrite();
  return useMutation<NetworkEntry, Error, NewNetworkEntry>({
    mutationFn: (entry) => addEntry(level, entry),
    onSuccess: (entry) => {
      toast.success(`${entry.pattern} added`);
    },
    onSettled: afterWrite,
  });
};

export const useDeleteNetworkEntry = (level: NetworkLevel) => {
  const afterWrite = useAfterWrite();
  return useMutation<void, Error, NetworkEntry>({
    mutationFn: (entry) => removeEntry(level, entry.id),
    onSuccess: (_, entry) => {
      toast.success(`${entry.pattern} deleted`);
    },
    onSettled: afterWrite,
  });
};
