"use client";

import { toast } from "sonner";
import { useDeleteNetworkEntry } from "@/hooks/use-v2-network";
import type { NetworkEntry, NetworkLevel } from "@/lib/api/v2-network";
import { NetworkEntriesTable } from "./network-entries-table";
import { networkWriteProblem } from "./network-words";

export interface EditableNetworkEntriesProps {
  level: NetworkLevel;
  entries: NetworkEntry[];
  empty: string;
}

/** A level's entries, each with a delete button. A delete is small and
 *  undone by adding the site again, so nothing asks first. */
export const EditableNetworkEntries = ({
  level,
  entries,
  empty,
}: EditableNetworkEntriesProps) => {
  const remove = useDeleteNetworkEntry(level);
  return (
    <NetworkEntriesTable
      entries={entries}
      empty={empty}
      deletingId={remove.isPending ? (remove.variables?.id ?? null) : null}
      onDelete={(entry) =>
        remove.mutate(entry, {
          onError: (error) => toast.error(networkWriteProblem(error).message),
        })
      }
    />
  );
};
