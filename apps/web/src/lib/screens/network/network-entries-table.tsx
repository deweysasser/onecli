"use client";

import { Ban, Check, Trash2 } from "lucide-react";
import { Badge } from "@onecli/ui/components/badge";
import { Button } from "@onecli/ui/components/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@onecli/ui/components/table";
import type { NetworkEntry } from "@/lib/api/v2-network";
import { ACTION_LABEL } from "./network-words";

export interface NetworkEntriesTableProps {
  entries: NetworkEntry[];
  /** Left out: read-only, no delete buttons. */
  onDelete?: (entry: NetworkEntry) => void;
  /** The entry whose delete is on its way. */
  deletingId?: string | null;
  /** Shown in place of the table when there are no entries. */
  empty: string;
}

/** One level's site entries, oldest first, as the API orders them. */
export const NetworkEntriesTable = ({
  entries,
  onDelete,
  deletingId = null,
  empty,
}: NetworkEntriesTableProps) => {
  if (entries.length === 0)
    return (
      <p className="bg-card text-muted-foreground rounded-lg border p-4 text-sm">
        {empty}
      </p>
    );
  return (
    <div className="bg-card rounded-lg border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="pl-4">Site</TableHead>
            <TableHead>Does</TableHead>
            <TableHead>Note</TableHead>
            {onDelete ? (
              <TableHead className="w-12 pr-4">
                <span className="sr-only">Actions</span>
              </TableHead>
            ) : null}
          </TableRow>
        </TableHeader>
        <TableBody>
          {entries.map((entry) => {
            const deleting = deletingId === entry.id;
            return (
              <TableRow key={entry.id}>
                <TableCell className="max-w-72 pl-4">
                  <span
                    className="block truncate font-mono text-sm"
                    title={entry.pattern}
                  >
                    {entry.pattern}
                  </span>
                </TableCell>
                <TableCell>
                  <Badge variant={entry.action === "allow" ? "allow" : "never"}>
                    {entry.action === "allow" ? (
                      <Check aria-hidden="true" />
                    ) : (
                      <Ban aria-hidden="true" />
                    )}
                    {ACTION_LABEL[entry.action]}
                  </Badge>
                </TableCell>
                <TableCell className="text-muted-foreground max-w-72 truncate text-sm">
                  {entry.note ?? ""}
                </TableCell>
                {onDelete ? (
                  <TableCell className="pr-4 text-right">
                    <Button
                      variant="ghost"
                      size="icon-xs"
                      aria-label={
                        deleting
                          ? `Deleting ${entry.pattern}…`
                          : `Delete ${entry.pattern}`
                      }
                      loading={deleting}
                      disabled={deletingId !== null}
                      onClick={() => onDelete(entry)}
                    >
                      {deleting ? null : <Trash2 aria-hidden="true" />}
                    </Button>
                  </TableCell>
                ) : null}
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
};
