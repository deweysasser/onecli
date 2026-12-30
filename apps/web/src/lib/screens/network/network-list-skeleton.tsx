import { Skeleton } from "@onecli/ui/components/skeleton";

const ROWS = [0, 1, 2];

/** The network tab's body while it loads: the mode's cards, then rows. */
export const NetworkListSkeleton = () => (
  <div aria-hidden="true" className="flex flex-col gap-6">
    <div className="grid gap-2 sm:grid-flow-col sm:auto-cols-fr">
      <Skeleton className="h-16 w-full" />
      <Skeleton className="h-16 w-full" />
    </div>
    <div className="flex flex-col gap-2">
      {ROWS.map((row) => (
        <Skeleton key={row} className="h-12 w-full" />
      ))}
    </div>
  </div>
);
