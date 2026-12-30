import { SettingsTabSkeleton } from "@/lib/screens/settings/settings-tab-skeleton";
import { NetworkListSkeleton } from "./network-list-skeleton";
import { NETWORK_LINE } from "./network-words";

/** Settings > Network while it loads: its line, then its body. */
export const OrgNetworkSkeleton = () => (
  <SettingsTabSkeleton label="Loading network access" line={NETWORK_LINE}>
    <NetworkListSkeleton />
  </SettingsTabSkeleton>
);
