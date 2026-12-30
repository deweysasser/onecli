import type { Metadata } from "next";
import { OrgNetworkPage } from "@/lib/screens/network/org-network-page";

export const metadata: Metadata = { title: "Network access" };

/** Settings > Network, on `/v2/org/network`. */
export default function NetworkPage() {
  return <OrgNetworkPage />;
}
