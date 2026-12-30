// @vitest-environment jsdom
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import type {
  MachineNetwork,
  NetworkEntry,
  OrgNetwork,
} from "@/lib/api/v2-network";

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}));

const api = vi.hoisted(() => ({
  getOrg: vi.fn<() => Promise<OrgNetwork>>(),
  getMachine: vi.fn<(id: string) => Promise<MachineNetwork>>(),
  setOrgMode: vi.fn(),
  setMachineMode: vi.fn(),
  addEntry: vi.fn(),
  removeEntry: vi.fn(),
}));
vi.mock("@/lib/api/v2-network", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api/v2-network")>()),
  ...api,
}));

const {
  useOrgNetwork,
  useAddNetworkEntry,
  useDeleteNetworkEntry,
  useSetOrgNetworkMode,
  useSetMachineNetworkMode,
} = await import("./use-v2-network");
const { V2ApiError } = await import("@/lib/api/v2-client");

const ENTRY: NetworkEntry = {
  id: "e1",
  pattern: "pypi.org",
  kind: "host",
  action: "allow",
  note: null,
  createdAt: "2026-12-30T10:00:00.000Z",
};

const refusal = (status: number) =>
  new V2ApiError({
    status,
    code: null,
    message: "no",
    details: [],
    requestId: "req-1",
  });

const setup = () => {
  const client = new QueryClient({
    defaultOptions: { queries: { retryDelay: 0 } },
  });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
  return { client, wrapper };
};

describe("network writes refresh the list whatever the answer", () => {
  const cases: [
    string,
    (wrapper: ReturnType<typeof setup>["wrapper"]) => () => Promise<unknown>,
  ][] = [
    [
      "a delete answered 404",
      (wrapper) => {
        api.removeEntry.mockRejectedValue(refusal(404));
        const { result } = renderHook(
          () => useDeleteNetworkEntry({ kind: "org" }),
          { wrapper },
        );
        return () => result.current.mutateAsync(ENTRY);
      },
    ],
    [
      "an add answered 409",
      (wrapper) => {
        api.addEntry.mockRejectedValue(refusal(409));
        const { result } = renderHook(
          () => useAddNetworkEntry({ kind: "org" }),
          { wrapper },
        );
        return () =>
          result.current.mutateAsync({
            pattern: "pypi.org",
            action: "allow",
            note: "",
          });
      },
    ],
    [
      "an org mode answered 403",
      (wrapper) => {
        api.setOrgMode.mockRejectedValue(refusal(403));
        const { result } = renderHook(() => useSetOrgNetworkMode(), {
          wrapper,
        });
        return () => result.current.mutateAsync("none");
      },
    ],
    [
      "a machine mode answered 404",
      (wrapper) => {
        api.setMachineMode.mockRejectedValue(refusal(404));
        const { result } = renderHook(() => useSetMachineNetworkMode("m1"), {
          wrapper,
        });
        return () => result.current.mutateAsync("none");
      },
    ],
  ];

  it.each(cases)("%s", async (_, start) => {
    api.getOrg.mockReset();
    api.getOrg.mockResolvedValue({ mode: "all", entries: [ENTRY] });
    const { wrapper } = setup();
    const list = renderHook(() => useOrgNetwork(), { wrapper });
    await waitFor(() => expect(list.result.current.isSuccess).toBe(true));
    expect(api.getOrg).toHaveBeenCalledTimes(1);

    const write = start(wrapper);
    await act(async () => {
      await expect(write()).rejects.toBeInstanceOf(V2ApiError);
    });
    await waitFor(() => expect(api.getOrg).toHaveBeenCalledTimes(2));
  });
});
