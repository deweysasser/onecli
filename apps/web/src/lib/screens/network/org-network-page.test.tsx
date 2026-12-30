// @vitest-environment jsdom
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { NetworkEntry, OrgNetwork } from "@/lib/api/v2-network";

const api = vi.hoisted(() => ({
  getOrg: vi.fn(),
  setOrgMode: vi.fn(),
  addEntry: vi.fn(),
  removeEntry: vi.fn(),
}));
vi.mock("@/lib/api/v2-network", async (real) => ({
  ...(await real<typeof import("@/lib/api/v2-network")>()),
  ...api,
}));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const { OrgNetworkPage } = await import("./org-network-page");
const { V2ApiError } = await import("@/lib/api/v2-client");

const entry = (over: Partial<NetworkEntry> = {}): NetworkEntry => ({
  id: "e1",
  pattern: "*.ubuntu.com",
  kind: "suffix",
  action: "allow",
  note: "apt mirrors",
  createdAt: "2026-12-01T00:00:00.000Z",
  ...over,
});

const show = (network: OrgNetwork | Error) => {
  if (network instanceof Error) api.getOrg.mockRejectedValue(network);
  else api.getOrg.mockResolvedValue(network);
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={client}>
      <OrgNetworkPage />
    </QueryClientProvider>,
  );
};

beforeAll(() => {
  Element.prototype.hasPointerCapture ??= () => false;
  Element.prototype.scrollIntoView ??= () => {};
});

afterEach(() => {
  vi.clearAllMocks();
});

describe("Settings > Network", () => {
  it("shows the mode and the entries", async () => {
    show({
      mode: "none",
      entries: [
        entry(),
        entry({
          id: "e2",
          pattern: "evil.example.com",
          kind: "host",
          action: "remove",
          note: null,
        }),
      ],
    });
    const mode = await screen.findByRole("radiogroup", {
      name: "Default network access",
    });
    expect(
      within(mode).getByRole("radio", { name: "No access" }),
    ).toBeChecked();
    expect(
      within(mode).getByRole("radio", { name: "All access" }),
    ).not.toBeChecked();
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).getByText("*.ubuntu.com")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("Allow")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("apt mirrors")).toBeInTheDocument();
    expect(within(rows[1]!).getByText("evil.example.com")).toBeInTheDocument();
    expect(within(rows[1]!).getByText("Remove")).toBeInTheDocument();
  });

  it("adds an entry with its pattern and action", async () => {
    show({ mode: "all", entries: [] });
    api.addEntry.mockResolvedValue(entry({ pattern: "archive.ubuntu.com" }));
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Site"), "archive.ubuntu.com");
    await user.click(screen.getByRole("button", { name: "Add site" }));
    await waitFor(() =>
      expect(api.addEntry).toHaveBeenCalledWith(
        { kind: "org" },
        { pattern: "archive.ubuntu.com", action: "allow" },
      ),
    );
    await waitFor(() => expect(screen.getByLabelText("Site")).toHaveValue(""));
  });

  it("adds a Remove entry with its note", async () => {
    show({ mode: "all", entries: [] });
    api.addEntry.mockResolvedValue(entry({ action: "remove" }));
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Site"), "*.example.com");
    await user.click(screen.getByRole("radio", { name: "Remove" }));
    await user.type(screen.getByLabelText(/Note/), "no");
    await user.click(screen.getByRole("button", { name: "Add site" }));
    await waitFor(() =>
      expect(api.addEntry).toHaveBeenCalledWith(
        { kind: "org" },
        { pattern: "*.example.com", action: "remove", note: "no" },
      ),
    );
  });

  it("shows the API's words when it refuses a pattern", async () => {
    show({ mode: "all", entries: [] });
    api.addEntry.mockRejectedValue(
      new V2ApiError({
        status: 422,
        code: "validation_failed",
        message: "*.com is too wide.",
        details: [
          { field: "pattern", issue: "invalid_pattern", message: "too wide" },
        ],
        requestId: "req-1",
      }),
    );
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Site"), "*.com");
    await user.click(screen.getByRole("button", { name: "Add site" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "*.com is too wide.",
    );
    // What was typed stays, to be fixed.
    expect(screen.getByLabelText("Site")).toHaveValue("*.com");
  });

  it("switches the mode", async () => {
    show({ mode: "all", entries: [] });
    api.setOrgMode.mockResolvedValue({ mode: "none", entries: [] });
    const user = userEvent.setup();
    await user.click(await screen.findByRole("radio", { name: "No access" }));
    await waitFor(() => expect(api.setOrgMode).toHaveBeenCalledWith("none"));
  });

  it("deletes an entry", async () => {
    show({ mode: "all", entries: [entry()] });
    api.removeEntry.mockResolvedValue(undefined);
    const user = userEvent.setup();
    await user.click(
      await screen.findByRole("button", { name: "Delete *.ubuntu.com" }),
    );
    await waitFor(() =>
      expect(api.removeEntry).toHaveBeenCalledWith({ kind: "org" }, "e1"),
    );
  });

  it("is not found for a member", async () => {
    show(
      new V2ApiError({
        status: 403,
        code: "forbidden",
        message: "No.",
        details: [],
        requestId: "req-1",
      }),
    );
    expect(
      await screen.findByRole("heading", { name: "Not found" }),
    ).toBeInTheDocument();
  });
});
