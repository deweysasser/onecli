// @vitest-environment jsdom
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { MachineNetwork, NetworkEntry } from "@/lib/api/v2-network";

const api = vi.hoisted(() => ({
  getMachine: vi.fn(),
  setMachineMode: vi.fn(),
  addEntry: vi.fn(),
  removeEntry: vi.fn(),
}));
vi.mock("@/lib/api/v2-network", async (real) => ({
  ...(await real<typeof import("@/lib/api/v2-network")>()),
  ...api,
}));
// The viewer's role in the organization, as `/v2/me` names it.
const me = vi.hoisted(() => ({ role: "admin" }));
vi.mock("@/hooks/use-me", () => ({
  useMe: () => ({ data: { organizations: [{ id: "o1", role: me.role }] } }),
}));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const { MachineNetwork: MachineNetworkSection } =
  await import("./machine-network");

const entry = (over: Partial<NetworkEntry> = {}): NetworkEntry => ({
  id: "e1",
  pattern: "archive.ubuntu.com",
  kind: "host",
  action: "allow",
  note: null,
  createdAt: "2026-12-01T00:00:00.000Z",
  ...over,
});

const network = (over: Partial<MachineNetwork> = {}): MachineNetwork => ({
  mode: "inherit",
  entries: [entry()],
  org: {
    mode: "all",
    entries: [entry({ id: "o1", pattern: "*.evil.example", action: "remove" })],
  },
  ...over,
});

const show = (answer: MachineNetwork) => {
  api.getMachine.mockResolvedValue(answer);
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MachineNetworkSection orgId="o1" machine={{ id: "m1" }} />
    </QueryClientProvider>,
  );
};

beforeAll(() => {
  Element.prototype.hasPointerCapture ??= () => false;
  Element.prototype.scrollIntoView ??= () => {};
});

afterEach(() => {
  vi.clearAllMocks();
  me.role = "admin";
});

describe("a machine's network access", () => {
  it("names the organization's mode it inherits", async () => {
    show(network());
    const inherit = await screen.findByRole("radio", {
      name: "Use org default (currently All access)",
    });
    expect(inherit).toBeChecked();
    expect(api.getMachine).toHaveBeenCalledWith("m1");
  });

  it("shows its own entries and the organization's", async () => {
    show(network());
    expect(await screen.findByText("archive.ubuntu.com")).toBeInTheDocument();
    expect(screen.getByText("From the organization")).toBeInTheDocument();
    expect(screen.getByText("*.evil.example")).toBeInTheDocument();
    // The organization's entries are read-only here.
    expect(
      screen.queryByRole("button", { name: "Delete *.evil.example" }),
    ).toBeNull();
    expect(
      screen.getByRole("button", { name: "Delete archive.ubuntu.com" }),
    ).toBeInTheDocument();
  });

  it("switches to No access", async () => {
    show(network());
    api.setMachineMode.mockResolvedValue(network({ mode: "none" }));
    const user = userEvent.setup();
    await user.click(await screen.findByRole("radio", { name: "No access" }));
    await waitFor(() =>
      expect(api.setMachineMode).toHaveBeenCalledWith("m1", "none"),
    );
  });

  it("adds an entry for the machine", async () => {
    show(network());
    api.addEntry.mockResolvedValue(entry({ id: "e2", pattern: "10.0.0.5" }));
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Site"), "10.0.0.5");
    await user.click(screen.getByRole("button", { name: "Add site" }));
    await waitFor(() =>
      expect(api.addEntry).toHaveBeenCalledWith(
        { kind: "machine", machineId: "m1" },
        { pattern: "10.0.0.5", action: "allow" },
      ),
    );
  });

  it("is read-only for a viewer who is not an organization admin", async () => {
    me.role = "member";
    show(network());
    const mode = await screen.findByRole("radiogroup", {
      name: "This machine's network access",
    });
    for (const radio of within(mode).getAllByRole("radio"))
      expect(radio).toBeDisabled();
    expect(
      screen.getByText("Only organization admins change network access."),
    ).toBeInTheDocument();
    expect(screen.getByText("archive.ubuntu.com")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Delete / })).toBeNull();
    expect(screen.queryByRole("button", { name: "Add site" })).toBeNull();
    expect(screen.queryByLabelText("Site")).toBeNull();
  });

  it("lets an owner change it", async () => {
    me.role = "owner";
    show(network());
    expect(
      await screen.findByRole("button", { name: "Add site" }),
    ).toBeInTheDocument();
  });
});
