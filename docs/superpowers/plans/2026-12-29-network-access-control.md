# Network Access Control Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An org-wide network mode with site exceptions, and per-machine modes and site lists, enforced by the gateway before any tunnel or dial. Hosts the session holds credentials for are always allowed, and named internal addresses can be granted.

**Architecture:** A pure Rust crate `netaccess` owns the grammar and every decision. The gateway loads the policy into the cached `ConnectResponse`, gates CONNECT and plain-HTTP by host, and checks each dialled address (internal grants, address removals) on every dial path. The API stores the policy in three Prisma tables behind `/v2` routes. The dashboard edits it on a Settings tab and on the machine page.

**Tech Stack:** Rust (tokio/hyper/reqwest/sqlx), TypeScript (Hono + zod-openapi, Prisma, Next.js 16, shadcn via `@onecli/ui`), Postgres.

**Spec:** `docs/superpowers/specs/2026-12-29-network-access-control-design.md`

## Global Constraints

- Defaults: org mode `all`, machine mode `inherit`. A missing row means the default. With no rows, behaviour is byte-for-byte upstream.
- Fail closed: a policy load error refuses the CONNECT (502), as other connect-resolution errors do.
- Modes never open internal (restricted) addresses. Only an `allow` entry does. Cloud metadata opens only by an exact-IP entry. The gateway's own stores never open.
- Grammar: exact host, leading `*.suffix` (doesn't match the apex), IP, CIDR. Rejected: a bare `*`, a wildcard elsewhere, and CIDR wider than /8 (v4) or /16 (v6) unless the range is wholly restricted.
- Precedence: machine entry > org entry > machine mode (if not `inherit`) > org mode. A served host (session credential) passes the site check regardless.
- Most specific wins: exact > longer suffix > shorter suffix, IP > longer CIDR > shorter. On a tie, `remove` beats `allow`. Hostname entries decide the site check. Address entries decide at dial time.
- Refusal: HTTP 403, header `x-onecli-policy: network-blocked`, JSON body `{"error":"network_blocked","host":…,"message":…}`.
- Writes are audited (`withAuditTx`) under a new `AUDIT_RESOURCES.NETWORK = "network"`. The audit flush drops gateway caches (a machine write passes `workspaceId: machine.vaultId`).
- All builds and tests run in containers (`rust:1-bookworm`, `node:22-bookworm`). Never run the `onecli` CLI on the host.

## Review Focus

1. **Connection pooling bypass:** a pooled upstream connection must not carry one agent's internal grant to another. Pinned clients are keyed by (skip_verify, host, admitted addrs). Test: Task 4 `pinned_client_key_differs_by_addrs`.
2. **IP-literal hosts:** `https://100.101.102.103/` skips DNS, so both the site check and the address check must see it. Test: Task 1 `ip_literal_host_matches_ip_entry` and Task 4 `ip_literal_internal_granted`.
3. **Case, trailing dot and IPv6 brackets in hosts and patterns** (`NAS.Tail.ts.net.`, `[fd7a::1]`). Tests: Task 1 `normalizes_host_case_dot_brackets`.
4. **A machine session whose machine was deleted mid-cache:** the policy comes from the cache for at most its TTL, then the session is refused upstream as today. No new code. Covered by the existing flush on delete (IDENTITY is in `ONE_VAULT_RESOURCES`).
5. **Upgrade with no rows:** must behave like upstream. Test: Task 3 `no_policy_rows_allows_everything`.

---

### Task 1: `netaccess` crate — grammar and decisions

**Files:**
- Create: `apps/gateway/crates/netaccess/Cargo.toml`, `apps/gateway/crates/netaccess/src/lib.rs`, `src/pattern.rs`, `src/decide.rs`
- Modify: `apps/gateway/Cargo.toml` (add member `crates/netaccess`)

**Interfaces (Produces):**
```rust
pub enum Mode { All, None }                    // serde "all"/"none"
pub enum MachineMode { All, None, Inherit }    // serde "all"/"none"/"inherit"
pub enum Action { Allow, Remove }              // serde "allow"/"remove"
pub enum Pattern { Host(String), Suffix(String), Ip(IpAddr), Cidr { net: IpAddr, prefix: u8 } }
pub struct Entry { pub pattern: Pattern, pub action: Action }
pub struct MachinePolicy { pub mode: MachineMode, pub entries: Vec<Entry> }
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct NetworkPolicy { pub org_mode: Mode /*default All*/, pub org_entries: Vec<Entry>, pub machine: Option<MachinePolicy> }
pub enum Level { Machine, Org }
pub enum Basis { Service, Entry { level: Level, pattern: String, action: Action }, Mode { level: Level } }
pub struct Decision { pub allowed: bool, pub basis: Basis }
pub fn parse_pattern(raw: &str) -> Result<Pattern, PatternError>;
impl Pattern { pub fn canonical(&self) -> String; }
impl NetworkPolicy {
  pub fn is_default(&self) -> bool;                                  // org All, no entries, machine None|Inherit-without-entries
  pub fn site(&self, host: &str, serves_host: bool) -> Decision;     // hostname entries (+ IP entries when host is an IP literal), then modes
  pub fn admits_addr(&self, host: &str, addr: IpAddr, restricted: bool, metadata: bool) -> bool;
}
```
`admits_addr`: (1) the most specific address entry matching `addr`, machine level before org; `remove` → false. (2) If not `restricted` → true. (3) Restricted needs an `allow`. If `metadata`, it must be an `Ip` entry equal to `addr`. Otherwise an address `allow` from step 1, or the hostname `allow` that wins `site()` for `host` (`Basis::Entry` with `Allow`).

- [ ] **Step 1: Write failing table tests in `src/decide.rs` `#[cfg(test)]`**, one row per worked example in the spec table (agents A–D and "any `all` → 10.0.0.5"), plus:
  `suffix_does_not_match_apex`, `longer_suffix_beats_shorter`, `remove_wins_tie`, `machine_entry_beats_org_entry`, `org_entry_beats_machine_mode`, `inherit_uses_org_mode`, `served_host_allowed_under_none`, `ip_literal_host_matches_ip_entry`, `normalizes_host_case_dot_brackets`, `cidr_longer_prefix_beats_shorter`, `metadata_needs_exact_ip` (`169.254.169.254` admitted by `Ip`, not by `169.254.0.0/16`), `mode_all_never_admits_restricted`.
  Pattern tests in `src/pattern.rs`: rejects `*`, `a.*.com`, `0.0.0.0/0`, `10.0.0.0/4` (wider than /8 and not wholly restricted… note `10.0.0.0/8` OK); accepts `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ubuntu.com`, `[fd7a::1]`; canonical form lowercase, no trailing dot, no brackets.
- [ ] **Step 2: Run `cargo test -p netaccess` in the rust container. Expect a compile failure.**
- [ ] **Step 3: Implement the types and functions above.** No dependencies beyond `serde` (workspace). "Wholly restricted" for the CIDR guardrail: the range lies inside 10/8, 172.16/12, 192.168/16, 100.64/10, 127/8, fc00::/7 or fe80::/10.
- [ ] **Step 4: Run the tests. Expect PASS. Also run `cargo clippy -p netaccess -- -D warnings`.**
- [ ] **Step 5: Commit** `feat(gateway): add netaccess crate for network access decisions`

### Task 2: Schema, migration and gateway loader

**Files:**
- Modify: `packages/db/prisma/schema.prisma`: add `OrgNetworkPolicy`, `MachineNetworkPolicy`, `NetworkSiteEntry` as in the spec, with relations on `Organization` and `Identity`.
- Create: `packages/db/prisma/migrations/20261230000000_network_access/migration.sql`. It includes CHECKs (`mode`, `kind`, `action`) and the partial unique index `network_site_entries_org_pattern_key ON (organization_id, pattern) WHERE identity_id IS NULL`, plus a unique index on `(identity_id, pattern) WHERE identity_id IS NOT NULL`.
- Modify: `apps/gateway/crates/db/src/lib.rs` (or a new `db/src/network.rs` re-exported).

**Interfaces:**
- Produces: `pub async fn load_network_policy(pool: &PgPool, org_id: &str, machine_id: Option<&str>) -> anyhow::Result<netaccess::NetworkPolicy>`. Rows whose pattern fails `parse_pattern` make the load fail (fail closed).

- [ ] **Step 1: Write a failing pg test** `load_network_policy_reads_org_and_machine` in the db crate's existing pg-test style (skips without `GATEWAY_TEST_DATABASE_URL`). Insert org mode `none`, org allow `*.ubuntu.com`, machine mode `inherit` + remove `*.facebook.com`, then assert the loaded struct. Add `load_network_policy_defaults_without_rows`.
- [ ] **Step 2: Run it against a disposable Postgres container (migrations applied with the migrations image or `prisma migrate deploy` in the node container). Expect a failure.**
- [ ] **Step 3: Implement it with `sqlx::query_as` runtime strings (as the crate does).**
- [ ] **Step 4: Run it. Expect PASS. Run `pnpm db:generate` in the node container.**
- [ ] **Step 5: Commit** `feat(db): store org and machine network policies`

### Task 3: Gateway site gate (CONNECT and plain HTTP)

**Files:**
- Modify: `apps/gateway/crates/proxy/src/connect.rs` (`ConnectResponse`, `resolve_naming`)
- Modify: `apps/gateway/crates/proxy/src/response.rs` (add `network_blocked`)
- Modify: `apps/gateway/crates/server/src/lib.rs` (`handle_connect` after `connect::resolve`, and `serve_proxied` after its resolve)
- Modify: telemetry `RequestDecision` (add `BlockedByNetworkPolicy { level, entry }`)

**Interfaces:**
- Consumes: Task 1 `NetworkPolicy::site`, Task 2 `load_network_policy`.
- Produces: `ConnectResponse.network: netaccess::NetworkPolicy` (`#[serde(default)]`), `ConnectResponse.serves_host: bool` (`#[serde(default)]`), and `pub fn network_blocked(host: &str, decision: &netaccess::Decision, session_id: Option<&str>) -> Response<…>` in `response.rs`.
- In `resolve_naming`: the machine id is `Starter::Machine { identity_id, .. }`, else `None`. `serves_host = !injection_rules.is_empty() || !app_connections.is_empty() || credential_unavailable.is_some() || llm_key_unread`.

- [ ] **Step 1: Write failing tests.** In `server` tests (the existing connect test harness): `connect_refused_when_org_none`, `connect_allowed_for_served_host_under_none`, `plain_http_refused_when_org_none`, and `no_policy_rows_allows_everything`. Each refusal asserts status 403, header `x-onecli-policy: network-blocked`, and that no upstream stub saw a connection.
- [ ] **Step 2: Run them. Expect FAIL.**
- [ ] **Step 3: Implement it.** Load the policy in `resolve_naming` right after `load_connect_v2`, with `map_err(db_err)`. In `handle_connect`, before the lane split, if `!resp.network.site(&hostname, resp.serves_host).allowed`, record telemetry and return `network_blocked`. Do the same in `serve_proxied`.
- [ ] **Step 4: Run the tests and the full `cargo test --workspace`. Expect PASS. Run clippy with `-D warnings`.**
- [ ] **Step 5: Commit** `feat(gateway): enforce network site policy at CONNECT and plain HTTP`

### Task 4: Dial-time address checks and internal grants

**Files:**
- Modify: `apps/gateway/crates/proxy/src/egress.rs`
- Modify: `apps/gateway/crates/proxy/src/tunnel.rs`, `proxy/src/websocket.rs`, `dbproxy/src/upstream.rs` (pass the policy)
- Modify: `apps/gateway/crates/proxy/src/forward.rs` (choose the shared or pinned client), `server/src/lib.rs` (`build_http_client` gains an optional pin)

**Interfaces:**
- Produces, in `egress.rs`:
  - `pub async fn resolve_for(network: &NetworkPolicy, host: &str, port: u16) -> Result<Vec<SocketAddr>, GuardRefusal>`. An address survives when `classify` lets it through (or the env allowlist admits it) **and** `network.admits_addr(host, ip, restricted, metadata)`. Own stores are always dropped. An IP-literal host is classified directly.
  - `pub async fn connect_tcp_for(network: &NetworkPolicy, host: &str, port: u16) -> anyhow::Result<TcpStream>`, replacing `connect_tcp` at the three call sites.
  - `pub fn needs_pin(network: &NetworkPolicy, addrs: &[SocketAddr]) -> bool`: true when any address is restricted (classified), or the policy has any `Ip`/`Cidr` entry.
- Produces, in the `forward.rs`/`server` client plumbing: `pub fn pinned_client(skip_verify: bool, host: &str, addrs: &[SocketAddr]) -> reqwest::Client` (`resolve_to_addrs`, otherwise identical to `build_http_client`), cached in a `DashMap<(bool, String, Vec<SocketAddr>), reqwest::Client>` capped at 256 entries (clear when full).
- `ProxyContext` or the forward call gets access to the connection's `NetworkPolicy` (thread it from `ConnectResponse` as `policy_rules_v2` is threaded).

- [ ] **Step 1: Write failing tests** in `egress.rs` tests: `granted_ip_admits_tailnet_addr`, `granted_suffix_admits_resolved_private` (using the existing `lookup` test seam), `mode_all_still_refuses_private`, `metadata_requires_exact_ip`, `own_store_never_admitted`, `address_remove_drops_public_addr`, `pinned_client_key_differs_by_addrs`, `ip_literal_internal_granted`. Add a gateway-e2e scenario in `apps/gateway-e2e/tests/network-access.test.ts` with `GATEWAY_ALLOW_PRIVATE_DESTINATIONS: ""`: the loopback stub is refused without a grant and reached with a machine `allow 127.0.0.1` entry, on CONNECT+MITM, the open lane and WebSocket.
- [ ] **Step 2: Run them. Expect FAIL.**
- [ ] **Step 3: Implement it.** In `forward.rs`, replace the `check_url` gate with `resolve_for`. On `Err` → `refuse_destination`. On `Ok(addrs)` with `needs_pin` → send through `pinned_client`. Otherwise use the shared client, which still holds the env-only guard, so a rebind to private fails closed. Keep `check_own_store` and the env-proxy branch as they are; internal grants aren't supported behind an operator env proxy (log once).
- [ ] **Step 4: Run the tests, the `cargo test --workspace` suite and the gateway-e2e suite (containers). Expect PASS. Run clippy.**
- [ ] **Step 5: Commit** `feat(gateway): per-policy internal grants and address checks on every dial`

### Task 5: API routes

**Files:**
- Create: `packages/api/src/services/network-policy-service.ts`, `packages/api/src/lib/openapi/network.ts`, `packages/api/src/validations/network-pattern.ts` (+ tests beside each)
- Modify: `packages/api/src/lib/openapi/app.ts` (`registerNetworkRoutes(app)`), `services/audit-service.ts` (`NETWORK`), `pnpm --filter @onecli/api openapi:write` output

**Interfaces:**
- `parseNetworkPattern(raw: string): { pattern: string; kind: "host"|"suffix"|"ip"|"cidr" }`. It throws `ServiceError("UNPROCESSABLE", …)` for the same set Task 1 rejects. Shared vectors go in `apps/gateway/crates/netaccess/src/pattern_vectors.json`, read by both test suites.
- Routes (org ones: `auth: "user"`, `authOptions: ORG_AUTH`, `role: ORG_RULE_ROLE` as `org-rules.ts`; machine ones: `VAULT_AUTH` + `readableMachine` / `changeableMachine` as `machines.ts`):
  - `GET/PUT /v2/network` → `{ mode, entries: Entry[] }` / body `{ mode }`
  - `POST /v2/network/entries` body `{ pattern, action, note? }` → 201 Entry · `DELETE /v2/network/entries/{id}` → 204
  - `GET /v2/machines/{id}/network` → `{ mode, entries, org: { mode, entries } }` · `PUT` body `{ mode }`
  - `POST /v2/machines/{id}/network/entries` · `DELETE /v2/machines/{id}/network/entries/{entryId}`
  - `Entry = { id, pattern, kind, action, note, createdAt }`. A duplicate pattern at the same level → 409 `pattern_taken`.
- Audit: `resource: NETWORK`, actions CREATE/UPDATE/DELETE, metadata `{ level, identityId?, pattern?, action?, mode? }`. Machine writes set `workspaceId: machine.vaultId`.

- [ ] **Step 1: Write failing tests:** `network-pattern.test.ts` (vector file), `network.pg.test.ts` (each route's happy path, 422 on `*`, 409 duplicate, 404 for another org's machine, an audit row written per write, a machine auth key refused).
- [ ] **Step 2: Run them (node container, Postgres container). Expect FAIL.**
- [ ] **Step 3: Implement the service and routes.**
- [ ] **Step 4: Run them and `pnpm --filter @onecli/api check-types lint`. Expect PASS.**
- [ ] **Step 5: Commit** `feat(api): v2 routes for org and machine network policy`

(The spec's `/v2/network/check` dry run is deferred to the follow-up list; the dashboard doesn't need it to work.)

### Task 6: Dashboard

**Files:**
- Create: `apps/web/src/lib/api/v2-network.ts`, `apps/web/src/lib/screens/network/` (`network-mode-select.tsx`, `network-entries-table.tsx`, `add-network-entry-form.tsx`, `org-network-page.tsx`, `index.ts`), `apps/web/src/app/(dashboard)/o/[orgId]/settings/(tabs)/network/page.tsx` (+ `loading.tsx`), `apps/web/src/app/(dashboard)/o/[orgId]/v/[vaultId]/access/machines/[machineId]/_components/machine-network.tsx`
- Modify: `lib/screens/settings/settings-pages.ts` (`{ page: "settings/network", title: "Network", adminOnly: true }` after Rules), `ScreenPage` union in `lib/navigation`, `machine-screen.tsx` (render `<MachineNetwork …/>`)

**Interfaces:** consumes the Task 5 routes. The mode select offers All/None for the org, and All/None/"Use org default (currently X)" for a machine. The entries table shows pattern, Allow/Remove, note and delete. The add form validates with the same grammar (call the API and surface its 422 message). The machine section shows org entries read-only below its own.

- [ ] **Step 1: Write failing component tests** with the repo's existing vitest/testing-library setup: `org-network-page.test.tsx` (renders mode and entries from a mocked client; adding posts `{pattern, action}`), `machine-network.test.tsx` (shows the inherited org mode text; switching to None calls PUT).
- [ ] **Step 2: Run them. Expect FAIL.**
- [ ] **Step 3: Implement it** with `@onecli/ui` components only, one component per file, and button loading states per CLAUDE.md.
- [ ] **Step 4: Run them, plus `pnpm --filter web check-types lint test`. Expect PASS.**
- [ ] **Step 5: Commit** `feat(web): network access settings for the org and machines`

### Task 7: Local verification and docs

**Files:**
- Create: `docs/network-access.md` (the model, the grammar, precedence, the deployment notes on the sandbox firewall and tailnet DNS)
- Modify: `docker/docker-compose.yml`: no change. Local testing uses a compose override in `~/onecli-local` that builds the branch's images.

- [ ] **Step 1: Build the gateway, API, web and migrations images from the branch (`docker/docker-compose.build.yml`), and bring up the local stack with them.**
- [ ] **Step 2: In the dashboard: set org None, allow `*.ubuntu.com`, then create a machine with an auth key. In a throwaway container (no host mounts) with the session's proxy env: `curl https://archive.ubuntu.com` works, `curl https://pypi.org` gets 403 `network-blocked`, and a tailnet IP is refused until a machine `allow` entry for it is added.**
- [ ] **Step 3: Commit the docs** `docs: network access control`

## Follow-ups (not in this plan)

- `/v2/network/check` dry run and the "Check a host" box.
- Re-checking open tunnels and WebSockets when the policy changes.
- Activity UI text for the new decision (telemetry already records it).
