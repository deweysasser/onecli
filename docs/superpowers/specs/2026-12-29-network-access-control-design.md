# Network access control: org and machine allow lists

Status: draft for approval · 2026-12-29 · branch `feat/network-access` (off `upstream/main` @ `dfe3aa84`)

## Intent

The OneCLI gateway today is an open proxy for any agent holding a session token: every public host is reachable, and the only egress restriction is the install-wide private-address guard. Upstream's policy engine cannot close this. Its Default Rule Block applies only to credentialed, non-LLM traffic (`enforce_deny = has_injections && !is_llm_host`), so an uncredentialed public host is always allowed.

The operator (one admin, who owns every agent) wants to decide what each agent can reach on the network:

- across the organization, as a default and a short list of exceptions ("no access, except Ubuntu and Windows updates");
- per agent, where an agent is a long-running **machine** identity;
- without maintaining host lists for the services an agent holds credentials for, because those are always reachable;
- including selected **internal** destinations (LAN, tailnet) that the private-address guard refuses today.

## Goals

1. **Org network policy.** A mode, `all` or `none`, plus an org site list. Each entry `allow`s or `remove`s one site.
2. **Machine network policy.** A mode, `all`, `none` or `inherit` (use the org mode), plus a machine site list of `allow` and `remove` entries.
3. **Services are always reachable.** A host the session holds a usable credential for (a secret's host pattern or an app connection's hosts) passes the network gate with no entry.
4. **Selective internal access.** An `allow` entry can open a private, loopback, CGNAT (tailnet `100.64.0.0/10`) or ULA (`fd7a:115c:a1e0::/48`) destination. Nothing else opens one.
5. **Refuse before anything is opened.** A refused destination gets a readable 403 before any tunnel opens or any upstream byte is sent, on every lane.
6. Settings can be managed in the dashboard and the API. Changes reach the gateway within seconds and are audited.

## Non-goals

- Per-person credential delegation, OAuth connect links included. That's a separate design; this one must not preclude it.
- A CLI for these settings. `onecli-cli` is a separate repository. The API is enough to script against.
- Egress that doesn't go through the gateway (raw sockets, UDP, ignoring `HTTPS_PROXY`). Blocking that is the sandbox firewall's job; see the deployment notes.
- Rewriting upstream's Rules engine. Rules keep working unchanged on traffic the gate lets through.
- Per-session network settings. Sessions are per run, and settings live on the durable machine.

## Anti-goals (failure even if it works)

- **Failing open.** If the gateway can't load or evaluate the network policy, it refuses the connection.
- **"All access" reaching internal addresses.** Internal destinations open only through an entry that names them.
- **Breaking the DNS-rebinding protection.** The private-address decision stays on the address actually dialled, not on the name the agent sent.
- **Opening the gateway's own data stores.** Its Postgres and Redis stay unreachable whatever the entries say. Cloud metadata opens only by exact IP, as upstream has it now.
- **Changing upstream behaviour for installs that don't use this.** A new or upgraded org starts in `all`, and machines start in `inherit`. The gateway then behaves exactly as upstream does.
- **Rebase pain.** Keep the change out of the policy-engine crate and the Rules code as far as possible.

## Concepts

| Term | Upstream entity | Notes |
|---|---|---|
| Org | `Organization` | One per self-host install in practice. |
| Agent / machine | `Identity` with `vaultId` set (a "machine") | Durable. Holds auth keys that only start sessions. Lives in one vault. |
| Session | `AgentSession` | One run. Records `startedByIdentityId`. The gateway's session lookup already returns `identity_id` and `identity_is_machine` (`apps/gateway/crates/db/src/lib.rs`, `session_lookup_sql!`). |
| Service | `Secret` / `AppConnection` (via `AgentSessionAccess`) | The credentials one session holds. |

A session **not** started by a machine (dashboard, managing key, a person's device, MCP) gets the org policy only.

## Site entries

One grammar for both lists. It matches what `GATEWAY_ALLOW_PRIVATE_DESTINATIONS` accepts, so `egress.rs` parsing can be reused:

| Form | Example | Matches |
|---|---|---|
| Exact host | `archive.ubuntu.com` | that name, case-insensitive, trailing dot ignored |
| Suffix | `*.ubuntu.com` | any name ending `.ubuntu.com` at a label boundary; **not** `ubuntu.com` itself (add it separately) |
| IP | `100.101.102.103`, `fd7a:115c:a1e0::1` | that address |
| CIDR | `100.64.0.0/10` | addresses in the range |

Each entry has an `action` (`allow` or `remove`) and an optional `note`.

- Hostname entries match the **name the agent asked for** (the CONNECT authority, or the absolute-URI host on the plain-HTTP lane).
- IP and CIDR entries match the **resolved address being dialled**, and also an IP-literal host.

Ports are not part of an entry; any port matches. Rejected at write time:
- a bare `*`, which is what modes are for;
- a suffix wildcard anywhere but the leading label;
- a CIDR wider than /8 for IPv4 or /16 for IPv6, unless it's an internal range. That's a guardrail against an entry quietly meaning "everything".

## Decision

For one connection attempt: the session, its machine (if any), the requested host `H`, and the candidate resolved addresses `A`.

**Step 1. Service.** If the session holds a usable credential whose host matches `H`, the **site** check passes. This is the same `has_credentials` / injection-resolution answer the gateway already computes at CONNECT. Step 3 still applies.

**Step 2. Site check**, per level, machine first, then org. At a level, take the most specific entry matching `H` (name) and the most specific entry matching the address (`A`, or an IP-literal `H`) together:
- either is a `remove`: refuse;
- else either is an `allow`: admit (Step 3 still applies);
- else (no match at this level): try the next level.

With no matching entry at either level: the machine mode, if not `inherit`; then the org mode. `all` passes, `none` refuses.

A machine entry therefore beats any org entry, of either kind: machine `allow nas.corp.example` (resolving to `10.1.2.3`) beats org `remove 10.0.0.0/8`. (Decided by Dewey, 2026-12-30.)

**Step 3. Internal floor.** For each resolved address the guard classifies as restricted (private, loopback, CGNAT, ULA, link-local…), the dial is admitted only if one of these holds:
- the install-wide env allowlist admits it (unchanged upstream behaviour), or
- an `allow` entry admits it: an IP or CIDR entry containing the address, or a hostname entry matching `H`. That entry must come from the winning level: no more specific `remove` may match `H` or the address.

Cloud-metadata addresses are admitted only by an IP entry naming exactly that address. The gateway's own stores are never admitted. Addresses that fail are dropped, as `GuardedResolver` and `connect_tcp` do today. If none survive, the result is a refusal.

**Most specific** means:
- exact host beats suffix;
- a longer suffix beats a shorter one;
- a longer CIDR prefix beats a shorter one;
- an IP beats any CIDR;
- hostname and address entries are ranked separately; the winners of one level are judged together (a `remove` among them wins), and a level with any match decides before the next.

**Worked examples.** Org `none` + allow `*.ubuntu.com`, `*.windowsupdate.com`.

| Agent | Machine | Request | Result |
|---|---|---|---|
| A | `inherit`, no entries | `archive.ubuntu.com` | allow (org entry) |
| A | | `pypi.org` | refuse (org `none`) |
| A | holds a GitHub credential | `api.github.com` | allow (service) |
| B | `all` + remove `*.facebook.com` | `pypi.org` | allow (machine mode) |
| B | | `www.facebook.com` | refuse (machine entry) |
| C | `none` + allow `100.101.102.103` | `100.101.102.103` (tailnet) | allow (machine entry; internal admitted by IP) |
| C | | `nas.tail1234.ts.net` → `100.101.102.103` | refuse at site check (no hostname entry, mode `none`) |
| D | `none` + allow `*.tail1234.ts.net` | `nas.tail1234.ts.net` → `100.101.102.103` | allow (hostname entry admits the internal address) |
| D | | `evil.tail1234.ts.net` → `169.254.169.254` | refuse (metadata needs an exact-IP entry) |
| any | `all` | `10.0.0.5` | refuse (internal floor; `all` never opens internal) |

## Where it's enforced

Every lane that dials on an agent's behalf. The gate runs before the existing Rules evaluation:

| Lane | Code | Check point |
|---|---|---|
| CONNECT (MITM and open) | `server/src/lib.rs` `handle_connect` | Site check before the `200 Connection Established`. Refused: a 403 with `x-onecli-policy: network-blocked` and an agent-readable body, and no tunnel. |
| MITM requests inside a tunnel | `proxy/src/forward.rs` | Internal floor at dial time. HTTP is sent through a shared `reqwest` client whose `GuardedResolver` reads the process-wide env policy. **Hard part:** per-connection internal grants must reach that resolver without opening a DNS-rebinding window. Builder's choice, constrained by the anti-goals: a request-scoped grant the resolver reads (task-local or a request extension), or a per-policy client pool. |
| Plain-HTTP forward proxy | `server/src/lib.rs` `handle_http_proxy` → `forward.rs` | Site check on the absolute-URI host before forwarding. Internal floor as above. |
| Open tunnel lane | `proxy/src/tunnel.rs` → `egress::connect_tcp` | Refused outright whenever the org or the session's machine has a non-default policy: it relays raw bytes, so an agent could CONNECT to an allowed name and send another SNI or `Host`, and it is not re-checked on change. With no policy it works as upstream. (Decided by Dewey, 2026-12-30.) |
| WebSocket | `proxy/src/websocket.rs` → `egress::connect_tcp` | Same. |
| Database sessions | `dbproxy/src/upstream.rs` → `egress::connect_tcp` | Same. |

The MITM lane must not let a request inside a tunnel reach a different host from the one the CONNECT was checked for. Verify that the forward target is always the CONNECT authority and never the inner `Host` header; if it isn't, check per request.

A blocked attempt is recorded through the existing telemetry hooks as the existing `Blocked` decision with a rule name starting `Network: ` that names the deciding level and entry or default. Activity shows it as blocked under that name. No new telemetry variant.

## Data model (Prisma)

```prisma
model OrgNetworkPolicy {
  organizationId String   @id @map("organization_id")
  mode           String   @default("all")   // "all" | "none" (CHECK)
  updatedAt      DateTime @updatedAt @map("updated_at")
  organization   Organization @relation(...)
  @@map("org_network_policies")
}

model MachineNetworkPolicy {
  identityId     String   @id @map("identity_id")
  organizationId String   @map("organization_id")
  mode           String   @default("inherit") // "all" | "none" | "inherit" (CHECK)
  updatedAt      DateTime @updatedAt @map("updated_at")
  identity       Identity @relation(..., onDelete: Cascade)  // machine identities only (vaultId not null), enforced in the service layer
  @@map("machine_network_policies")
}

model NetworkSiteEntry {
  id             String   @id @default(uuid())
  organizationId String   @map("organization_id")
  identityId     String?  @map("identity_id")   // null = org list
  pattern        String                          // normalized form
  kind           String                          // "host" | "suffix" | "ip" | "cidr" (CHECK)
  action         String                          // "allow" | "remove" (CHECK)
  note           String?
  createdByUserId String? @map("created_by_user_id")
  createdAt      DateTime @default(now()) @map("created_at")
  @@unique([organizationId, identityId, pattern])
  @@index([organizationId, identityId])
  @@map("network_site_entries")
}
```

A missing policy row means the default (`all` for an org, `inherit` for a machine). No backfill is needed, and upgrades keep upstream behaviour. Deleting a machine deletes its policy and entries. The unique index treats `identityId = NULL` as distinct in Postgres, so the org list needs a partial unique index on `(organization_id, pattern) WHERE identity_id IS NULL`.

## API (`/v2`, OpenAPI-registered like the existing v2 routes)

| Call | What it does |
|---|---|
| `GET /v2/network` | Org mode and org entries |
| `PUT /v2/network` | Set org mode |
| `POST /v2/network/entries` · `DELETE /v2/network/entries/{id}` | Org entries |
| `GET /v2/machines/{id}/network` | Machine mode, machine entries, and the org settings it inherits |
| `PUT /v2/machines/{id}/network` | Set machine mode |
| `POST /v2/machines/{id}/network/entries` · `DELETE …/{entryId}` | Machine entries |
| `POST /v2/network/check` | **Follow-up, not built.** Dry run: `{ machineId?, sessionId?, host }` gives the decision, the winning level and entry, and whether the internal floor applies. Doesn't resolve DNS unless asked (`resolve: true`). |

- **Permissions:** org admin, or a managing key with `manage`. Machine auth keys and session tokens are refused.
- **Validation:** Zod at the edge, plus the grammar rules above, normalized before storage.
- **Audit:** every write goes through `withAudit`, with a new `AUDIT_SERVICES.NETWORK`. Metadata carries the level, machine id, pattern, action and mode, and nothing secret.
- **Paths as built:** the org calls live at `/v2/org/network` (beside `/v2/org/rules`), not `/v2/network`. Machine writes are for org admins only, not vault managers.
- **Flush:** every write asks the gateway to drop the org's cached connect resolution (`gateway-invalidate.ts` → `drop_connect_cache`), so a change applies to the next connection. Already-open tunnels keep going until they close; see below.

## Gateway loading

The network policy is loaded with the rest of the connect resolution (`connect::resolve`) and cached with it under the same key and TTL, so the hot path doesn't query again.

- **Fail closed:** if the load fails, the CONNECT is refused with a 502, as an internal error is today.
- **Open connections:** open WebSockets are re-checked when the policy changes (hooked into upstream's flush re-check). Inside an MITM tunnel the site gate is re-read per request. The open lane is not used under a policy (above), so it needs no re-check.

## Dashboard

- **Settings → Network** (org): an All / None toggle with a one-line explanation, then a table of site entries (pattern, allow/remove, note, delete) and an add form that validates as you type. A "Check a host" box is a follow-up (the dry run is not built).
- **Vault → Access → Machine page → Network section**: an All / None / Use org default selector (showing what the org default currently is), the machine's entries with the same table, the org entries shown read-only underneath. ("Check a host": follow-up.)
- Activity rows for network refusals, with the reason.

Use existing `@onecli/ui` components only. Follow the repo's component and file conventions.

## Deployment notes (documented, not built)

- **Enforcement still needs a sandbox firewall:** an agent's container must be able to reach only the gateway, for example a Docker `internal: true` network shared with the gateway, or `DOCKER-USER` rules.
- **Behind an operator env proxy** (`HTTPS_PROXY` on the gateway): the proxy resolves names, so on the HTTP and MITM lanes internal grants do not apply and address `remove` entries are not enforced for requests by host name. Name entries and modes still apply.
- **Tailnet:** the gateway container reaches `100.64.0.0/10` through the host's Tailscale routes, so `tailscaled` must run on the host. MagicDNS names (`*.ts.net`) resolve inside the gateway container only if its compose service sets `dns: [100.100.100.100]` (plus a fallback). Otherwise grant by IP.

## Testing

- **Rust unit tests:** the decision function as a pure function over (entries, modes, service match, host, addresses), as a table test covering every worked example above plus the specificity and tie rules.
- **Egress:** grants admit exactly the named internal addresses. Metadata needs an exact IP. Own stores are never admitted. The env allowlist is unchanged.
- **gateway-e2e** (the existing vitest harness): org `none` + allow; a machine override in each direction; a service host auto-allowed; refusal on CONNECT, plain HTTP, WebSocket and the open lane; a tailnet-style private address admitted by an IP entry (the stub on loopback stands in for it). Also a no-config install behaving exactly as upstream does.
- **API:** validation (bad patterns, bare `*`, wide CIDRs, numeric host spellings), permissions (machine keys refused, vault managers and members refused on writes), audit rows written, flush called by scope, the per-level cap and deletes under concurrency.
- **Telemetry:** a refusal is recorded as `Blocked` with a `Network: …` rule name.

## Approaches considered

- **A. A dedicated network-access layer (chosen).** New tables and a gate at CONNECT and dial time, ahead of the Rules engine. It gives exactly the "most specific wins, service hosts always allowed" semantics and keeps the fork out of upstream's most heavily changed code. Cost: a second policy surface beside Rules, and a new Activity reason.
- **B. Encode it in upstream's v2 Rules engine.** One engine and the existing Rules UI. But the engine combines levels as "strictest wins", which contradicts most-specific-wins. Moving the default-deny carve-out changes behaviour for credentialed requests, and rebases on that engine would be painful.
- **C. An external egress proxy per agent** (a Squid sidecar, say). It can't see which services a session holds, so services couldn't be allowed automatically. Dropped.

## Decided by Dewey

- Org mode `all`/`none` plus org site exceptions; machine mode `all`/`none`/`inherit` plus machine site grants and removals.
- Any service the agent holds is automatically allowed.
- Internal addresses are denied by default and grantable selectively, the tailnet included.
- An agent is a long-running identity: upstream's machine.
- Approach A.

## Calls made in this doc (check these)

- **Precedence is per level:** at each level (machine, then org) the most specific matching name entry and address entry are taken together; a `remove` there refuses, an `allow` there admits (an internal address still needs a naming allow, metadata an exact IP); otherwise fall to the next level, then the machine mode, then the org mode. So machine `allow nas.corp.example` beats org `remove 10.0.0.0/8`, and an org exception still reaches an agent whose mode is `none`, unless that machine removes it.
- **A service host passes the site check even if an entry removes it.** To cut a service, take it out of the session or vault. Any secret counts (decided by Dewey): whoever can write a secret in a vault can open that secret's host (exact or `*.domain`) for sessions holding it, even under org `none`. The internal floor still applies.
- **The open lane is refused under any non-default policy** (org or machine); agents use the inspected lane.
- **Cloud metadata** includes Alibaba `100.100.100.200` and Oracle `192.0.0.192` (exact-IP only), so a tailnet range grant does not open them.
- `all` never opens internal destinations, and a service host that resolves internal still needs an internal grant.
- A suffix entry doesn't match the apex. Entries ignore ports.
- Defaults are org `all` and machine `inherit`, so upgrades behave exactly as upstream does.
- Sessions not started by a machine get the org policy only.
- Re-checking open tunnels on change: in scope if cheap, otherwise a follow-up.

## Left to the builder

- How per-connection internal grants reach `GuardedResolver` and `connect_tcp` (see the anti-goals).
- Exact response body wording and header values, the telemetry field layout, and the migration file naming.
- Whether the dry-run endpoint shares the gateway's decision code (preferred: expose it on the gateway's internal port and have the API call it) or ports it to TypeScript with a shared vector file, as `source_ref_vectors.json` does.
