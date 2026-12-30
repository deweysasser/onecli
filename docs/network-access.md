# Network access control

The gateway can limit which sites an agent session reaches through it. An
organization sets a default and site exceptions, and each machine identity
(a long-running agent: a CI job, a server, a sandbox) can override both.

Nothing changes for an organization that never sets a policy: everything
public stays reachable, as before.

## The model

**Organization**

- **Mode:** *All access* (default) or *No access*.
- **Site entries:** each one either **allows** or **removes** a site.

**Machine identity**

- **Mode:** *All access*, *No access*, or *Use org default* (default).
- **Site entries:** allow or remove, for this machine only.

A session started by a machine gets that machine's policy on top of the
organization's. A session started any other way (the dashboard, a person's
device, a managing key) gets the organization's policy.

### Who decides

Levels are tried in turn, machine first, then organization. At each level
the most specific name entry matching the host and the most specific
address entry matching the address are taken together:

- if either is a **remove**, the connection is refused;
- otherwise, if either is an **allow**, it is admitted (an internal address
  still needs an allow that names it, see below);
- if the level has no matching entry, the next level is tried.

When no level has a matching entry, the machine's mode decides, unless it is
*Use org default*; then the organization's mode.

Within one kind (name or address), the most specific entry wins: an exact
host beats a `*.suffix`, a longer suffix beats a shorter one, an IP beats a
CIDR and a longer prefix beats a shorter one. When an allow and a remove
match equally, the remove wins.

So a machine entry beats any organization entry: with the organization
removing `10.0.0.0/8`, a machine that allows `nas.corp.example` (which
resolves to `10.1.2.3`) reaches it, and the other machines do not.

**Services are always reachable.** A host the session holds a credential
for (a secret or an app connection that applies to that host) passes the
site check whatever the modes and entries say. To cut a service off, take
it out of the session or the vault. A connection bound to one tenant's host
(Salesforce, JFrog, Snowflake) counts only for that host.

This means **whoever can write a secret in a vault can open that secret's
host** (exact or `*.domain`) for the sessions that hold it, even under *No
access*, without being an organization admin. The internal-address floor
still applies: a secret's host that resolves to an internal address needs an
allow entry like any other. An app connection on a zone such as
`*.amazonaws.com` likewise opens every host in that zone.

### Internal addresses

Private, loopback, CGNAT/tailnet (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`)
and link-local addresses are **never** opened by a mode. *All access* means
all of the public internet. An internal address opens only through an
**allow** entry that names it:

- by IP or CIDR: `100.101.102.103`, `100.64.0.0/10`, `fd7a:115c:a1e0::/48`;
- or by a host name that resolves to it: `nas.tail1234.ts.net`,
  `*.tail1234.ts.net`.

Cloud metadata (`169.254.169.254` and its kin, Alibaba's `100.100.100.200`
and Oracle's `192.0.0.192`) opens only by an entry for its exact IP, so a
tailnet range grant such as `100.64.0.0/10` does not open it. The gateway's own database and cache never open.

The check runs on the address the gateway actually dials, after the name is
resolved, so a name that resolves somewhere else does not get through. A
remove entry for an address or range closes it even under *All access*.

`GATEWAY_ALLOW_PRIVATE_DESTINATIONS` still works as before: what it opens is
open for every session. The policy can only add to it (allow entries) or take
away from it (remove entries).

## Site entries

| Form | Example | Matches |
|---|---|---|
| Host | `archive.ubuntu.com` | that name; case and a trailing dot are ignored |
| Suffix | `*.ubuntu.com` | every name under it, not `ubuntu.com` itself |
| IP | `100.101.102.103`, `fd7a:115c:a1e0::1` | that address |
| CIDR | `10.0.0.0/8`, `fd7a:115c:a1e0::/48` | that range |

Refused:

- `*` alone. Set the mode to *All access* instead.
- A single-label public suffix such as `*.com`. Names that never resolve
  publicly are fine: `*.lan`, `*.internal`, `*.corp`, `*.home`.
- A name whose last label is a number, such as `127.1`, `134744072` or
  `0x7f.1`: resolvers read those as IPv4 addresses. Write the address
  itself (`10.0.0.1.` is read as the IP `10.0.0.1`).
- A range wider than `/8` (IPv4) or `/16` (IPv6), unless it lies inside a
  private range.

Entries are stored in canonical form: `*.Ubuntu.COM.` becomes `*.ubuntu.com`,
and `100.64.1.2/10` becomes `100.64.0.0/10`.

### Example: updates only

Organization mode *No access*, with allow entries for:

```
*.ubuntu.com
*.canonical.com
*.windowsupdate.com
*.update.microsoft.com
*.delivery.mp.microsoft.com
```

Then one machine that also needs PyPI gets its own allow entries for
`pypi.org` and `files.pythonhosted.org`, and one that must reach the NAS on
the tailnet gets an allow entry for `100.101.102.103`.

## Where to set it

- **Dashboard:** Settings → Network for the organization (admins only). A
  machine's page has a Network section: whoever can use the vault reads it,
  and only organization admins change it.
- **API:** `GET/PUT /v2/org/network`, `POST /v2/org/network/entries`,
  `DELETE /v2/org/network/entries/{entryId}`; and the same under
  `/v2/machines/{id}/network`.

Changes reach running sessions within about a minute (the gateway's cache).
Each write is audited under the `network` resource.

## What an agent sees

A refused site gets `403` with header `x-onecli-decision: blocked` and body
`{"error": "network_blocked", "host": "…", "message": "…"}`, before anything
is dialed. The message names the deciding rule, for example "the org network
default is no access". An internal address that no entry opens gets the
existing `403 destination_not_allowed`.

Refusals show in Activity as blocked, with a rule name that starts
`Network:`.

Open WebSockets are checked again when the policy changes. A "check a host" dry run is planned, not
built.

## Deployment notes

- **The gateway only governs traffic that goes through it.** An agent that
  ignores `HTTPS_PROXY`, opens raw sockets or uses UDP bypasses it. Put the
  agent's container on a network where the gateway is the only way out, for
  example a Docker network with `internal: true` shared with the gateway, or
  `DOCKER-USER` iptables rules.
- **Tailnet:** the gateway container reaches `100.64.0.0/10` through the
  host's Tailscale routes, so `tailscaled` must run on the host. MagicDNS
  names (`*.ts.net`) resolve inside the gateway container only if its
  compose service sets `dns: [100.100.100.100, <fallback>]`. Otherwise grant
  by IP.
- **Behind an operator proxy** (`HTTPS_PROXY` set on the gateway), the
  proxy resolves names, so the gateway never sees the address a host name
  reaches. On the HTTP and inspected (MITM) lanes, allow entries cannot open
  internal addresses, and address **remove** entries are not enforced for
  requests by host name. Name entries and modes still apply.
- **The open tunnel lane** (proxy user `open`, a raw byte relay) is refused
  whenever the organization or the session's machine has a non-default
  policy: on it the gateway sees only the CONNECT host, not what the agent
  sends inside. Agents use the inspected lane. With no policy anywhere it
  works as upstream.
- **Database proxy sessions** (the gateway's Postgres front door) dial their
  configured database under `GATEWAY_ALLOW_PRIVATE_DESTINATIONS` only. The
  network policy does not apply to them.
