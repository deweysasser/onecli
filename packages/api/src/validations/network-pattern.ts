import { ServiceError } from "../services/errors";

/**
 * The grammar of a network site entry, the twin of the gateway's
 * `netaccess::parse_pattern` (`apps/gateway/crates/netaccess/src/pattern.rs`).
 * Both are checked against one vector file
 * (`apps/gateway/crates/netaccess/src/pattern_vectors.json`), so what the
 * API stores is what the gateway reads: a row the gateway would refuse
 * makes its whole policy fail closed.
 *
 * - `host`: one name (`archive.ubuntu.com`), lowercased, no trailing dot.
 * - `suffix`: `*.ubuntu.com`, every name under it but not the name itself.
 *   A single-label suffix only for a name that never resolves publicly
 *   (`*.lan`, never `*.com`).
 * - `ip`: one address. An IPv6 address that carries an IPv4 one (mapped,
 *   NAT64, 6to4) is stored as that IPv4.
 * - `cidr`: a range, stored masked (`100.64.1.2/10` is `100.64.0.0/10`).
 *   No wider than /8 (IPv4) or /16 (IPv6) unless it lies in a private range.
 */

export const NETWORK_PATTERN_KINDS = ["host", "suffix", "ip", "cidr"] as const;
export type NetworkPatternKind = (typeof NETWORK_PATTERN_KINDS)[number];

export interface NetworkPattern {
  pattern: string;
  kind: NetworkPatternKind;
}

const PRIVATE_TLDS = new Set([
  "lan",
  "local",
  "localdomain",
  "internal",
  "intranet",
  "corp",
  "home",
  "private",
  "test",
]);

/** An address as bytes: 4 for IPv4, 16 for IPv6. */
type Addr = Uint8Array;

const MESSAGES = {
  empty: "Enter a host name, *.suffix, IP address or CIDR range.",
  bareWildcard:
    "* alone would allow everything. Set the mode to all access instead.",
  badWildcard:
    "A wildcard is only allowed as the first label, as in *.example.com.",
  invalid: "Not a host name, *.suffix, IP address or CIDR range.",
  badPrefix: "The prefix length is out of range for the address.",
  tooWide:
    "Too wide: at most /8 for IPv4 and /16 for IPv6 unless it is a private range, and a *.suffix needs at least two labels (like *.example.com).",
} as const;

const refuse = (message: string): ServiceError =>
  new ServiceError("UNPROCESSABLE", message, [
    { field: "pattern", issue: "invalid_pattern", message },
  ]);

const stripBrackets = (s: string): string =>
  s.startsWith("[") && s.endsWith("]") ? s.slice(1, -1) : s;

/** Strict dotted quad, as Rust reads one: no leading zeros, no shorthand. */
const parseV4 = (s: string): Addr | null => {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (const [i, p] of parts.entries()) {
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith("0"))) {
      return null;
    }
    const n = Number(p);
    if (n > 255) return null;
    out[i] = n;
  }
  return out;
};

const parseV6 = (s: string): Addr | null => {
  if (s.includes("%") || !/^[0-9a-fA-F:.]+$/.test(s)) return null;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const groupsOf = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    const pieces = part.split(":");
    for (const [i, piece] of pieces.entries()) {
      if (piece.includes(".")) {
        if (i !== pieces.length - 1) return null;
        const v4 = parseV4(piece);
        if (!v4) return null;
        out.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(piece)) return null;
        out.push(parseInt(piece, 16));
      }
    }
    return out;
  };
  const head = groupsOf(halves[0]!);
  const tail = halves.length === 2 ? groupsOf(halves[1]!) : [];
  if (!head || !tail) return null;
  let groups: number[];
  if (halves.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...new Array<number>(missing).fill(0), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return null;
  const out = new Uint8Array(16);
  groups.forEach((g, i) => {
    out[i * 2] = g >> 8;
    out[i * 2 + 1] = g & 0xff;
  });
  return out;
};

const parseAddr = (s: string): Addr | null => parseV4(s) ?? parseV6(s);

const segs = (a: Addr): number[] =>
  Array.from({ length: 8 }, (_, i) => (a[i * 2]! << 8) | a[i * 2 + 1]!);

/** The IPv4 an IPv6 address carries (mapped, compatible, NAT64, 6to4). */
const embeddedV4 = (a: Addr): Addr | null => {
  const s = segs(a);
  const tail = a.slice(12, 16);
  const zeros = (n: number) => s.slice(0, n).every((x) => x === 0);
  if (zeros(5) && s[5] === 0xffff) return tail;
  if (zeros(6) && (s[6] !== 0 || s[7]! > 1)) return tail;
  if (s[0] === 0x64 && s[1] === 0xff9b && s.slice(2, 6).every((x) => x === 0)) {
    return tail;
  }
  if (s[0] === 0x2002) return a.slice(2, 6);
  return null;
};

const inEmbeddingRange = (a: Addr): boolean => {
  const s = segs(a);
  return (
    s[0] === 0x2002 ||
    (s[0] === 0x64 && s[1] === 0xff9b && s.slice(2, 6).every((x) => x === 0)) ||
    s.slice(0, 5).every((x) => x === 0)
  );
};

const canonical = (a: Addr): Addr =>
  a.length === 16 ? (embeddedV4(a) ?? a) : a;

const mask = (a: Addr, prefix: number): Addr =>
  a.map((byte, i) => {
    const bits = Math.max(0, Math.min(8, prefix - i * 8));
    return bits === 0 ? 0 : byte & ((0xff << (8 - bits)) & 0xff);
  });

const sameNet = (net: Addr, prefix: number, a: Addr): boolean =>
  net.length === a.length &&
  mask(a, prefix).every((b, i) => b === mask(net, prefix)[i]);

const RESTRICTED: [Addr, number][] = [
  [Uint8Array.of(10, 0, 0, 0), 8],
  [Uint8Array.of(172, 16, 0, 0), 12],
  [Uint8Array.of(192, 168, 0, 0), 16],
  [Uint8Array.of(100, 64, 0, 0), 10],
  [Uint8Array.of(127, 0, 0, 0), 8],
  [Uint8Array.of(169, 254, 0, 0), 16],
  [Uint8Array.of(0xfc, ...new Array<number>(15).fill(0)), 7],
  [Uint8Array.of(0xfe, 0x80, ...new Array<number>(14).fill(0)), 10],
];

const whollyRestricted = (net: Addr, prefix: number): boolean =>
  RESTRICTED.some(([r, p]) => prefix >= p && sameNet(r, p, net));

/** RFC 5952 text, as Rust's `Display` writes an address. */
const format = (a: Addr): string => {
  if (a.length === 4) return Array.from(a).join(".");
  const s = segs(a);
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (s[i] !== 0) {
      i += 1;
      continue;
    }
    let j = i;
    while (j < 8 && s[j] === 0) j += 1;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(":");
  if (bestLen < 2) return hex(s);
  return `${hex(s.slice(0, best))}::${hex(s.slice(best + bestLen))}`;
};

const validHostName = (h: string): boolean =>
  h.length > 0 &&
  h.length <= 253 &&
  h
    .split(".")
    .every(
      (label) =>
        label.length > 0 &&
        label.length <= 63 &&
        /^[A-Za-z0-9_-]+$/.test(label),
    );

/**
 * Whether the last label reads as a number (`1`, `0x7f`): resolvers and URL
 * parsers take such a name as an IPv4 in a short or numeric spelling
 * (`127.1`, `134744072`, `0x7f.1`), so it can never be a host name.
 */
const numericLastLabel = (h: string): boolean =>
  /^(?:\d+|0x[0-9a-f]*)$/.test(h.slice(h.lastIndexOf(".") + 1));

const normalizeHost = (raw: string): string =>
  stripBrackets(raw.trim()).replace(/\.+$/, "").toLowerCase();

/**
 * Parse a site entry the way the gateway will. Throws `UNPROCESSABLE`
 * (issue `invalid_pattern`) for anything the gateway would refuse.
 */
export const parseNetworkPattern = (raw: string): NetworkPattern => {
  const s = raw.trim();
  if (s === "") throw refuse(MESSAGES.empty);
  if (s === "*") throw refuse(MESSAGES.bareWildcard);

  const slash = s.indexOf("/");
  if (slash >= 0) {
    const netText = stripBrackets(s.slice(0, slash));
    const prefixText = s.slice(slash + 1);
    const net = parseAddr(netText);
    if (!net) throw refuse(MESSAGES.invalid);
    if (net.length === 16 && (embeddedV4(net) || inEmbeddingRange(net))) {
      throw refuse(MESSAGES.invalid);
    }
    if (!/^\d{1,3}$/.test(prefixText)) throw refuse(MESSAGES.invalid);
    const prefix = Number(prefixText);
    const max = net.length * 8;
    if (prefix > max) throw refuse(MESSAGES.badPrefix);
    if (prefix === max) return { pattern: format(net), kind: "ip" };
    const masked = mask(net, prefix);
    // Masking can land in an embedding prefix (`64:ff9b:1::/32` is
    // `64:ff9b::/32`): refused too, so a stored range always parses again.
    if (
      masked.length === 16 &&
      (embeddedV4(masked) || inEmbeddingRange(masked))
    ) {
      throw refuse(MESSAGES.invalid);
    }
    const floor = net.length === 4 ? 8 : 16;
    if (prefix < floor && !whollyRestricted(masked, prefix)) {
      throw refuse(MESSAGES.tooWide);
    }
    return { pattern: `${format(masked)}/${prefix}`, kind: "cidr" };
  }

  // After trailing-dot normalization, so `10.0.0.1.` is the IP it names.
  const h = normalizeHost(s);
  const ip = parseAddr(stripBrackets(h));
  if (ip) return { pattern: format(canonical(ip)), kind: "ip" };

  if (h.startsWith("*.")) {
    const rest = h.slice(2);
    if (rest.includes("*")) throw refuse(MESSAGES.badWildcard);
    if (!validHostName(rest) || numericLastLabel(rest)) {
      throw refuse(MESSAGES.invalid);
    }
    if (!rest.includes(".") && !PRIVATE_TLDS.has(rest)) {
      throw refuse(MESSAGES.tooWide);
    }
    return { pattern: `*.${rest}`, kind: "suffix" };
  }
  if (h.includes("*")) throw refuse(MESSAGES.badWildcard);
  if (!validHostName(h) || numericLastLabel(h)) throw refuse(MESSAGES.invalid);
  return { pattern: h, kind: "host" };
};
