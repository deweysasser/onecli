import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { ServiceError } from "../services/errors";
import { parseNetworkPattern } from "./network-pattern";

/** The gateway's own vectors: both parsers must agree on every one. */
const VECTORS = JSON.parse(
  readFileSync(
    fileURLToPath(
      new URL(
        "../../../../apps/gateway/crates/netaccess/src/pattern_vectors.json",
        import.meta.url,
      ),
    ),
    "utf8",
  ),
) as { valid: [string, string, string][]; invalid: string[] };

describe("parseNetworkPattern", () => {
  it.each(VECTORS.valid)("accepts %j as %j (%s)", (input, pattern, kind) => {
    expect(parseNetworkPattern(input)).toEqual({ pattern, kind });
    // What is stored parses again to itself: the gateway loads it.
    expect(parseNetworkPattern(pattern)).toEqual({ pattern, kind });
  });

  it.each(VECTORS.invalid)("refuses %j", (input) => {
    let thrown: unknown;
    try {
      parseNetworkPattern(input);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(ServiceError);
    expect((thrown as ServiceError).code).toBe("UNPROCESSABLE");
  });
});
