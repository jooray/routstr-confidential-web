/** How long an answer is awaited once the body was released (giving up then costs the whole reservation). */

import { afterEach, expect, it, vi } from "vitest";
import { ConfidentialConnection } from "../src/connection.js";
import { verifyConfidentialOffer } from "../src/offer.js";
import { BOTH, NODE_PUB, NO_HOST, signedV3Offer } from "./fixtures/v3.js";

afterEach(() => vi.useRealTimers());

it("a chat answer may stay silent for minutes, not for ever", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  const offer = verifyConfidentialOffer(signedV3Offer(BOTH), { pinnedPubkeys: [NODE_PUB], trustedHosts: ["*.venice.ai"] });
  const conn = new ConfidentialConnection({ baseUrl: "https://n.example", offer, framing: "2", auth: "sk-x", host: NO_HOST } as never) as any;
  let ended = "";
  void conn.until(() => false, "the response", conn.timeouts.responseIdle).catch((e: Error) => (ended = e.message));
  vi.setSystemTime(Date.now() + 240_000);
  await new Promise((r) => setTimeout(r, 250));
  expect(ended).toBe("");
  vi.setSystemTime(Date.now() + 70_000);
  await vi.waitFor(() => expect(ended).toMatch(/timeout waiting for the response/));
});
