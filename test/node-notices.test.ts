/** The node's word about a connection that ended early: `upstream_lost`, an orderly stop, and frame types of a later release. */

import { describe, expect, it, vi } from "vitest";
import { schnorr } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";
import { canonicalJson } from "../src/canonical.js";
import { http2OpenFailure } from "../src/client.js";
import { ConfidentialConnection, depositProblems } from "../src/connection.js";
import { verifyConfidentialOffer } from "../src/offer.js";
import { BOTH, NODE_PUB, NO_HOST, signedV3Offer } from "./fixtures/v3.js";

const PRIV = new Uint8Array(32).fill(5);
const PUB = bytesToHex(schnorr.getPublicKey(PRIV));
const SID = "ab".repeat(32);
const sign = (v: unknown) => {
  const json = canonicalJson(v);
  return { json, sig: bytesToHex(schnorr.sign(sha256(utf8ToBytes(json)), PRIV)) };
};

/** A connection with a released request in flight (no socket). */
function released() {
  const offer = verifyConfidentialOffer(signedV3Offer(BOTH), { pinnedPubkeys: [NODE_PUB], trustedHosts: ["*.venice.ai"] });
  const events: any[] = [];
  const conn = new ConfidentialConnection({
    baseUrl: "https://n.example", offer, framing: "2", auth: "sk-x", host: NO_HOST, onEvent: (e: unknown) => events.push(e),
  } as never) as any;
  conn.sid = SID;
  conn.ready = { pubkey: PUB };
  conn.cur = { n: 1, offer, accepted: true, reservedMsat: 9000, released: true, releaseSent: true, ended: false, first: true };
  return { conn, events, say: (m: unknown) => conn.onText(JSON.stringify(m)) };
}

describe("upstream_lost", () => {
  it("marks the request once every record received before it is parsed", async () => {
    const { conn, say } = released();
    let parsed!: () => void;
    conn.flushChain = new Promise<void>((r) => (parsed = r));
    say({ type: "upstream_lost", n: 1 });
    await new Promise((r) => setTimeout(r, 20));
    expect(conn.cur.lost).toBeUndefined();
    parsed();
    await vi.waitFor(() => expect(conn.cur.lost).toBe(true));
    expect(conn.failure).toBeUndefined();
  });

  it("is ignored for another request, and before anything was released", async () => {
    const { conn, say } = released();
    say({ type: "upstream_lost", n: 2 });
    conn.cur.releaseSent = false;
    say({ type: "upstream_lost", n: 1 });
    await new Promise((r) => setTimeout(r, 20));
    expect(conn.cur.lost).toBeUndefined();
  });
});

it("frames of an unknown type are ignored, however many come", () => {
  const { conn, say } = released();
  for (let i = 0; i < 5000; i++) say({ type: i % 2 ? "news" : `news_${i}`, n: 1 });
  expect(conn.failure).toBeUndefined();
});

describe("the node stops (node_stopping)", () => {
  const outcome = (over: object = {}) =>
    sign({ v: 1, sid: SID, http: "2", n: 1, outcome: "released", reason: "node_stopping", cost_msats: 0, reserved_msats: 9000, balance_msats: 1, time: 1, ...over });
  const deposit = (over: object = {}) => {
    const d = { sid: SID, msat: 1000, outcome: "released", reason: "node_stopping", cost_msats: 0, balance_msats: 1, time: 1, ...over };
    const s = sign(d);
    return { deposit: d, deposit_json: s.json, deposit_sig: s.sig };
  };
  const last = (o: { json: string; sig: string }, d: object) => ({
    type: "error", status: 503, code: "node_stopping", reason: "the node is stopping", request_outcome: JSON.parse(o.json), request_outcome_json: o.json, request_outcome_sig: o.sig, ...d,
  });

  it("the error says so, without a warning, and does not mark HTTP/2 bad", () => {
    const { conn, events, say } = released();
    Object.assign(conn, { depositMsat: 1000 });
    say(last(outcome(), deposit()));
    expect(conn.failure).toMatchObject({ code: "session_rejected", nodeCode: "node_stopping", status: 503 });
    expect(events.filter((e) => e.ev === "warning")).toEqual([]);
    expect(http2OpenFailure(conn.failure)).toBe(false);
  });

  it("is not believed unsigned, with a charge, or beside a charged deposit", () => {
    for (const [o, d] of [
      [{ ...outcome(), sig: "00".repeat(64) }, deposit()],
      [outcome({ outcome: "charged", cost_msats: 9000 }), deposit()],
      [outcome(), deposit({ outcome: "charged", cost_msats: 1000 })],
    ] as const) {
      const { conn, events, say } = released();
      Object.assign(conn, { depositMsat: 1000 });
      say(last(o, d));
      expect(conn.failure.nodeCode).toBeUndefined();
      expect(events.some((e) => e.ev === "warning")).toBe(true);
    }
  });

  it("a deposit charged under this reason is a deviation", () => {
    const ctx = { sid: SID, depositMsat: 1000, releasedByReceipt: false, requestOutstanding: false } as never;
    const p = depositProblems({ type: "error" }, { msat: 1000, outcome: "charged", reason: "node_stopping", cost_msats: 1000 }, true, ctx);
    expect(p.join()).toMatch(/node_stopping.*releases it/);
  });
});
