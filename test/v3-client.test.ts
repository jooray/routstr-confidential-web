/**
 * The browser client on protocol v3 (ported from routstr-sdk
 * tests/unit/confidential-v3-transport.test.ts): the framing it chooses
 * (PROTOCOL-V3.md §2.3), the fallback from "2" to "1.1", connection reuse and
 * its scopes (§9.1), refused requests (§12.4), the deposit, armed connections
 * (§9.2), and what a failure does before and after a request was released.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { chooseFraming, createConfidentialClient, http2OpenFailure, type ConfidentialClient } from "../src/client.js";
import {
  ConfidentialError,
  ConnectionDepositError,
  ProverError,
  ConfidentialTimeoutError,
  NodeProtocolOutdatedError,
  OfferUnavailableError,
  RequestRefusedError,
  SessionProtocolError,
  SessionRejectedError,
  TwoPcVersionMismatchError,
  StreamNotProcessedError,
  UpgradeRequiredError,
  mayHaveReachedProvider,
} from "../src/errors.js";
import { fetchConfidentialOffer, verifyConfidentialOffer } from "../src/offer.js";
import { ConfidentialConnection, type ConnectionRequestOptions } from "../src/connection.js";
import { TWOPC_DOWNLOAD_BYTES } from "../src/twopc.js";
import {
  BOTH,
  BOTH_IMAGES,
  H2_BLOCK,
  IMAGES,
  NODE_PUB,
  NO_HOST,
  ONLY_11,
  fakeConnections,
  mockNodeOffer,
  restoreFetch,
  signedV3Offer,
  type Behaviour,
} from "./fixtures/v3.js";

let node = 0;
const freshNode = () => `https://v3-${++node}.example`;
const clients: ConfidentialClient[] = [];
function client(extra: Record<string, unknown> = {}): ConfidentialClient {
  const c = createConfidentialClient({
    node: freshNode(),
    nodePubkeys: [NODE_PUB],
    trustedHosts: ["*.venice.ai"],
    credential: "sk-x",
    host: NO_HOST,
    ...extra,
  });
  clients.push(c);
  return c;
}
async function chat(c: ConfidentialClient, extra: Record<string, unknown> = {}) {
  const s = await c.chat.completions.create({ model: "cheap", messages: [{ role: "user", content: "x" }], stream: true, ...extra });
  let text = "";
  for await (const ch of s) text += ch.choices[0]?.delta?.content ?? "";
  const r = await s.verification;
  return { r, text };
}
const image = (c: ConfidentialClient) => c.images.generate({ model: "z-image-turbo", prompt: "a red circle" });
const verified = (extra: Record<string, unknown> = BOTH) =>
  verifyConfidentialOffer(signedV3Offer(extra), { pinnedPubkeys: [NODE_PUB], trustedHosts: ["*.venice.ai"] });
const framings = (connect: { mock: { contexts: unknown[] } }) => connect.mock.contexts.map((c: any) => c.framing);
const settle = () => new Promise((r) => setTimeout(r, 15));

afterEach(() => {
  for (const c of clients.splice(0)) c.close();
  vi.restoreAllMocks();
  restoreFetch();
});

describe("v3 offer", () => {
  it("is fetched with ?v=3", async () => {
    const { urls } = mockNodeOffer();
    fakeConnections();
    await chat(client());
    expect(urls[0]).toMatch(/\/v1\/confidential\/offer\?v=3$/);
  });

  it("an offer below v3 is node_protocol_outdated, whatever its shape, reported once", async () => {
    for (const raw of [signedV3Offer({ v: 2 }), { v: 2, min_v: 2, max_v: 2, upstream_host: "api.venice.ai" }, { v: 1 }]) {
      expect(() => verifyConfidentialOffer(raw, { pinnedPubkeys: [NODE_PUB], trustedHosts: ["*.venice.ai"] })).toThrow(
        /node_protocol_outdated.*v[12].*this client speaks v3/,
      );
    }
    globalThis.fetch = (async () => new Response(JSON.stringify(signedV3Offer({ v: 2 })))) as typeof fetch;
    const seen: [string, number][] = [];
    const c = client({ onNodeProtocolOutdated: (n: string, v: number) => seen.push([n, v]) });
    await expect(chat(c)).rejects.toBeInstanceOf(NodeProtocolOutdatedError);
    await expect(chat(c)).rejects.toMatchObject({ code: "node_protocol_outdated" });
    expect(seen).toEqual([[c.node, 2]]);
  });

  it("the signed version counts, not the envelope's", () => {
    const signed = signedV3Offer({ v: 2 });
    expect(() => verifyConfidentialOffer({ ...signed, v: 3 }, { pinnedPubkeys: [NODE_PUB], trustedHosts: ["*.venice.ai"] })).toThrow(
      NodeProtocolOutdatedError,
    );
  });

  it("refuses a newer version, another key schedule, unknown or repeated framings and a bad deposit", () => {
    const check = (extra: Record<string, unknown>) => () => verified(extra);
    expect(check({ v: 4 })).toThrow(/update the client/);
    expect(check({ twopc: "split-proven-1" })).toThrow(/two-party key schedule/);
    expect(check({ twopc: undefined })).toThrow(/two-party key schedule/);
    expect(check({ http: [] })).toThrow(/offer.http/);
    expect(check({ http: ["3"] })).toThrow(/offer.http/);
    expect(check({ http: ["1.1", "1.1"] })).toThrow(/offer.http/);
    expect(check({ connection_deposit_msat: -1 })).toThrow(/connection_deposit_msat/);
    expect(check({ idle_timeout_s: 5 })).toThrow(/idle_timeout_s/);
  });

  it("keeps the operator's order of framings, and drops a refused h2 block when 1.1 is offered", () => {
    expect(verified(BOTH).http).toEqual(["2", "1.1"]);
    expect(verified({ http: ["1.1", "2"], h2: H2_BLOCK }).http).toEqual(["1.1", "2"]);
    expect(verified({}).http).toEqual(["1.1"]);
    const badProbe = verified({ http: ["2", "1.1"], h2: { ...H2_BLOCK, probe_path: "/api/v1/api_keys" } });
    expect(badProbe.http).toEqual(["1.1"]);
    expect(badProbe.http2Refused).toMatch(/probe_path/);
    expect(() => verified({ http: ["2"], h2: { ...H2_BLOCK, max_requests: 0 } })).toThrow(/only framing "2"/);
  });
});

describe("choosing the framing (§2.3)", () => {
  it("auto takes the offer's first entry that serves the request; a bad mark skips 2", () => {
    expect(chooseFraming(verified(BOTH), "chat")).toBe("2");
    expect(chooseFraming(verified(ONLY_11), "chat")).toBe("1.1");
    expect(chooseFraming(verified(BOTH_IMAGES), "images")).toBe("2");
    expect(chooseFraming(verified({ ...BOTH_IMAGES, h2: H2_BLOCK }), "images")).toBe("1.1");
    expect(chooseFraming(verified(BOTH), "chat", { bad: true })).toBe("1.1");
    expect(chooseFraming(verified({ http: ["2"], h2: H2_BLOCK }), "chat", { bad: true })).toBe("2");
  });

  it("a configured framing is the only one used; a one-off bearer prefers 1.1", () => {
    expect(chooseFraming(verified(BOTH), "chat", { http: "1.1" })).toBe("1.1");
    expect(chooseFraming(verified(BOTH), "chat", { http: "2", bad: true })).toBe("2");
    expect(() => chooseFraming(verified(ONLY_11), "chat", { http: "2" })).toThrow(/does not serve chat requests with framing "2"/);
    expect(chooseFraming(verified(BOTH), "chat", { oneOff: true })).toBe("1.1");
  });

  it("which failures of a framing-2 open the fallback covers", () => {
    const withCode = (code: string, status?: number) => {
      const e = new SessionRejectedError("node rejected", undefined, status);
      e.nodeCode = code;
      return e;
    };
    expect(http2OpenFailure(withCode("h2_withdrawn", 400))).toBe(true);
    expect(http2OpenFailure(withCode("upstream_unreachable", 502))).toBe(true);
    expect(http2OpenFailure(new SessionRejectedError("connection closed"))).toBe(true);
    expect(http2OpenFailure(new SessionProtocolError("handshake"))).toBe(true);
    expect(http2OpenFailure(new SessionRejectedError("no funds", undefined, 402))).toBe(false);
    expect(http2OpenFailure(new ConnectionDepositError("deposit", 1000, 402))).toBe(false);
    expect(http2OpenFailure(new RequestRefusedError(409, "offer_changed"))).toBe(false);
    expect(http2OpenFailure(new UpgradeRequiredError("upgrade", 4))).toBe(false);
    expect(http2OpenFailure(new TwoPcVersionMismatchError("tag"))).toBe(false);
    expect(http2OpenFailure(new DOMException("aborted", "AbortError"))).toBe(false);
  });

  it("the client's http setting is checked and can be changed (HTTP/2 off)", async () => {
    expect(() => client({ http: "3" })).toThrow(/http is not/);
    mockNodeOffer(BOTH);
    const { connect } = fakeConnections();
    const c = client();
    expect(await c.framing()).toBe("2");
    c.setHttp("1.1");
    expect(await c.framing()).toBe("1.1");
    const { r } = await chat(c);
    expect(r.framing).toBe("1.1");
    expect(framings(connect)).toEqual(["1.1"]);
  });
});

describe("framing 2 connections", () => {
  it("runs sequential requests on one connection", async () => {
    mockNodeOffer();
    const { connect, request } = fakeConnections();
    const c = client();
    const seen: [string, number, string][] = [];
    for (let i = 1; i <= 3; i++) {
      const { r, text } = await chat(c);
      expect(text).toBe("hi");
      seen.push([r.framing, r.n, r.connection]);
      expect(r.costMsats).toBe(7);
      expect(r.protocol).toBe(3);
    }
    expect(seen).toEqual([
      ["2", 1, "new"],
      ["2", 2, "reused"],
      ["2", 3, "reused"],
    ]);
    expect(connect).toHaveBeenCalledTimes(1);
    expect(request).toHaveBeenCalledTimes(3);
    expect(c.connections()).toMatchObject([{ http: "2", state: "idle", requests: 3 }]);
  });

  it("changing the key or the framing lets a running request finish, then closes its connection", async () => {
    for (const change of [(c: ConfidentialClient) => c.setCredential("sk-y"), (c: ConfidentialClient) => c.setHttp("1.1")]) {
      mockNodeOffer();
      let end!: () => void;
      const gate = new Promise<void>((r) => (end = r));
      const conns: any[] = [];
      fakeConnections((conn) => (conns.push(conn), conns.length === 1 ? { released: true, wait: gate } : {}));
      const c = client();
      const running = chat(c);
      await vi.waitFor(() => expect(conns).toHaveLength(1), { timeout: 20_000 });
      change(c);
      expect(conns[0].failure).toBeUndefined();
      // A request meanwhile does not share the old connection.
      expect((await chat(c)).text).toBe("hi");
      expect(conns[1]).not.toBe(conns[0]);
      end();
      expect((await running).text).toBe("hi");
      await settle();
      expect(conns[0].failure?.message).toMatch(/settings changed/);
      vi.restoreAllMocks();
    }
  });

  it("changing the key closes idle connections at once; close() ends running requests", async () => {
    mockNodeOffer();
    const conns: any[] = [];
    let wait: Promise<void> | undefined;
    fakeConnections((conn) => (conns.push(conn), { wait }));
    const c = client();
    await chat(c);
    expect(c.connections()).toMatchObject([{ state: "idle" }]);
    c.setCredential("sk-y");
    expect(conns[0].failure).toBeDefined();
    expect(c.connections()).toHaveLength(0);
    wait = new Promise(() => {});
    void chat(c).catch(() => {});
    await vi.waitFor(() => expect(conns).toHaveLength(2), { timeout: 20_000 });
    c.close();
    expect(conns[1].failure).toBeDefined();
  });

  it("does not reuse a connection past its idle time when the timer did not run (the machine slept)", async () => {
    mockNodeOffer();
    const { connect } = fakeConnections();
    const c = client();
    expect((await chat(c)).r.connection).toBe("new");
    const now = Date.now();
    const clock = vi.spyOn(Date, "now").mockImplementation(() => now + 60_000);
    expect((await chat(c)).r.connection).toBe("reused");
    clock.mockImplementation(() => now + 3_600_000);
    expect((await chat(c)).r.connection).toBe("new");
    expect(connect).toHaveBeenCalledTimes(2);
  });

  it("opens a second connection for an overlapping request", async () => {
    mockNodeOffer();
    let free!: () => void;
    const gate = new Promise<void>((r) => (free = r));
    const { connect } = fakeConnections((_c, n) => (n === 1 ? { wait: gate } : {}));
    const c = client();
    const first = chat(c);
    await settle();
    const second = chat(c);
    await settle();
    expect(connect).toHaveBeenCalledTimes(2);
    free();
    const [a, b] = await Promise.all([first, second]);
    expect(a.r.sid).not.toBe(b.r.sid);
  });

  it("does not share a connection across credentials or reuse scopes", async () => {
    mockNodeOffer();
    const { connect } = fakeConnections();
    const c = client();
    await chat(c);
    c.setCredential("sk-y");
    await chat(c);
    const scoped = client({ reuseScope: "user-2" });
    await chat(scoped);
    expect(connect).toHaveBeenCalledTimes(3);
  });

  it("reuse none closes the connection after its request", async () => {
    mockNodeOffer();
    const { connect } = fakeConnections();
    const c = client({ http2: { reuse: "none" } });
    await chat(c);
    expect(c.connections()).toHaveLength(0);
    const { r } = await chat(c);
    expect(r.connection).toBe("new");
    expect(connect).toHaveBeenCalledTimes(2);
  });

  it("an image request runs on the connection a chat request left and is settled by accept", async () => {
    const { connect, request } = fakeConnections();
    mockNodeOffer(BOTH_IMAGES);
    const c = client();
    await chat(c);
    const res = await image(c);
    expect(res.confidential).toMatchObject({ framing: "2", n: 2, connection: "reused", imageVariant: "webp", imageCount: 1 });
    expect(res.costMsats).toBe(12100);
    expect(res.images).toHaveLength(1);
    expect(res.images[0]!.type).toBe("image/webp");
    expect(new Uint8Array(await res.images[0]!.arrayBuffer())).toEqual(new TextEncoder().encode("hello"));
    expect(connect).toHaveBeenCalledTimes(1);
    const opts = request.mock.calls[1]![0] as ConnectionRequestOptions;
    expect(opts.image).toEqual({ variant: "webp", count: 1 });
    expect(new TextDecoder().decode(opts.body)).toBe(
      '{"prompt":"a red circle","model":"z-image-turbo","variants":1,"return_binary":false,"format":"webp"}',
    );
  });

  it("an image request uses 1.1 when the h2 block does not list images", async () => {
    const { connect } = fakeConnections();
    mockNodeOffer({ ...BOTH_IMAGES, h2: H2_BLOCK });
    const res = await image(client());
    expect(res.confidential.framing).toBe("1.1");
    expect(framings(connect)).toEqual(["1.1"]);
  });
});

describe("framing 1.1", () => {
  it("runs each request on a connection of its own", async () => {
    mockNodeOffer(ONLY_11);
    const { connect, request } = fakeConnections();
    const c = client();
    for (let i = 0; i < 2; i++) {
      const { r } = await chat(c);
      expect([r.framing, r.n, r.connection]).toEqual(["1.1", 1, "new"]);
    }
    expect(framings(connect)).toEqual(["1.1", "1.1"]);
    expect(request).toHaveBeenCalledTimes(2);
    expect(c.connections()).toHaveLength(0);
  });

  it("is forced by http: 1.1 (HTTP/2 off), also when the offer prefers 2", async () => {
    mockNodeOffer(BOTH);
    const { connect } = fakeConnections();
    const { r } = await chat(client({ http: "1.1" }));
    expect(r.framing).toBe("1.1");
    expect(framings(connect)).toEqual(["1.1"]);
  });

  it("a node that does not offer the forced framing is not used", async () => {
    mockNodeOffer(ONLY_11);
    const { connect } = fakeConnections();
    await expect(chat(client({ http: "2" }))).rejects.toThrow(/does not serve chat requests with framing "2"/);
    expect(connect).not.toHaveBeenCalled();
  });

  it("serves a one-off Cashu bearer on 1.1 and closes its connection", async () => {
    mockNodeOffer(BOTH);
    const { connect } = fakeConnections();
    const close = vi.spyOn(ConfidentialConnection.prototype, "close");
    const c = client({ credential: "cashuBtoken" });
    const { r } = await chat(c);
    expect(r.framing).toBe("1.1");
    expect(framings(connect)).toEqual(["1.1"]);
    expect(close).toHaveBeenCalled();
    expect(c.connections()).toHaveLength(0);
  });
});

describe("fallback from 2 to 1.1 (§2.3)", () => {
  it("a connection that fails to open is served on 1.1 on the same node, and 2 is not tried for 10 minutes", async () => {
    mockNodeOffer(BOTH);
    const events: Record<string, unknown>[] = [];
    const { connect } = fakeConnections(undefined, {
      connectFails: (conn) => {
        if (conn.framing !== "2") return undefined;
        const e = new SessionRejectedError("node rejected: h2 not selected");
        e.nodeCode = "h2_not_selected";
        return e;
      },
    });
    const c = client({ onEvent: (e: Record<string, unknown>) => events.push(e) });
    const { r } = await chat(c);
    expect(r.framing).toBe("1.1");
    expect(r.fellBack).toBe(true);
    expect(framings(connect)).toEqual(["2", "1.1"]);
    expect(events.some((e) => e.ev === "framing_fallback")).toBe(true);
    expect(await c.framing()).toBe("1.1");
    await chat(c);
    expect(framings(connect)).toEqual(["2", "1.1", "1.1"]);
    vi.useFakeTimers({ now: Date.now() + 10 * 60_000 + 1, toFake: ["Date"] });
    try {
      await chat(c);
    } finally {
      vi.useRealTimers();
    }
    expect(framings(connect).slice(3)).toEqual(["2", "1.1"]);
  });

  it("a connection lost before its ClientHello is opened once more on 2, and does not mark 2 bad", async () => {
    mockNodeOffer(BOTH);
    let losses: Error[] = [];
    const events: Record<string, unknown>[] = [];
    const { connect } = fakeConnections(undefined, {
      connectFails: (c) => {
        if (c.framing !== "2" || !losses.length) return undefined;
        c.helloSent = false;
        return losses.shift();
      },
    });
    const c = client({ onEvent: (e: Record<string, unknown>) => events.push(e) });
    for (const loss of [
      new SessionRejectedError("control websocket error"),
      new ConfidentialTimeoutError("timeout waiting for ready"),
      new ProverError("2PC websocket closed"),
    ]) {
      losses = [loss];
      connect.mockClear();
      const { r } = await chat(client());
      expect(r.framing).toBe("2");
      expect(framings(connect)).toEqual(["2", "2"]);
    }
    // Twice in a row: the request fails, and the next one still tries 2.
    losses = [new SessionRejectedError("connection closed"), new SessionRejectedError("connection closed")];
    connect.mockClear();
    await expect(chat(c)).rejects.toThrow(/connection closed/);
    expect(framings(connect)).toEqual(["2", "2"]);
    expect(events.some((e) => e.ev === "framing_fallback")).toBe(false);
    expect((await chat(c)).r.framing).toBe("2");
  });

  it("the node's own word before the ClientHello still decides", async () => {
    mockNodeOffer(BOTH);
    const { connect } = fakeConnections(undefined, {
      connectFails: (c) => {
        if (c.framing !== "2") return undefined;
        c.helloSent = false;
        const e = new SessionRejectedError("node rejected: h2 withdrawn", undefined, 400);
        e.nodeCode = "h2_withdrawn";
        return e;
      },
    });
    expect((await chat(client())).r.framing).toBe("1.1");
    expect(framings(connect)).toEqual(["2", "1.1"]);
  });

  it("the first request failing before its body was released falls back too; never after release", async () => {
    mockNodeOffer(BOTH);
    let released = false;
    const { connect } = fakeConnections((conn) => (conn.framing === "2" ? { released, fail: new SessionRejectedError("connection closed") } : {}));
    expect((await chat(client())).r.framing).toBe("1.1");
    expect(framings(connect)).toEqual(["2", "1.1"]);
    released = true;
    await expect(chat(client())).rejects.toThrow(/connection closed/);
    expect(framings(connect)).toEqual(["2", "1.1", "2"]);
  });

  it("not for a refusal with a status, not when 2 is forced, not when 1.1 is not offered", async () => {
    mockNodeOffer(BOTH);
    let fail: Error = new SessionRejectedError("node rejected: no funds", undefined, 402);
    const { connect } = fakeConnections(undefined, { connectFails: (conn) => (conn.framing === "2" ? fail : undefined) });
    await expect(chat(client())).rejects.toMatchObject({ status: 402 });
    fail = new SessionRejectedError("connection closed");
    await expect(chat(client({ http: "2" }))).rejects.toThrow(/connection closed/);
    mockNodeOffer({ http: ["2"], h2: H2_BLOCK });
    await expect(chat(client())).rejects.toThrow(/connection closed/);
    expect(framings(connect)).toEqual(["2", "2", "2"]);
  });
});

describe("a refused request (§12.4)", () => {
  it("throws the node's refusal, and the connection serves the next request with the same number", async () => {
    mockNodeOffer();
    let behave: Behaviour = () => ({});
    const { connect, request } = fakeConnections((conn, n, o) => behave(conn, n, o));
    const c = client();
    await chat(c);
    behave = () => ({ refuse: { status: 402, reason: "Insufficient balance", detail: { error: { code: "insufficient_balance" } } } });
    const err = await chat(c).catch((e) => e);
    expect(err).toBeInstanceOf(RequestRefusedError);
    expect(err).toMatchObject({ status: 402, code: "request_refused" });
    expect(c.connections()).toMatchObject([{ state: "idle", requests: 1 }]);
    behave = () => ({});
    const { r } = await chat(c);
    expect([r.n, r.connection]).toEqual([2, "reused"]);
    expect(connect).toHaveBeenCalledTimes(1);
    expect(request).toHaveBeenCalledTimes(3);
  });

  it("offer_expired refetches the offer and runs the request again on the same connection", async () => {
    const { urls } = mockNodeOffer();
    let refusals = 0;
    const { connect, request } = fakeConnections((_c, n) => (n === 2 && refusals++ === 0 ? { refuse: { status: 409, reason: "offer_expired" } } : {}));
    const c = client();
    await chat(c);
    const { r } = await chat(c);
    expect([r.n, r.connection]).toEqual([2, "reused"]);
    expect(connect).toHaveBeenCalledTimes(1);
    expect(request).toHaveBeenCalledTimes(3);
    expect(urls.filter((u) => u.includes("/v1/confidential/offer"))).toHaveLength(2);
  });

  it("offer_changed opens a new connection on the new offer's terms", async () => {
    mockNodeOffer();
    let changed = false;
    const { connect } = fakeConnections((_c, n) => {
      if (n !== 2 || changed) return {};
      changed = true;
      mockNodeOffer({ ...BOTH, connection_deposit_msat: 2000 });
      return { refuse: { status: 409, reason: "offer_changed" } };
    });
    const c = client();
    await chat(c);
    const { r } = await chat(c);
    expect([r.n, r.connection]).toEqual([1, "new"]);
    expect(connect).toHaveBeenCalledTimes(2);
    expect((connect.mock.contexts[1] as any).depositMsat).toBe(2000);
    expect(r.deposit.msat).toBe(2000);
  });
});

describe("offer_changed with unchanged terms, padding, evicted", () => {
  it("offer_changed closes the connection even when the refetched offer has the same terms", async () => {
    mockNodeOffer();
    let refused = 0;
    const { connect, request } = fakeConnections((conn, n) =>
      conn.sid.startsWith("00000001") && n === 2 && refused++ === 0 ? { refuse: { status: 409, reason: "offer_changed" } } : {},
    );
    const c = client();
    await chat(c);
    const { r } = await chat(c);
    expect([r.n, r.connection]).toEqual([1, "new"]);
    expect(connect).toHaveBeenCalledTimes(2);
    expect(request).toHaveBeenCalledTimes(3);
  });

  it("padBucket reaches the connection's request", async () => {
    mockNodeOffer();
    const { request } = fakeConnections();
    await chat(client({ padBucket: "pow2" }));
    expect((request.mock.calls[0]![0] as ConnectionRequestOptions).padBucket).toBe("pow2");
  });

  it("an idle connection the node evicted is never reused: the next request opens its own", async () => {
    mockNodeOffer();
    const { connect } = fakeConnections();
    const c = client();
    await chat(c);
    const conn = (connect.mock.contexts[0] as any);
    conn.closedReason = "evicted";
    conn.goaway = true;
    const { r } = await chat(c);
    expect([r.n, r.connection]).toEqual([1, "new"]);
    expect(connect).toHaveBeenCalledTimes(2);
  });
});

describe("a pooled connection is a cache, never a promise", () => {
  it("runs the request on a fresh connection when the pooled one fails before the release", async () => {
    mockNodeOffer();
    const { connect, request } = fakeConnections((conn, n) =>
      conn.sid.startsWith("00000001") && n === 2 ? { fail: new SessionRejectedError("connection closed by the node: idle") } : {},
    );
    const c = client();
    await chat(c);
    const { r } = await chat(c);
    expect(r.connection).toBe("new");
    expect(framings(connect)).toEqual(["2", "2"]);
    expect(request).toHaveBeenCalledTimes(3);
  });

  it("runs a request the provider did not process again when nothing of it was released", async () => {
    mockNodeOffer();
    let calls = 0;
    const { connect } = fakeConnections(() =>
      calls++ === 0 ? { fail: new StreamNotProcessedError("the provider is going away (GOAWAY, last stream 1)") } : {},
    );
    const { r } = await chat(client());
    expect(r.connection).toBe("new");
    expect(framings(connect)).toEqual(["2", "2"]);
  });

  it("never runs a released request again when its refusal was not proven", async () => {
    mockNodeOffer();
    let calls = 0;
    const { connect } = fakeConnections(() =>
      calls++ === 0 ? { released: true, fail: new StreamNotProcessedError("the provider refused stream 3 (REFUSED_STREAM)") } : {},
    );
    const err = await chat(client()).catch((e) => e);
    expect(err).toBeInstanceOf(StreamNotProcessedError);
    expect(mayHaveReachedProvider(err)).toBe(true);
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it("runs a released request again once its refusal was proven and settled", async () => {
    mockNodeOffer();
    let calls = 0;
    const refused = new StreamNotProcessedError("the provider refused stream 3 (REFUSED_STREAM): proven", {
      receipt: { sid: "ab".repeat(32), model: "cheap", usage: { refused: "rst_stream", error_code: 7, choices: [] } as never, cost_msats: 0 } as never,
      costMsats: 0,
    });
    const { connect } = fakeConnections(() => (calls++ === 0 ? { released: true, fail: refused } : {}));
    const { r } = await chat(client());
    expect(r.connection).toBe("new");
    expect(framings(connect)).toEqual(["2", "2"]);
  });

  it("never runs a released request again", async () => {
    mockNodeOffer();
    const { connect } = fakeConnections((_c, n) => (n === 2 ? { released: true, fail: new SessionRejectedError("connection closed") } : {}));
    const c = client();
    await chat(c);
    await expect(chat(c)).rejects.toThrow(/connection closed/);
    expect(connect).toHaveBeenCalledTimes(1);
    expect(c.connections()).toHaveLength(0);
  });
});

describe("the connection deposit", () => {
  it("a node asking for more than the client's maximum is not used, before anything is sent", async () => {
    const { connect } = fakeConnections();
    mockNodeOffer({ ...BOTH, connection_deposit_msat: 100_001 });
    await expect(chat(client())).rejects.toThrow(ConnectionDepositError);
    await expect(chat(client())).rejects.toThrow(/connection deposit of 100001 msat, above the maximum of 100000 msat/);
    expect(connect).not.toHaveBeenCalled();
    expect((await chat(client({ maxConnectionDepositMsat: 100_001 }))).r.framing).toBe("2");
    mockNodeOffer({ ...BOTH, connection_deposit_msat: 7000 });
    await expect(chat(client({ maxConnectionDepositMsat: 6999 }))).rejects.toThrow(ConnectionDepositError);
    mockNodeOffer({ ...BOTH, connection_deposit_msat: 0 });
    expect((await chat(client({ maxConnectionDepositMsat: 0 }))).r.deposit.msat).toBe(0);
  });

  it("is in the pricing: a new connection needs the deposit plus one reservation", async () => {
    mockNodeOffer({ ...BOTH, connection_deposit_msat: 3000 });
    const c = client();
    vi.spyOn(c, "models").mockResolvedValue([{ id: "cheap", context_length: 1000 } as never]);
    const [p] = await c.pricing(100);
    expect(p!.connectionDepositMsat).toBe(3000);
    // 1000 tokens of context and 100 + 0 margin out, at 1000 msat/1k each: 1100 msat, no fees.
    expect(p!.reservationMsat).toBe(1100);
    expect(p!.requiredMsat).toBe(4100);
  });
});

describe("armed connections (§9.2)", () => {
  const visible = () => {
    Object.defineProperty(globalThis, "document", {
      configurable: true,
      value: { visibilityState: "visible", addEventListener: () => {} },
    });
  };
  const funded = (c: ConfidentialClient, balance = 1e9) => vi.spyOn(c.api, "balance").mockResolvedValue({ balance, reserved: 0 } as never);
  afterEach(() => {
    delete (globalThis as { document?: unknown }).document;
  });

  it("framing 1.1: after a settled request an armed connection waits for the next one", async () => {
    visible();
    mockNodeOffer(ONLY_11);
    const { arm } = fakeConnections();
    const c = client({ prewarm: true });
    funded(c);
    vi.spyOn(c, "models").mockResolvedValue([{ id: "cheap", context_length: 1000 } as never]);
    expect((await chat(c)).r.connection).toBe("new");
    await new Promise((r) => setTimeout(r, 60));
    expect(arm).toHaveBeenCalledWith(true);
    expect(c.connections()).toMatchObject([{ http: "1.1", state: "armed", requests: 0 }]);
    const { r } = await chat(c);
    expect([r.connection, r.prewarmed]).toEqual(["armed", true]);
  });

  it("framing 2: with armWithoutOpen, a spare is armed once the open connection is gone", async () => {
    visible();
    mockNodeOffer(BOTH);
    const conns: any[] = [];
    const { arm } = fakeConnections((conn) => (conns.push(conn), {}));
    const c = client({ prewarm: true });
    funded(c);
    vi.spyOn(c, "models").mockResolvedValue([{ id: "cheap", context_length: 1000 } as never]);
    await chat(c);
    await new Promise((r) => setTimeout(r, 60));
    // One idle open connection: nothing to arm.
    expect(arm.mock.calls.filter((x) => x[0] === true)).toHaveLength(0);
    // It ends (the node's idle limit): one connection is armed, so the next message does not wait for a 2PC.
    conns[0].close("idle");
    await new Promise((r) => setTimeout(r, 60));
    expect(arm.mock.calls.filter((x) => x[0] === true)).toHaveLength(1);
    expect(c.connections()).toMatchObject([{ http: "2", state: "armed" }]);
    const { r } = await chat(c);
    expect([r.framing, r.n, r.connection, r.prewarmed]).toEqual(["2", 1, "armed", true]);
  });

  it("framing 2 without armWithoutOpen: no spare while the key has no open connection", async () => {
    visible();
    mockNodeOffer(BOTH);
    const conns: any[] = [];
    const { arm } = fakeConnections((conn) => (conns.push(conn), {}));
    const c = client({ prewarm: { armWithoutOpen: false } });
    funded(c);
    vi.spyOn(c, "models").mockResolvedValue([{ id: "cheap", context_length: 1000 } as never]);
    await chat(c);
    conns[0].close("idle");
    await new Promise((r) => setTimeout(r, 60));
    expect(arm.mock.calls.filter((x) => x[0] === true)).toHaveLength(0);
  });

  it("never arms without funds for the deposit plus one reservation, above maxDepositMsat, or when off", async () => {
    visible();
    mockNodeOffer({ ...ONLY_11, connection_deposit_msat: 1000 });
    const { arm } = fakeConnections();
    const poor = client({ prewarm: true });
    funded(poor, 1500);
    vi.spyOn(poor, "models").mockResolvedValue([{ id: "cheap", context_length: 1000 } as never]);
    await chat(poor);
    await new Promise((r) => setTimeout(r, 60));
    expect(poor.prewarmer!.status).toBe("waiting-funds");
    mockNodeOffer({ ...ONLY_11, connection_deposit_msat: 5001 });
    const dear = client({ prewarm: true });
    funded(dear);
    vi.spyOn(dear, "models").mockResolvedValue([{ id: "cheap", context_length: 1000 } as never]);
    await chat(dear);
    await new Promise((r) => setTimeout(r, 60));
    const off = client({ prewarm: { enabled: false } });
    await chat(off);
    await new Promise((r) => setTimeout(r, 60));
    expect(arm.mock.calls.filter((x) => x[0] === true)).toHaveLength(0);
  });
});

describe("requests the client refuses before anything is sent", () => {
  it("n other than 1 is refused (one completion per request)", async () => {
    mockNodeOffer();
    const { connect } = fakeConnections();
    await expect(chat(client(), { n: 2 })).rejects.toMatchObject({ code: "pinned_parameter" });
    await expect(chat(client(), { n: 1 })).resolves.toBeTruthy();
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it("an image request needs an offer with images", async () => {
    mockNodeOffer(BOTH);
    fakeConnections();
    await expect(image(client())).rejects.toBeInstanceOf(ConfidentialError);
    mockNodeOffer({ ...ONLY_11, capabilities: ["chat", "images"], images: IMAGES });
    await expect(image(client({ http: "2" }))).rejects.toThrow(/framing "2"/);
  });
});

describe("the offer cache", () => {
  it("verifies a cached offer without sig_payload again (the envelope is the signed text)", async () => {
    const offer = signedV3Offer(ONLY_11);
    delete offer.sig_payload;
    let fetches = 0;
    globalThis.fetch = (async () => {
      fetches++;
      return new Response(JSON.stringify(offer), { status: 200 });
    }) as typeof fetch;
    const c = client();
    await expect(c.offer()).resolves.toBeTruthy();
    await expect(c.offer()).resolves.toBeTruthy();
    expect(fetches).toBe(1);
  });
});

describe("a node whose offer cannot be fetched", () => {
  it("is not asked again while it cools down", async () => {
    let fetches = 0;
    globalThis.fetch = (async () => {
      fetches++;
      throw new TypeError("Failed to fetch");
    }) as typeof fetch;
    const c = client();
    for (let i = 0; i < 3; i++) await expect(c.offer()).rejects.toBeInstanceOf(OfferUnavailableError);
    expect(fetches).toBe(1);
    // Another node is not affected.
    await expect(client().offer()).rejects.toBeInstanceOf(OfferUnavailableError);
    expect(fetches).toBe(2);
  });

  it("is asked again a few seconds after its last failure: an outage does not block it for minutes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const t0 = Date.parse("2026-11-17T12:00:00Z");
      let down = true;
      let fetches = 0;
      globalThis.fetch = (async () => {
        fetches++;
        if (down) throw new TypeError("Failed to fetch");
        return new Response(JSON.stringify(signedV3Offer(BOTH)), { status: 200 });
      }) as typeof fetch;
      const c = client();
      // A caller retrying through the outage.
      for (const s of [0, 40, 110, 240]) {
        vi.setSystemTime(t0 + s * 1000);
        await expect(c.offer()).rejects.toBeInstanceOf(OfferUnavailableError);
      }
      expect(fetches).toBe(4);
      down = false;
      // Right after a failure it still fails fast, without a fetch.
      vi.setSystemTime(t0 + 243_000);
      await expect(c.offer()).rejects.toThrow(/not asked again/);
      expect(fetches).toBe(4);
      vi.setSystemTime(t0 + 252_000);
      await expect(c.offer()).resolves.toBeTruthy();
      expect(fetches).toBe(5);
    } finally {
      vi.useRealTimers();
    }
  });

  it("an offer fetch that hangs times out", async () => {
    const t0 = Date.now();
    const hang = ((_url: string, init?: RequestInit) =>
      new Promise((_res, rej) => init?.signal?.addEventListener("abort", () => rej(init.signal!.reason)))) as typeof fetch;
    await expect(fetchConfidentialOffer(freshNode(), { fetchImpl: hang, timeoutMs: 50 })).rejects.toThrow(OfferUnavailableError);
    expect(Date.now() - t0).toBeLessThan(2_000);
  });
});

/** A control socket that answers the setup with `ready` (plus `extra`) and stays open. */
function readySocket(extra: Record<string, unknown>) {
  return class {
    binaryType = "arraybuffer";
    onopen?: () => void;
    onmessage?: (ev: { data: string }) => void;
    onclose?: (ev: { reason?: string }) => void;
    onerror?: () => void;
    constructor() {
      setTimeout(() => this.onopen?.(), 0);
    }
    send(d: string) {
      const m = JSON.parse(d) as Record<string, unknown>;
      if (m.type !== "setup") return;
      const ready = { type: "ready", v: 3, http: m.http, sid: "ab".repeat(32), pubkey: NODE_PUB, ...extra };
      for (const k of Object.keys(ready)) if ((ready as Record<string, unknown>)[k] === undefined) delete (ready as Record<string, unknown>)[k];
      setTimeout(() => this.onmessage?.({ data: JSON.stringify(ready) }), 0);
    }
    close() {
      setTimeout(() => this.onclose?.({}), 0);
    }
  };
}

describe("ready names the connection deposit the setup reserved (§12.3)", () => {
  const open = (offerExtra: Record<string, unknown> | "unverified-without-deposit", readyExtra: Record<string, unknown>) => {
    const started = vi.fn(() => {
      throw new Error("2PC started");
    });
    const c = new ConfidentialConnection({
      baseUrl: "http://127.0.0.1:8010",
      // A verified offer always names a deposit (0 when the node signs none);
      // only an offer object without the field (a sidecar without a node) has none.
      offer:
        offerExtra === "unverified-without-deposit"
          ? (() => {
              const o = { ...verified(ONLY_11) } as Record<string, unknown>;
              delete o.connection_deposit_msat;
              return o;
            })()
          : verified({ ...ONLY_11, ...offerExtra }),
      framing: "1.1",
      auth: "sk-x",
      host: NO_HOST,
      webSocketImpl: readySocket(readyExtra) as unknown as typeof WebSocket,
      twoPcFactory: started as never,
    } as never);
    return { c, started };
  };

  it("a ready without deposit_msat fails the connection before the 2PC starts", async () => {
    const { c, started } = open({ connection_deposit_msat: 1000 }, {});
    const e = await c.arm().catch((x: unknown) => x);
    expect(e).toBeInstanceOf(SessionProtocolError);
    expect(String((e as Error).message)).toMatch(/names no connection deposit/);
    expect(started).not.toHaveBeenCalled();
  });

  it("a ready with another deposit fails the connection before the 2PC starts", async () => {
    const { c, started } = open({ connection_deposit_msat: 1000 }, { deposit_msat: 999 });
    const e = await c.arm().catch((x: unknown) => x);
    expect(e).toBeInstanceOf(SessionProtocolError);
    expect(started).not.toHaveBeenCalled();
  });

  it("a verified offer without a signed deposit still needs deposit_msat (0) in ready", async () => {
    const { c, started } = open({ connection_deposit_msat: undefined }, {});
    expect(await c.arm().catch((x: unknown) => x)).toBeInstanceOf(SessionProtocolError);
    expect(started).not.toHaveBeenCalled();
  });

  it("the offer's deposit in ready goes on; an offer object without a deposit needs none in ready", async () => {
    for (const [offerExtra, readyExtra] of [
      [{ connection_deposit_msat: 1000 }, { deposit_msat: 1000 }],
      [{ connection_deposit_msat: undefined }, { deposit_msat: 0 }],
      ["unverified-without-deposit", {}],
    ] as const) {
      const { c, started } = open(offerExtra, readyExtra);
      const e = await c.arm().catch((x: unknown) => x);
      expect((e as Error).message).toBe("2PC started");
      expect(started).toHaveBeenCalledTimes(1);
      c.close();
    }
  });
});

describe("progress of the 2PC download between ready and armed", () => {
  it("emits twopc_progress at most 4 times a second and once at the end, before armed", async () => {
    let recv = 0;
    const grow = setInterval(() => (recv = Math.min(recv + 300_000, 16_000_000)), 20);
    const fake2pc = {
      start() {},
      get bytesRecv() {
        return recv;
      },
      get bytesSent() {
        return 0;
      },
      get bytes() {
        return { sent: 0, recv };
      },
      timings: [],
      failed: false,
      keyShare: () =>
        new Promise((res) =>
          setTimeout(() => {
            clearInterval(grow);
            recv = 16_339_747;
            res(new Uint8Array(65).fill(4));
          }, 1300),
        ),
      close() {},
    };
    const fakeChan = { start() {}, ready: async () => true, close() {}, timings: [], failed: false, bytesSent: 0, bytesRecv: 0 };
    const events: Record<string, unknown>[] = [];
    const c = new ConfidentialConnection({
      baseUrl: "http://127.0.0.1:8010",
      offer: verified({ ...ONLY_11, connection_deposit_msat: 1000 }),
      framing: "1.1",
      auth: "sk-x",
      host: NO_HOST,
      webSocketImpl: readySocket({ deposit_msat: 1000 }) as unknown as typeof WebSocket,
      twoPcFactory: () => fake2pc as never,
      proofChannelFactory: () => fakeChan as never,
      onEvent: (e: Record<string, unknown>) => events.push({ ...e, at: Date.now() }),
    } as never);
    try {
      await c.arm();
    } finally {
      clearInterval(grow);
    }
    const progress = events.filter((e) => e.ev === "twopc_progress");
    const ready = events.findIndex((e) => e.ev === "ready");
    const armed = events.findIndex((e) => e.ev === "armed");
    expect(progress.length).toBeGreaterThanOrEqual(3);
    // Between ready and armed, received never falls, expected is the fixed download.
    for (const e of progress) {
      const i = events.indexOf(e);
      expect(i).toBeGreaterThan(ready);
      expect(i).toBeLessThan(armed);
      expect(e.expected).toBe(TWOPC_DOWNLOAD_BYTES);
      expect(typeof e.received).toBe("number");
    }
    for (let i = 1; i < progress.length; i++) expect(progress[i].received as number).toBeGreaterThanOrEqual(progress[i - 1].received as number);
    // The last one is the end of the download.
    expect(progress[progress.length - 1].received).toBe(16_339_746 + 1);
    // At most 4 a second, not counting the final one.
    const periodic = progress.slice(0, -1);
    for (let i = 4; i < periodic.length; i++) {
      expect((periodic[i].at as number) - (periodic[i - 4].at as number)).toBeGreaterThanOrEqual(990);
    }
    expect(periodic.length).toBeLessThanOrEqual(6);
    c.close();
  });

  it("the expected download is about 16.4 MB", () => {
    expect(TWOPC_DOWNLOAD_BYTES).toBeGreaterThan(16_000_000);
    expect(TWOPC_DOWNLOAD_BYTES).toBeLessThan(17_000_000);
  });
});
