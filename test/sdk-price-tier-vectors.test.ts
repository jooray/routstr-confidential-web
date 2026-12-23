/**
 * The rates of long prompts (`price_list` `tiers`, PROTOCOL-V3.md §12.1,
 * §12.10) on the vectors shared with the node and the other clients:
 * `fixtures/price-tier-vectors.json`, a byte-identical copy of
 * routstr-confidential `crypto/conformance/price-tier-vectors.json`.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { priceTiersProblem, ratesForPrompt, reservationUsageMsats, validateOfferShape, type VerifiedOffer } from "../src/offer.js";
import { costMsat, modelPricing, reservationCeilingMsat, reservationMsat } from "../src/pricing.js";
import { maxChargeMsats } from "../src/receipt.js";
import { v3OfferFields } from "./fixtures/v3.js";

const doc = JSON.parse(readFileSync(new URL("./fixtures/price-tier-vectors.json", import.meta.url), "utf8")) as {
  entries: Record<string, any>;
  usage: { name: string; entry: string; usage: any; cost_msats: number; tier_above: number | null }[];
  reservation: { name: string; entry: string; context_length: number; max_tokens: number; margin: number; usage_msats: number }[];
  valid: { name: string; entry: any; context_length: number | null }[];
  invalid: { name: string; entry: any; context_length: number | null }[];
};
const offerWith = (entry: unknown, limit: number | null) => ({
  price_list: { m: entry },
  ...(limit === null ? {} : { context_lengths: { m: limit } }),
});

describe("price tier vectors", () => {
  for (const v of doc.usage) {
    it(`usage: ${v.name}`, () => {
      const entry = doc.entries[v.entry];
      expect(maxChargeMsats(entry, v.usage)).toBe(v.cost_msats);
      expect(ratesForPrompt(entry, v.usage.prompt_tokens).above ?? null).toBe(v.tier_above);
      const d = v.usage.prompt_tokens_details ?? {};
      if (!d.cache_creation_input_tokens) expect(costMsat(entry, { ...v.usage, cached_tokens: d.cached_tokens })).toBe(v.cost_msats);
    });
  }
  for (const v of doc.reservation) {
    it(`reservation: ${v.name}`, () => {
      const entry = doc.entries[v.entry];
      expect(reservationUsageMsats(entry, v.context_length, v.max_tokens + v.margin)).toBe(v.usage_msats);
      const offer = { ...offerWith(entry, v.context_length), reserve_margin_tokens: v.margin, max_tokens_cap: v.max_tokens, connection_deposit_msat: 1000 } as unknown as VerifiedOffer;
      // The estimate shown, the ceiling a request is held to, and the price table agree.
      expect(reservationMsat(offer, entry, undefined, v.max_tokens, "m")).toBe(v.usage_msats);
      expect(reservationCeilingMsat(offer, "m", undefined, v.max_tokens)).toBe(v.usage_msats);
      expect(modelPricing(offer, [], v.max_tokens)[0]).toMatchObject({ reservationMsat: v.usage_msats, requiredMsat: v.usage_msats + 1000 });
    });
  }
  for (const v of doc.valid) {
    it(`accepted: ${v.name}`, () => {
      expect(priceTiersProblem(offerWith(v.entry, v.context_length))).toBeUndefined();
      expect(() => validateOfferShape(v3OfferFields(offerWith(v.entry, v.context_length)))).not.toThrow();
    });
  }
  for (const v of doc.invalid) {
    it(`refused: ${v.name}`, () => {
      expect(priceTiersProblem(offerWith(v.entry, v.context_length))).toBeDefined();
      expect(() => validateOfferShape(v3OfferFields(offerWith(v.entry, v.context_length)))).toThrow(/tiers/);
    });
  }
});
