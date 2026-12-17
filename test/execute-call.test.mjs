// Offline example for VERIFY.md. No provider calls, credentials or live decisions.
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";
import { readFileSync } from "node:fs";
import test from "node:test";
import { verifyArtifact } from "../tools/verify.mjs";

const read = path => readFileSync(new URL("../test-vectors/" + path, import.meta.url), "utf8");
const keys = JSON.parse(read("keys.json"));
const name = "approve-human-execute-lane-refund.json";
const receipt = JSON.parse(read("v3/" + name));
const fixture = JSON.parse(read("v3/openings/openings.json")).cases.find(
  c => c.receipt_vector === name && c.expected === "opened"
);
const opening = {
  requestJson: read("v3/openings/" + fixture.request_file),
  salt: Buffer.from(fixture.salt_hex, "hex"),
  summary: fixture.summary,
};

// Independent mock capture in the execute lane's action shape.
const call = {
  tool: "stripe",
  operation: "refund",
  parameters: { chargeId: "ch_3Qx1", amountCents: 480000, reason: "duplicate" },
};

function compare(captured, evidence) {
  const result = verifyArtifact(receipt, keys, { opening: evidence });
  if (!result.ok) return result.code;
  if (!result.commitmentOpened) return "OPENING_REQUIRED";
  assert.equal(result.projectionTag, "execute/v1");
  assert.equal(result.payload.id, "cmvec09v3humanrefund000000001");
  assert.equal(result.payload.status, "APPROVED");
  // Parse only after verifying the exact bytes. Compare the entire action.
  const { action } = JSON.parse(evidence.requestJson);
  return isDeepStrictEqual(action, captured) ? "MATCH" : "ACTION_MISMATCH";
}

test("the opened execute receipt matches the mock call regardless of key order", () => {
  assert.equal(compare(call, opening), "MATCH");
});

test("a valid signature without the opening cannot establish the amount", () => {
  assert.equal(compare(call, undefined), "OPENING_REQUIRED");
});

test("changing the request instead of the call breaks the commitment", () => {
  const requestJson = opening.requestJson.replace('"amountCents":480000', '"amountCents":480001');
  assert.equal(compare(call, { ...opening, requestJson }), "REQUEST_COMMITMENT_MISMATCH");
});

for (const [field, changes] of Object.entries({
  amount: { amountCents: 480001 },
  target: { chargeId: "ch_other" },
  extra: { metadata: { ticket: "different" } },
})) {
  test("reject a changed mock call with the original receipt and opening: " + field, () => {
    const captured = { ...call, parameters: { ...call.parameters, ...changes } };
    assert.equal(compare(captured, opening), "ACTION_MISMATCH");
  });
}

test("a matching call cannot be attributed to a different idempotency key", () => {
  const binding = { idemKey: "another-request" };
  assert.equal(compare(call, { ...opening, binding }), "RECEIPT_BINDING_MISMATCH");
});
