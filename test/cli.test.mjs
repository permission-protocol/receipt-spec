// The reference verifier as a command (VERIFY.md), on every platform.
//
//   node --test "test/*.test.mjs"
//
// tools/verify.mjs runs as a command only when it is the entry point. Until
// that check used pathToFileURL, it never matched on Windows: the command ran
// nothing and exited 0, the code for "verified", for any input, tampered
// receipts included. So every case here asserts what the command printed as
// well as its exit code, and CI runs this file on Linux and Windows.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { EXIT_CODES } from "../tools/verify.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const keys = join(root, "test-vectors/keys.json");

function run(args, options = {}) {
  return spawnSync(process.execPath, args, { encoding: "utf8", cwd: root, ...options });
}

test("a genuine receipt verifies: exit 0 and a VERIFIED line", () => {
  const result = run([join(root, "tools/verify.mjs"), join(root, "test-vectors/approve-human-deploy-gate.json"), keys]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^VERIFIED rcpt_/);
});

test("the tampered jcs_v2 vector is rejected: exit 1, SIGNATURE_INVALID", () => {
  const result = run([join(root, "tools/verify.mjs"), join(root, "test-vectors/tampered-approve-human-deploy-gate.json"), keys]);
  assert.equal(result.status, EXIT_CODES.SIGNATURE_INVALID);
  assert.match(result.stderr, /^FAILED SIGNATURE_INVALID/);
  assert.doesNotMatch(result.stdout, /VERIFIED/);
});

test("the tampered jcs_v3 vector is rejected: exit 1, SIGNATURE_INVALID", () => {
  const result = run([join(root, "tools/verify.mjs"), join(root, "test-vectors/v3/tampered-approve-human-deploy-gate-private-repo.json"), keys]);
  assert.equal(result.status, EXIT_CODES.SIGNATURE_INVALID);
  assert.match(result.stderr, /^FAILED SIGNATURE_INVALID/);
});

test("invoked as VERIFY.md shows, by a path relative to the repository, the tampered vector is still rejected", () => {
  const result = run(["tools/verify.mjs", "test-vectors/tampered-approve-human-deploy-gate.json", "test-vectors/keys.json"]);
  assert.equal(result.status, EXIT_CODES.SIGNATURE_INVALID);
  assert.match(result.stderr, /^FAILED SIGNATURE_INVALID/);
});

test("with no arguments the command prints its usage and exits 64", () => {
  const result = run([join(root, "tools/verify.mjs")]);
  assert.equal(result.status, 64);
  assert.match(result.stderr, /^usage: node tools\/verify\.mjs/);
});

test("the reference CLI never silently ignores a receipt ID or repeated receipt option", () => {
  for (const flags of [["--receipt", "wrong-id"], ["--receipt", "first", "--receipt", "second"]]) {
    const result = run(["tools/verify.mjs", "test-vectors/approve-human-deploy-gate.json", keys, ...flags]);
    assert.equal(result.status, 64);
    assert.match(result.stderr, /^--receipt/);
    assert.doesNotMatch(result.stdout, /VERIFIED/);
  }
});

test("the reference CLI still takes a receipt file for an attestation", () => {
  const result = run(["tools/verify.mjs", "test-vectors/attestations/attest-succeeded-policy-execute-lane.json",
    keys, "--receipt", "test-vectors/approve-policy-execute-lane.json"]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^VERIFIED attestation/);
});

test("the refund report names only fields independently compared", t => {
  const dir = mkdtempSync(join(tmpdir(), "pp-binding-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const openings = join(root, "test-vectors/v3/openings");
  const vector = JSON.parse(readFileSync(join(openings, "openings.json"), "utf8")).cases.find(
    c => c.receipt_vector === "approve-human-execute-lane-refund.json" && c.expected === "opened"
  );
  const request = join(openings, vector.request_file);
  const { receiptBinding } = JSON.parse(readFileSync(request, "utf8"));
  for (const [binding, expected] of [
    [undefined, "not compared with stated values"],
    [{}, "not compared with stated values"],
    [{ companyId: receiptBinding.companyId }, "matched stated fields: companyId"],
    [receiptBinding, "matched stated fields: companyId, idemKey, inputHash"],
  ]) {
    const args = ["tools/verify.mjs", "test-vectors/v3/" + vector.receipt_vector, keys,
      "--request", request, "--salt", vector.salt_hex];
    if (binding) {
      const path = join(dir, "binding.json");
      writeFileSync(path, JSON.stringify(binding));
      args.push("--binding", path);
    }
    const result = run(args);
    assert.equal(result.status, 0, result.stderr);
    const line = result.stdout.split("\n").find(s => s.startsWith("binding:"));
    assert.ok(line?.endsWith(expected + ")"), result.stdout);
  }
});
