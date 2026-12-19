# Verify a receipt

Two inputs, both public: the receipt's **artifact** (the exact signed bytes plus the signature) and the issuer's **key set**. Nothing else. No account, no API key, no Permission Protocol software.

## Offline, in nine lines

Save the artifact and the key set once, then verify with Node's built-in crypto whenever you like, with no network:

```bash
curl -sS https://app.permissionprotocol.com/r/RECEIPT_ID.json > artifact.json
curl -sS https://app.permissionprotocol.com/.well-known/permission-protocol/keys.json > keys.json
node -e '
const {createHash,createPublicKey,verify}=require("node:crypto"),fs=require("fs");
const a=JSON.parse(fs.readFileSync("artifact.json")).artifact, keys=JSON.parse(fs.readFileSync("keys.json")).keys;
const key=keys.find(k=>k.key_id===a.key_id); if(!key||key.status==="revoked") throw new Error("key unavailable");
const bytes=Buffer.from(a.payload_bytes_b64,"base64"), digest=createHash("sha256").update(bytes).digest();
if(digest.toString("hex")!==a.signed_payload_hash) throw new Error("hash mismatch");
const pk=createPublicKey({key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),Buffer.from(key.public_key_b64,"base64")]),format:"der",type:"spki"});
console.log(verify(null,digest,pk,Buffer.from(a.signature_b64,"base64"))?"VERIFIED":"FAILED", JSON.parse(bytes).deciderDisplay);'
```

Or use the reference verifier in this repository, which also re-canonicalizes the payload and reports the decision and decider:

```bash
node tools/verify.mjs artifact.json keys.json
```

Exit codes: `0` verified, `1` signature invalid, `2` key not found or revoked, `3` malformed (including a `jcs_v3` payload that is not receipt version 3, whose signed `requestCommitment` is missing or not `sha256:<64 lowercase hex>` (`REQUEST_COMMITMENT_MALFORMED`), or whose projection is not JSON text of an object naming a tag), `4` payload bytes disagree with their hash or their own canonical form, `8` unverifiable here, not tampered: a canonicalization or projection tag this verifier does not support, `9` a `jcs_v3` policy failure: a projection outside its allowlist (`PROJECTION_NOT_ALLOWED`), or a decider proof that disagrees with `deciderAuthMethod` (`DECIDER_PROOF_MISMATCH`) or breaks its shape (`DECIDER_PROOF_INVALID`), `10` the private record supplied with a `jcs_v3` receipt does not match what was signed: the request, salt, summary and binding values do not open its commitment (`REQUEST_COMMITMENT_MISMATCH`, `COMMITTED_SUMMARY_MISMATCH`, `RECEIPT_BINDING_MISMATCH`, `PUBLIC_PROJECTION_MISMATCH`). The key and the signature are checked before the canonicalization, so only a genuine signature over an unknown canonicalization exits `8`.

## Receipt format v3 (`jcs_v3`)

A `jcs_v3` receipt (`SPEC.md` sections 3.4 to 3.8) signs a salted commitment to its request and a public projection of it, instead of the request. Its summary is not signed: it is committed inside the request, and so are the receipt's workspace (`companyId`), idempotency key (`idemKey`) and input hash (`inputHash`), under `receiptBinding`. A decider who stepped up at signing also signs the evidence, `deciderProof`. The nine lines above verify its signature unchanged. The reference verifier also checks that the projection stays within its tag's allowlist and that the decider proof agrees with `deciderAuthMethod`, which every verifier must do (`SPEC.md` section 6.7).

The workspace that owns the receipt holds the request text, its 32-byte salt, the stored summary and the stored binding values, and can open the commitment:

```bash
node tools/verify.mjs artifact.json keys.json --request request.json --salt SALT_HEX --summary summary.txt --binding binding.json
```

`SALT_HEX` is the salt as 64 hex characters. The owner artifact and evidence package carry all three as `request_json`, `request_commitment_salt_b64` and `summary` (`SPEC.md` 3.5): write `request_json`'s string value to `request.json` unchanged, write `summary`'s string value to `summary.txt` (the verifier drops exactly one trailing `\n` or `\r\n`, so `echo "$SUMMARY" > summary.txt` works; nothing else is trimmed), and convert the salt with `node -e "console.log(Buffer.from(process.argv[1], 'base64').toString('hex'))" "$SALT_B64"`. `request.json` must be the exact text the issuer committed to. The commitment covers it byte for byte, so a reformatted copy does not open it. `--summary` is optional; without it the verifier prints the committed summary without comparing it. `--binding` is optional too: `binding.json` is a JSON object holding any of `companyId`, `idemKey` and `inputHash`, taken from the owner fields `company_id`, `idem_key` and `input_hash`, and each one given must equal the committed `receiptBinding` value. Without it the verifier prints the committed binding without comparing it; a committed request without a well-formed `receiptBinding` fails either way (`RECEIPT_BINDING_MISMATCH`). An opening proves that the receipt was signed over exactly that request, summary and binding, and that its public projection was built from the request.

A `deploy_gate/v2` receipt on a private repository does not publish the policy rule that matched (`SPEC.md` section 3.7). The verifier's `rule:` line says the rule is withheld and never shows the policy version in its place. After an opening, the same line names the rule the committed request records.

## What the check proves

- The bytes in `payload_bytes_b64` were signed by the holder of the private key for `key_id`, and have not changed since.
- The decision (`status`), the decider (`deciderId`, `deciderDisplay`, `deciderAuthMethod`, `attributionConfidence`), the policy version, the action snapshot, and the timestamps inside those bytes are what the issuer committed to.

For a `jcs_v3` receipt, the action snapshot in the bytes is the public projection plus the commitment. The rest of the request, and the summary, are proved only to whoever opens the commitment.

It does not prove the action succeeded, that the decision was wise, or that the receipt is still valid for one-time redemption (`expiresAt` and redemption state are the issuer's concern, and the signature remains valid evidence after both).

The two commands use `--receipt` differently. With the npm verifier, supply the expected receipt **ID**. With `node tools/verify.mjs`, use that option only on an attestation and supply its receipt **file**. When opening a receipt, the reference command lists which fields it compared against `--binding`. An empty object compares nothing.

## Does a proposed call match the approved action?

The public `execute/v1` projection in the [refund example](test-vectors/v3/approve-human-execute-lane-refund.json) shows `stripe` and `refund`. It omits the amount and charge ID. To check those fields, run the [offline comparison](test/execute-call.test.mjs) from the repository root with Node.js 22 or later.

```bash
node test/execute-call.test.mjs
```

The example verifies the signed test receipt and opens its commitment using the exact request text and salt. It then compares the entire approved action with a separate mock call. Changing the amount from 480000 to 480001 cents, switching the charge ID or adding a parameter produces `ACTION_MISMATCH`. Editing the request text instead breaks the commitment. A different stated idempotency key fails the binding check even when the action matches.

What if the amount and charge stay the same but another agent submits the refund? The example also compares a separate mock dispatch log with the opened request. A different company fails the receipt binding check. A different agent, run or environment, or a missing run ID, produces `CONTEXT_MISMATCH` in the example. The signature on the original receipt remains valid.

The fixture includes `actor.runId`. The hosted SDK route records `actor.agentId` without that run ID. If your audit requires attribution to a particular run, treat a missing run ID as insufficient evidence, even when both records omit it. The dispatch comparison checks the action, company, agent, run and environment. It does not check the idempotency key or input hash. The SDK wire hash and the stored router hash can differ.

For an audit, capture the proposed tool, operation, parameters and execution context independently at the dispatch boundary. Comparing a receipt to values copied from that same receipt cannot detect a substitution. An exact retry can still match all fields, so enforce single use separately. Keep real owner openings private. The example uses public test data and makes no refund. A matching action alone does not establish execution, freshness, permission to redeem or the identity of the caller.

## Check the changed files in a human approval

A reviewer asks whether a signed approval covers every file in a PR. Start with the receipt ID linked from the expected PR, verify the signature, then compare the signed head and filenames with GitHub.

Try this in a fresh directory with Node.js 18+, npm and curl. The [approval comment on Deploy Gate #74](https://github.com/permission-protocol/deploy-gate/pull/74#issuecomment-6992324471) identifies the receipt. Download the keys independently from the trusted issuer. The verifier trusts this local key file.

```sh
(
  set -e
  id=rcpt_dg_447cb56e-aae9-4a0f-b2dd-e4511ed817b3
  curl -fsS "https://app.permissionprotocol.com/r/$id.json" -o approval.json
  curl -fsS https://app.permissionprotocol.com/.well-known/permission-protocol/keys.json -o keys.json
  npx @permission-protocol/verify@0.5.0 ./approval.json --keys ./keys.json --receipt "$id"
  node <<'NODE'
const { artifact } = JSON.parse(require('node:fs').readFileSync('approval.json', 'utf8'))
const payload = JSON.parse(Buffer.from(artifact.payload_bytes_b64, 'base64'))
const { scope, policy } = JSON.parse(payload.publicProjectionJson)
const inputs = policy?.decision?.matchedInputs
console.log(scope.repo, scope.commitSha, payload.deciderAuthMethod)
console.log('Analysis complete:', inputs?.analysisComplete ?? 'unknown')
console.log('Recorded paths:', inputs?.changedPaths ?? 'unavailable')
NODE
)
```

The verified receipt records a passkey approval for commit `a39ad6c2cce0d1eccce3ccd0d0170f73c2978e52`. [GitHub lists seven changed files](https://github.com/permission-protocol/deploy-gate/pull/74/files). The receipt reports `analysisComplete: false` and an empty list. **An empty list with incomplete analysis cannot tell you which files changed.** Treat missing fields as unknown.

For comparison, rerun the block with the ID from [MCP Guard #30](https://github.com/permission-protocol/mcp-guard/pull/30#issuecomment-6842957342), `rcpt_dg_cmwefbwl5000p13ljkwlqv493`. That receipt reports complete analysis. Its 34 filenames match [the GitHub file list](https://github.com/permission-protocol/mcp-guard/pull/30/files) for head `96ba5b38215278c5fb4630083a15e025fdee2e64`.

To test a mismatch, keep the second artifact and run the command below with the first PR's expected ID. Expect an ID mismatch and exit code 1 even though the signature is valid.

```sh
npx @permission-protocol/verify@0.5.0 ./approval.json --keys ./keys.json --receipt rcpt_dg_447cb56e-aae9-4a0f-b2dd-e4511ed817b3
```

These public examples record filenames observed by the evaluator. They do not identify the protected subset. The policy source commit identifies where the rules were read. Check the PR base separately in GitHub. Neither approval proves that a deployment ran.

## Online

- `https://app.permissionprotocol.com/r/RECEIPT_ID` renders the receipt and runs the issuer's full verification on every view; a receipt whose bytes do not match its signature is withheld and shown as unverified.
- `GET https://app.permissionprotocol.com/api/v1/public/receipts/RECEIPT_ID` returns the public fields with a `verification` block (`verified`, `signature_intact`, `signature_status`, `state`).
- `npx @permission-protocol/verify@0.5.0 https://app.permissionprotocol.com/r/RECEIPT_ID` downloads the public artifact and issuer keys and checks the signature locally.

## Verify saved files

In a fresh directory with Node.js 18 or later, run `npm install --no-save @permission-protocol/verify@0.5.0` while online. You can then check saved public artifacts offline from that directory. Obtain the issuer keys independently and use the receipt ID you expected from the approval record. For a worked example, see [Check the changed files in a human approval](#check-the-changed-files-in-a-human-approval).

```sh
./node_modules/.bin/permission-protocol-verify ./approval.json --keys ./keys.json --receipt RECEIPT_ID
```

Replace `RECEIPT_ID` with the expected ID. A valid signature on a different receipt fails this check. An offline check cannot tell you whether the issuer has since revoked the approval.

## Tenant-authenticated artifact

Receipts whose public page is withheld, or that a tenant prefers not to expose publicly, are exported with an API key holding the `receipts.verify` scope from `GET /api/v1/receipts/RECEIPT_ID/artifact`. The envelope is the same shape and verifies the same way.

## A note on pp-cli

`permission-protocol/pp-cli` is the reference verifier for the **v1 fixture suite** in this repository (`fixtures/`). Those fixtures were signed over the raw canonical bytes and carry `canonicalization: jcs_v1`. The hosted service signs the SHA-256 digest of the canonical bytes and has emitted `jcs_v2` since 2026-07-09, so pp-cli does not verify receipts the product issues today. `SPEC.md` section 5 records this as an erratum to the v1 document; `tools/verify.mjs` is the current reference verifier.
